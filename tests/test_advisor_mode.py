"""Tests for the Operator Advisor chat mode (Way 1) and live command-output
grounding (Way 2)."""
import asyncio
import json

import pytest

import src.database as db
import src.agents.graph as graph
from src.agents.graph import _deterministic_route, _load_recent_commands, run_graph


# ── Way 1: deterministic routing ────────────────────────────────────────────────

@pytest.mark.parametrize("text", [
    "I'm on 10.0.0.5, only 23 and 446 are open, I need to pivot",
    "i have a foothold, what should i do next",
    "got a shell on the DC, what now",
    "where do i go from here",
])
def test_situational_phrasing_routes_to_advisor(text):
    assert _deterministic_route(text) == "advisor"


def test_situational_message_with_incidental_question_word_routes_advisor():
    # "what are" is a knowledge trigger, but a clearly situational message must still
    # advise — the incidental question word must not pre-empt it (regression).
    text = ("I'm on a Windows host at 10.0.0.5, only ports 23 and 446 are open, "
            "I need to pivot deeper. What are my options?")
    assert _deterministic_route(text) == "advisor"


def test_knowledge_still_wins_over_advisor():
    # Pure definitional questions (no situational triggers) stay knowledge.
    assert _deterministic_route("what is a pivot in pentesting") == "direct"
    assert _deterministic_route("what are the phases of a pentest") == "direct"
    assert _deterministic_route("explain lateral movement") == "direct"


def test_plain_scan_still_recon():
    assert _deterministic_route("scan 10.0.0.5 for open ports") == "recon"


# ── Way 2: recent-command grounding loader ──────────────────────────────────────

@pytest.fixture
def eng_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E',?, 'active','now','now')",
                  (json.dumps({"ips": ["10.0.0.5"]}),))
    return "e1"


def _log_cmd(eng, command, output, exit_code=0, ts="2026-06-28T00:00:00"):
    with db.get_conn() as c:
        c.execute("INSERT INTO audit_log (engagement_id,event_type,command,output,exit_code,timestamp) "
                  "VALUES (?,?,?,?,?,?)", (eng, "executed", command, output, exit_code, ts))


def test_recent_commands_empty(eng_db):
    assert _load_recent_commands(eng_db) == ""
    assert _load_recent_commands("") == ""


def test_recent_commands_format_and_truncation(eng_db):
    _log_cmd(eng_db, "nuclei -l big", "Y" * 5000, ts="2026-06-28T00:00:00")  # OLDER, big output → capped tight
    _log_cmd(eng_db, "nmap -p- 10.0.0.5", "PORT 23 open\nPORT 446 open", ts="2026-06-28T00:00:01")
    _log_cmd(eng_db, "id", "X" * 5000, ts="2026-06-28T00:00:02")  # NEWEST, big output → kept whole
    out = _load_recent_commands(eng_db)
    assert "RECENT EXECUTED COMMANDS" in out
    assert "$ id" in out and "$ nmap -p- 10.0.0.5" in out
    assert "[truncated" in out                   # an OLDER command's output cap still applied
    assert "X" * 5000 in out                     # NEWEST command kept whole (the big-slice fix — the one being asked about)
    assert "Y" * 1500 in out and "Y" * 5000 not in out  # older command capped at the tight per-command limit
    assert "PORT 446 open" in out                # small output kept whole
    # Newest first.
    assert out.index("$ id") < out.index("$ nmap")


def test_recent_commands_respects_count_cap(eng_db, monkeypatch):
    monkeypatch.setattr(graph, "_RECENT_CMD_N", 3)
    for i in range(6):
        _log_cmd(eng_db, f"cmd{i}", "ok", ts=f"2026-06-28T00:00:0{i}")
    out = _load_recent_commands(eng_db)
    assert out.count("$ cmd") == 3               # only the 3 most recent


# ── Way 1+2 end-to-end through the graph (stubbed LLM) ──────────────────────────

class _StubModel:
    captured_system = ""

    def invoke(self, messages):
        # Record the system prompt so we can assert which specialist + context was used.
        _StubModel.captured_system = messages[0].content
        body = (":::cmd\nnmap -sV -p446 10.0.0.5\nFingerprint the unknown service on 446.\n:::\n"
                "Assessment: 23=telnet, 446=non-standard — enumerate first.")
        return type("R", (), {"content": body})()


@pytest.fixture
def stub_llm(monkeypatch):
    monkeypatch.setattr(graph, "get_chat_model", lambda *a, **k: _StubModel())
    graph._compiled_graph = None  # rebuild against patched model
    yield
    graph._compiled_graph = None


def test_run_graph_advise_mode_routes_to_advisor(eng_db, stub_llm):
    _log_cmd(eng_db, "nmap 10.0.0.5", "23/tcp open telnet\n446/tcp open unknown")
    resp = asyncio.run(run_graph(
        user_message="here is my situation",
        engagement_id=eng_db, scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"],
        mode="advise"))
    assert ":::cmd" in resp                                   # blended commands survive compose
    assert "Operator Advisor" in _StubModel.captured_system   # ADVISOR_SYSTEM used
    assert "RECENT EXECUTED COMMANDS" in _StubModel.captured_system  # Way-2 context injected


def test_run_graph_command_mode_autodetects_advisor(eng_db, stub_llm):
    # Even in command mode, situational phrasing auto-routes to the advisor.
    resp = asyncio.run(run_graph(
        user_message="I'm on 10.0.0.5, only 23 and 446 open, need to pivot",
        engagement_id=eng_db, scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"],
        mode="command"))
    assert "Operator Advisor" in _StubModel.captured_system
    assert ":::cmd" in resp
