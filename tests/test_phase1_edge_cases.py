"""Adversarial edge cases for Phase-1 engagement memory (digest + structured path).
These probe the fragile spots: defensive port parsing over garbage data_json, the port
regex vs IP/CIDR octets, and empty/zero rendering."""
import json

from src import database
from src.agents import structured
from src.agents.digest import node_ports, build_digest


def _db(tmp_path):
    database.init_db(str(tmp_path / "e.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"))
    return database


def _node(conn, value, *, eliminated_stage=None, data=None):
    conn.execute(
        "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
        "eliminated_stage,eliminated_reason,data_json,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("e1", value, "host", "fingerprint", 0, eliminated_stage, None,
         json.dumps(data or {}), "2026-07-02"))


# ── node_ports robustness (defensive over malformed data_json) ────────────────

def test_node_ports_scalar_open_ports_does_not_crash():
    # A malformed writer stored a single int instead of a list. Must not raise.
    assert node_ports({"open_ports": 443}) == {443}


def test_node_ports_ports_as_bare_int_list():
    assert node_ports({"ports": [80, 443]}) == {80, 443}


def test_node_ports_garbage_shapes_are_ignored():
    assert node_ports({"open_ports": None, "ports": "nope", "shodan": 5}) == set()
    assert node_ports("not a dict") == set()


def test_digest_survives_scalar_ports_blob(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", data={"open_ports": 443})   # scalar, not list
        text = build_digest("e1", conn=conn)
    assert "1 discovered" in text                # digest still builds, no crash


# ── port regex must not read an IP/CIDR octet as a port number ────────────────

def test_cidr_octet_not_misread_as_port(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "web.example.com", data={"open_ports": [443]})
        ans = structured.answer("e1", "which hosts in 192.0.2.0/24 are open?", conn=conn)
    # Must NOT confidently claim "0 hosts with port 192 open" — 192 is an IP octet, not a port.
    assert ans is None or "port 192" not in ans


# ── honest zeros ──────────────────────────────────────────────────────────────

def test_zero_matches_is_honest_not_empty(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", data={"open_ports": [443]})
        ans = structured.answer("e1", "which hosts have port 3389 open?", conn=conn)
    assert ans is not None
    assert "0" in ans and "none" in ans.lower()   # explicit zero, not a blank or a guess


# ── mode independence: exact questions bypass the LLM in Advise mode too ──────

class _StubModel:
    def invoke(self, *a, **k):
        raise AssertionError("the LLM must not be invoked for an exact/countable question")


def _route(monkeypatch, mode, text):
    from src.agents import graph
    monkeypatch.setattr(graph, "get_chat_model", lambda *a, **k: _StubModel())
    from langchain_core.messages import HumanMessage
    return graph.orchestrator_node({
        "engagement_id": "e1", "scope": {}, "target_list": [], "mode": mode,
        "messages": [HumanMessage(content=text)],
    })["next_agent"]


def test_exact_question_routes_structured_even_in_advise_mode(monkeypatch):
    # An LLM must never answer a count — structured wins over the Advise/Research mode force.
    assert _route(monkeypatch, "advise", "how many alive hosts do we have?") == "structured"
    assert _route(monkeypatch, "command", "how many alive hosts do we have?") == "structured"
    assert _route(monkeypatch, "research", "how many critical findings?") == "structured"


def test_advise_mode_still_advisor_for_situational_questions(monkeypatch):
    # A non-exact situational question still gets the advisor in Advise mode.
    assert _route(monkeypatch, "advise", "what should i do next") == "advisor"
