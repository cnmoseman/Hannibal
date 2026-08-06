"""Command-chaining containment: a single scoped command must not smuggle a second one
(local side-effect or substitution-obfuscated target) past the target scope scan."""
from __future__ import annotations

import asyncio

import src.database as db
from src.safeguards import executor
from src.safeguards.scope_gate import check_command_chaining


def _blocked(cmd: str) -> bool:
    return check_command_chaining(cmd) is not None


# ── allowed: single commands, pipes, redirects ─────────────────────────────────

def test_single_command_ok():
    assert not _blocked("nmap -sV scanme.example.com")


def test_pipe_and_redirects_ok():
    assert not _blocked("nmap -sV example.com | grep open")
    assert not _blocked("curl -s https://example.com > out.txt")
    assert not _blocked("nuclei -u https://example.com 2>&1 | tee run.log")
    assert not _blocked("ffuf -u https://example.com/FUZZ -w list.txt >> results.txt")


def test_trailing_ampersand_ok_for_gui_launch():
    assert not _blocked("burpsuite &")
    assert not _blocked("wireshark -k &")


def test_operators_inside_quotes_are_literal():
    assert not _blocked("grep -E 'open|closed' scan.txt")          # | inside quotes
    assert not _blocked("echo 'safe; not a chain'")                # ; inside quotes
    assert not _blocked("echo '$(whoami)'")                        # $() disabled by single quotes


# ── blocked: chaining + substitution ───────────────────────────────────────────

def test_semicolon_chain_blocked():
    assert _blocked("nmap example.com; rm -rf /tmp/x")


def test_and_or_chains_blocked():
    assert _blocked("nmap example.com && curl http://evil.test")
    assert _blocked("nmap example.com || whoami")


def test_command_substitution_blocked():
    assert _blocked("nmap $(cat targets.txt)")
    assert _blocked("ping `hostname`")
    assert _blocked('echo "$(rm -rf x)"')                          # $() still runs in double quotes


def test_process_substitution_blocked():
    assert _blocked("diff <(curl a.example.com) <(curl b.example.com)")


def test_newline_second_statement_blocked():
    assert _blocked("nmap example.com\nrm -rf /tmp/x")


def test_background_chain_blocked():
    assert _blocked("sleep 100 & rm -rf /tmp/x")


def test_lint_surfaces_chaining():
    from src.safeguards.command_lint import lint_command
    assert any("chaining" in i or "substitution" in i or "one command per step" in i
               for i in lint_command("nmap example.com; rm x"))


# ── executor gating: containment applies to UNATTENDED runs only ────────────────

def _seed_and_run(tmp_path, monkeypatch, command, *, unattended):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")
    monkeypatch.setattr("src.safeguards.executor.source_ip", lambda: None)  # no network echo

    async def go():
        return "".join([chunk async for chunk in executor.stream_command(
            command, "e1", "operator", {}, unattended=unattended)])
    return asyncio.run(go())


def test_chaining_blocked_when_unattended(tmp_path, monkeypatch):
    out = _seed_and_run(tmp_path, monkeypatch, "echo hi; echo bye", unattended=True)
    assert "[BLOCKED]" in out and "one command per step" in out


def test_chaining_allowed_for_interactive_operator(tmp_path, monkeypatch):
    # An operator command (unattended=False) is not subject to chaining containment.
    out = _seed_and_run(tmp_path, monkeypatch, "echo hi; echo bye", unattended=False)
    assert "one command per step" not in out
