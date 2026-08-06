"""Operator scope-enforcement toggle (execution.enforce_scope).

When off, an OPERATOR command (attended) runs against an out-of-scope target — with a
[SCOPE OFF] banner in the stream, not [BLOCKED]. The autonomous engine (unattended=True)
stays gated regardless of the flag: it can never bypass scope from here.
"""
import asyncio

import src.database as db
from src.config import AppConfig, ExecutionConfig
from src.safeguards import executor


def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        # Empty scope → every network target is out of scope.
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")


def _cfg(enforce_scope):
    # require_approval off so an allowed/bypassed command runs to completion in-test.
    return AppConfig(execution=ExecutionConfig(enforce_scope=enforce_scope,
                                               require_approval=False))


def _patch(monkeypatch, enforce_scope):
    monkeypatch.setattr(executor, "get_config", lambda: _cfg(enforce_scope))
    monkeypatch.setattr(executor, "source_ip", lambda: "203.0.113.9")  # no network in tests


async def _collect(monkeypatch, *, enforce_scope, unattended):
    _patch(monkeypatch, enforce_scope)
    # `echo` never connects anywhere; the gate still extracts the out-of-scope hostname.
    cmd = "echo hitting http://evil.example.com"
    out = []
    async for chunk in executor.stream_command(cmd, "e1", "operator", {}, unattended=unattended):
        out.append(chunk)
    return "".join(out)


def test_operator_out_of_scope_runs_when_enforcement_off(tmp_path, monkeypatch):
    _seed(tmp_path)
    out = asyncio.run(_collect(monkeypatch, enforce_scope=False, unattended=False))
    assert "[BLOCKED]" not in out
    assert "[SCOPE OFF]" in out
    assert "evil.example.com" in out
    assert "[exit code: 0]" in out          # the echo actually ran


def test_operator_out_of_scope_blocked_when_enforcement_on(tmp_path, monkeypatch):
    _seed(tmp_path)
    out = asyncio.run(_collect(monkeypatch, enforce_scope=True, unattended=False))
    assert "[BLOCKED]" in out
    assert "[exit code: 0]" not in out       # never executed


def test_unattended_stays_gated_even_when_flag_off(tmp_path, monkeypatch):
    _seed(tmp_path)
    # Flag says off, but the autonomous engine must never bypass scope.
    out = asyncio.run(_collect(monkeypatch, enforce_scope=False, unattended=True))
    assert "[BLOCKED]" in out
    assert "[SCOPE OFF]" not in out
    assert "[exit code: 0]" not in out
