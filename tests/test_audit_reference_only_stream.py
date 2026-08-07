"""Audit M14: drive stream_command END-TO-END for a reference-only binary and confirm
it yields [BLOCKED] and never reaches a subprocess. The existing reference-only tests
only re-implement the registry check, so a refactor removing the guard in
stream_command would pass them while making mimikatz-class binaries runnable."""
import asyncio

import src.database as db
from src.config import AppConfig, ExecutionConfig
from src.safeguards import executor


def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")


async def _collect(cmd):
    out = []
    async for chunk in executor.stream_command(cmd, "e1", "operator", {}, unattended=False):
        out.append(chunk)
    return "".join(out)


def test_reference_only_binary_blocked_in_stream_command(tmp_path, monkeypatch):
    _seed(tmp_path)
    monkeypatch.setattr(executor, "get_config",
                        lambda: AppConfig(execution=ExecutionConfig(require_approval=False)))
    monkeypatch.setattr(executor, "source_ip", lambda: "203.0.113.9")
    monkeypatch.setattr(executor.tool_registry, "non_runnable_binaries", lambda: {"mimikatz"})

    # No network target → passes the scope gate and reaches the reference-only guard.
    out = asyncio.run(_collect("mimikatz coffee"))
    assert "[BLOCKED]" in out
    assert "reference-only" in out
    assert "[exit code" not in out          # never spawned a subprocess
