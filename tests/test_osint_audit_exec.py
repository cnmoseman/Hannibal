"""OSINT subprocess audit logging — every passive/active recon tool spawn is
recorded to the audit trail via the create_subprocess_exec wrapper."""
from __future__ import annotations

import asyncio

import pytest

from src import database
from src.osint import audit_exec
from src.safeguards import audit_trail


@pytest.fixture
def db(tmp_path, monkeypatch):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    # Keep the egress lookup offline/deterministic.
    monkeypatch.setattr("src.safeguards.executor.public_egress_ip", lambda *a, **k: "9.9.9.9")
    # Don't actually spawn a process — stand in a dummy the wrapper returns unchanged.
    sentinel = object()

    async def fake_spawn(*args, **kwargs):
        return sentinel

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    return sentinel


def _rows():
    with database.get_conn() as c:
        return c.execute("SELECT * FROM audit_log ORDER BY id").fetchall()


def test_records_argv_within_context(db):
    async def go():
        with audit_exec.audit_context("e1", "osint-passive"):
            proc = await audit_exec.create_subprocess_exec(
                "theHarvester", "-d", "acme.com", "-b", "crtsh", target="acme.com")
        assert proc is db  # returns the real proc unchanged

    asyncio.run(go())
    rows = _rows()
    assert len(rows) == 1
    r = dict(rows[0])
    assert r["event_type"] == "executed"
    assert r["agent_name"] == "osint-passive"
    assert r["command"] == "theHarvester -d acme.com -b crtsh"
    assert r["target"] == "acme.com"
    assert r["source_ip"] == "9.9.9.9"
    assert r["output"] is None and r["exit_code"] is None


def test_no_record_outside_context(db):
    async def go():
        await audit_exec.create_subprocess_exec("whoami")

    asyncio.run(go())
    assert _rows() == []


def test_context_propagates_into_child_tasks(db):
    """Tools fanned out via asyncio tasks (theHarvester per-source) inherit the
    engagement context set by the runner."""
    async def one(src):
        await audit_exec.create_subprocess_exec("theHarvester", "-b", src)

    async def go():
        with audit_exec.audit_context("e1", "osint-passive"):
            await asyncio.gather(*(asyncio.create_task(one(s)) for s in ("a", "b", "c")))

    asyncio.run(go())
    assert len(_rows()) == 3


def test_records_keyed_api_call_within_context(db):
    """Keyed/enrichment API calls (Shodan/Censys/…) reach the trail over httpx,
    which the subprocess wrapper can't see — record_api_call closes that gap."""
    async def go():
        with audit_exec.audit_context("e1", "osint-passive"):
            await audit_exec.record_api_call(
                "shodan", "https://api.shodan.io/shodan/host/1.2.3.4", target="1.2.3.4")

    asyncio.run(go())
    rows = _rows()
    assert len(rows) == 1
    r = dict(rows[0])
    assert r["event_type"] == "executed"
    assert r["agent_name"] == "osint-passive"
    assert r["command"] == "shodan API https://api.shodan.io/shodan/host/1.2.3.4"
    assert r["target"] == "1.2.3.4"
    assert r["source_ip"] == "9.9.9.9"


def test_api_call_no_record_outside_context(db):
    async def go():
        await audit_exec.record_api_call("shodan", "https://api.shodan.io/x", target="1.2.3.4")

    asyncio.run(go())
    assert _rows() == []


def test_api_call_failure_never_raises(db, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(audit_trail, "record_osint_command", boom)

    async def go():
        with audit_exec.audit_context("e1", "osint-passive"):
            await audit_exec.record_api_call("censys", "https://search.censys.io/x", target="1.2.3.4")

    asyncio.run(go())  # must not raise despite the audit error


def test_logging_failure_never_breaks_spawn(db, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(audit_trail, "record_osint_command", boom)

    async def go():
        with audit_exec.audit_context("e1", "osint-active"):
            return await audit_exec.create_subprocess_exec("nmap", "-sV", "acme.com")

    proc = asyncio.run(go())
    assert proc is db  # spawn still succeeded despite the audit error


def test_run_with_timeout_reaps_child_on_cancel():
    """Operator Halt / client disconnect cancels the run mid-flight; run_with_timeout
    must kill + reap its child (and thus any daemon it forked) rather than orphan it —
    the likely cause of leaked amass daemons (audit M13). No db fixture: this spawns a
    real `sleep` and needs the un-monkeypatched asyncio spawn."""
    import unittest.mock as _mock

    captured: dict = {}

    async def go():
        real = asyncio.create_subprocess_exec

        async def capture(*args, **kwargs):
            proc = await real(*args, **kwargs)
            captured["proc"] = proc
            return proc

        # run_with_timeout spawns through asyncio.create_subprocess_exec — intercept
        # to grab the child handle so we can assert it was reaped.
        with _mock.patch.object(asyncio, "create_subprocess_exec", capture):
            task = asyncio.ensure_future(
                audit_exec.run_with_timeout(
                    "sleep", "30", timeout=30,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL))
            await asyncio.sleep(0.2)                 # let the child actually spawn
            assert "proc" in captured, "child was never spawned"
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        return captured["proc"]

    proc = asyncio.run(go())
    assert proc.returncode is not None              # killed + reaped, not orphaned


def test_run_with_timeout_reaps_child_on_timeout():
    """On timeout the child is killed + reaped and asyncio.TimeoutError propagates (M13)."""
    import unittest.mock as _mock

    captured: dict = {}

    async def go():
        real = asyncio.create_subprocess_exec

        async def capture(*args, **kwargs):
            proc = await real(*args, **kwargs)
            captured["proc"] = proc
            return proc

        with _mock.patch.object(asyncio, "create_subprocess_exec", capture):
            with pytest.raises(asyncio.TimeoutError):
                await audit_exec.run_with_timeout(
                    "sleep", "30", timeout=0.2,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL)
        return captured["proc"]

    proc = asyncio.run(go())
    assert proc.returncode is not None              # killed + reaped on timeout
