"""Slice 6 — the driving loop that turns the crank on a started run.

drive() steps an AutopilotRun until it pauses or terminates, distilling a finding from each
executed step (cite-or-omit via the injected distill), persisting findings, finishing the
run record, and emitting wire events for the WebSocket to forward. confirm_and_continue()
runs a paused Tier-2 step then resumes.
"""
from __future__ import annotations

import asyncio

import pytest

import src.database as db
from src.autopilot import driver, findings as F
from src.autopilot.loop import AutopilotRun, RunConfig, RunStatus
from src.tools.schema import ToolDefinition

SCOPE = {"domains": ["target.local"], "ips": [], "cidrs": [], "time_window": None}


def _tool(name, stage, tier):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier)


class _Exec:
    def __init__(self, exit_code=0):
        self._exit_code = exit_code
        self.calls = []

    def __call__(self, command):
        self.calls.append(command)
        return type("R", (), {"exit_code": self._exit_code, "output": "raw tool output"})()


def _selector(script):
    def select(stage, allowed_tools, context):
        q = script.get(stage, [])
        return q.pop(0) if q else None
    return select


def _emitter():
    events = []
    async def emit(payload):
        events.append(payload)
    emit.events = events
    return emit


@pytest.fixture
def db_run(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")
    run_id = F.create_run_record("e1", target="target.local", engagement_type="pentest")
    return run_id


def _make_run(script, exec_=None, engagement_type="pentest", tools=None):
    return AutopilotRun(
        RunConfig(engagement_id="e1", target="target.local", scope_json=SCOPE,
                  engagement_type=engagement_type),
        select_step=_selector(script), execute=exec_ or _Exec(),
        now=lambda: 0.0, lint=lambda c: [],
        tools=tools or [_tool("whatweb", "fingerprint", 1)],
    )


async def test_drive_distills_and_persists_findings(db_run):
    run = _make_run({"fingerprint": ["whatweb http://target.local"]})
    emit = _emitter()
    distilled = {"title": "Apache 2.4", "severity": "info", "target": "target.local",
                 "evidence": "raw tool output", "description": "server banner"}
    status = await driver.drive(db_run, run, distill=lambda c, o: distilled, emit=emit)

    assert status == "done"
    rows = F.get_run_findings(db_run)
    assert len(rows) == 1 and rows[0]["title"] == "Apache 2.4"
    kinds = [e.get("type") for e in emit.events]
    assert "auto_finding" in kinds and "auto_done" in kinds
    # run record marked done
    assert F.get_run(db_run)["status"] == "done"


async def test_drive_records_no_finding_when_distill_returns_none(db_run):
    run = _make_run({"fingerprint": ["whatweb http://target.local"]})
    emit = _emitter()
    status = await driver.drive(db_run, run, distill=lambda c, o: None, emit=emit)
    assert status == "done"
    assert F.get_run_findings(db_run) == []
    assert "auto_finding" not in [e.get("type") for e in emit.events]


async def test_drive_pauses_on_tier2_without_executing(db_run):
    ex = _Exec()
    run = _make_run({"exploit": ["sqlmap -u http://target.local/p?id=1 --batch"]},
                    exec_=ex, tools=[_tool("sqlmap", "exploit", 2)])
    emit = _emitter()
    status = await driver.drive(db_run, run, distill=lambda c, o: None, emit=emit)
    assert status == "paused"
    assert ex.calls == []
    assert "auto_paused" in [e.get("type") for e in emit.events]
    # not finished yet
    assert F.get_run(db_run)["status"] == "running"


async def test_confirm_and_continue_runs_paused_step_then_finishes(db_run):
    ex = _Exec()
    run = _make_run({"exploit": ["sqlmap -u http://target.local/p?id=1 --batch"]},
                    exec_=ex, tools=[_tool("sqlmap", "exploit", 2)])
    emit = _emitter()
    await driver.drive(db_run, run, distill=lambda c, o: None, emit=emit)
    assert run.status == RunStatus.PAUSED_CONFIRM

    distilled = {"title": "SQLi", "severity": "high", "target": "t",
                 "evidence": "raw tool output", "description": "d"}
    status = await driver.confirm_and_continue(db_run, run, distill=lambda c, o: distilled, emit=emit)
    assert status == "done"
    assert ex.calls == ["sqlmap -u http://target.local/p?id=1 --batch"]
    assert len(F.get_run_findings(db_run)) == 1


async def test_halt_marks_run_halted(db_run):
    run = _make_run({"fingerprint": ["whatweb http://target.local"]})
    emit = _emitter()
    status = await driver.halt(db_run, run, emit=emit)
    assert status == "halted"
    assert F.get_run(db_run)["status"] == "halted"
    assert "auto_done" in [e.get("type") for e in emit.events]


async def test_halt_cancels_an_in_flight_step(db_run):
    """Mirrors the WS handler: a long step is cancelled by halt, so the run ends HALTED
    promptly and the in-flight command never completes (no waiting out a 5-min nmap)."""
    started = asyncio.Event()
    release = asyncio.Event()
    completed: list[str] = []

    async def slow_exec(command):
        started.set()
        await release.wait()  # hang like a long-running nmap
        completed.append(command)
        return type("R", (), {"exit_code": 0, "output": "o"})()

    run = AutopilotRun(
        RunConfig(engagement_id="e1", target="target.local", scope_json=SCOPE,
                  engagement_type="pentest"),
        select_step=_selector({"fingerprint": ["whatweb http://target.local"]}),
        execute=slow_exec, now=lambda: 0.0, lint=lambda c: [],
        tools=[_tool("whatweb", "fingerprint", 1)],
    )
    emit = _emitter()
    task = asyncio.create_task(driver.drive(db_run, run, distill=lambda c, o: None, emit=emit))
    await asyncio.wait_for(started.wait(), timeout=1)  # now inside the in-flight step

    # Operator halt: cancel the driving task, then mark the run halted.
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await driver.halt(db_run, run, emit=emit)

    assert run.status == RunStatus.HALTED
    assert completed == []  # the hung command was interrupted, never finished
    assert F.get_run(db_run)["status"] == "halted"
    assert "auto_done" in [e.get("type") for e in emit.events]
    release.set()  # let the cancelled coroutine unwind
