"""W3 — intra-stage concurrency (batch) path for the L3 autopilot.

These cover the batch fan-out that step_batch()/_run_parallel() add on top of the serial step():
the safety gates run on EVERY batched command (lint/tier/scope), results fold in SUBMISSION
order regardless of completion order, the step/stage caps still bound a batch, the failure
threshold still stops the run, and — the regression that shipped undetected — an operator Halt
mid-batch tears down ALL in-flight subprocesses instead of orphaning them.

The LLM selectors, executor, and clock are injected stubs; classify() and scope_gate are real.
"""
from __future__ import annotations

import asyncio

import pytest

import src.database as db
from src.autopilot import driver, findings as F
from src.autopilot.classify import STAGES
from src.autopilot.loop import AutopilotRun, RunConfig, RunStatus
from src.common.fanout import as_completed_bounded
from src.tools.schema import ToolDefinition

SCOPE = {"domains": ["target.local"], "ips": [], "cidrs": [], "time_window": None}
STAGE0 = STAGES[0]  # the run's first stage; batch candidates are drawn from its tools
IN = "http://target.local"
_NO_LINT = lambda c: []


def _tool(name, tier=1, stage=STAGE0):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier)


class _Exec:
    """Sync stub executor; records calls, configurable exit code."""
    def __init__(self, exit_code=0):
        self._exit_code = exit_code
        self.calls = []

    def __call__(self, command):
        self.calls.append(command)
        return type("R", (), {"exit_code": self._exit_code, "output": "boom"})()


def _batch(*calls):
    """Batch selector returning the next scripted list per call, then [] (advance)."""
    q = list(calls)

    def select(stage, allowed_tools, context):
        return q.pop(0) if q else []
    return select


def _run(*, select_batch, execute, tools, select_step=None, **cfg):
    scope = {**SCOPE, "domains": list(SCOPE["domains"]), "ips": [], "cidrs": []}
    return AutopilotRun(
        RunConfig(engagement_id="e", target="target.local", scope_json=scope, **cfg),
        select_step=select_step or (lambda s, a, c: None),
        select_batch=select_batch, execute=execute, now=lambda: 0.0, lint=_NO_LINT, tools=tools,
    )


# ---- gates run on every batched command --------------------------------------

async def test_batch_runs_independent_tier1_and_counts_each():
    ex = _Exec()
    cmds = [f"tool{c} {IN}" for c in "abc"]
    run = _run(select_batch=_batch(cmds), execute=ex, tools=[_tool(f"tool{c}") for c in "abc"])
    events = await run.step_batch()
    assert [e.command for e in events] == cmds          # submission order
    assert all(e.kind == "executed" for e in events)
    assert run.step_count == 3 and run._stage_step_count == 3   # each concurrent cmd counted
    assert set(ex.calls) == set(cmds)


async def test_batch_folds_in_submission_order_despite_completion_order():
    """A real async executor finishes the commands in REVERSE order; the fold must still be
    submission order so findings ordering/attribution is deterministic."""
    done_order = []
    delays = {"toola": 0.03, "toolb": 0.02, "toolc": 0.01}

    async def ex(cmd):
        await asyncio.sleep(delays[cmd.split()[0]])
        done_order.append(cmd.split()[0])
        return type("R", (), {"exit_code": 0, "output": "o"})()

    cmds = [f"tool{c} {IN}" for c in "abc"]
    run = _run(select_batch=_batch(cmds), execute=ex, tools=[_tool(f"tool{c}") for c in "abc"])
    events = await run.step_batch()
    assert [e.command for e in events] == cmds          # submission order in the fold
    assert done_order == ["toolc", "toolb", "toola"]    # completion order was the reverse


async def test_batch_stops_prefix_at_tier2_and_does_not_fan_out():
    """A Tier-2 candidate must never enter _run_parallel. A leading Tier-2 empties the prefix,
    so it routes through the untouched serial step() and pauses for confirm — nothing executes."""
    ex = _Exec()
    t2 = f"toolx {IN}"
    run = _run(select_batch=_batch([t2, f"toola {IN}"]),
               select_step=lambda s, a, c: t2, execute=ex, engagement_type="pentest",
               tools=[_tool("toolx", tier=2), _tool("toola")])
    events = await run.step_batch()
    assert run.status == RunStatus.PAUSED_CONFIRM
    assert events[0].pause_kind == "tier2"
    assert ex.calls == []                               # tier-2 not run, no fan-out


async def test_batch_excludes_scope_blocked_candidate():
    """An out-of-scope command truncates the eligible prefix and is never executed; the clean
    leading Tier-1 commands still fan out."""
    ex = _Exec()
    cmds = [f"toola {IN}", f"toolb {IN}", "toolc http://evil.com"]
    run = _run(select_batch=_batch(cmds), execute=ex, tools=[_tool(f"tool{c}") for c in "abc"])
    events = await run.step_batch()
    assert set(ex.calls) == {f"toola {IN}", f"toolb {IN}"}
    assert "toolc http://evil.com" not in ex.calls
    assert run.step_count == 2


async def test_batch_respects_stage_step_cap_budget():
    """A 4-candidate batch under stage_step_cap=2 runs only 2 — the batch length is capped by the
    remaining per-stage budget, so a burst can't exceed the caps."""
    ex = _Exec()
    cmds = [f"tool{c} {IN}" for c in "abcd"]
    run = _run(select_batch=_batch(cmds), execute=ex, stage_step_cap=2, stage_concurrency=4,
               tools=[_tool(f"tool{c}") for c in "abcd"])
    await run.step_batch()
    assert run._stage_step_count == 2 and run.step_count == 2
    assert len(ex.calls) == 2


async def test_batch_stops_on_failure_threshold_in_submission_order():
    """Consecutive failures fold in submission order; hitting the threshold stops the run ERROR.
    The whole batch already executed concurrently, so every result is still folded (findings/
    facts/step counts preserved) rather than dropped, and one terminal stop marker — tagged with
    the command that tripped the threshold — is appended last."""
    ex = _Exec(exit_code=1)
    cmds = [f"tool{c} {IN}" for c in "abc"]
    run = _run(select_batch=_batch(cmds), execute=ex, failure_threshold=2,
               tools=[_tool(f"tool{c}") for c in "abc"])
    events = await run.step_batch()
    assert run.status == RunStatus.ERROR and run.stop_reason == "repeated_failures"
    # every already-executed command is folded — nothing dropped (the bug was dropping toolc)
    executed = [e.command for e in events if e.kind == "executed"]
    assert executed == [f"toola {IN}", f"toolb {IN}", f"toolc {IN}"]
    assert run.step_count == 3                                  # all three really ran → all counted
    # terminal stop marker last, carrying the command that tripped the threshold (the 2nd failure)
    assert events[-1].command == f"toolb {IN}" and events[-1].status == RunStatus.ERROR


# ---- halt teardown: the regression the verifier caught -----------------------

@pytest.fixture
def db_run(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e','Acme','{}','active','now','now')")
    return F.create_run_record("e", target="target.local", engagement_type="pentest")


def _emitter():
    events = []

    async def emit(payload):
        events.append(payload)
    emit.events = events
    return emit


async def test_halt_cancels_all_in_flight_batch_subprocesses(db_run):
    """Operator Halt during a concurrent batch must kill EVERY in-flight subprocess, not just
    orphan the pending ones. Before the as_completed_bounded cancellation teardown, the batched
    scanners kept running against the target after HALT (asyncio.wait orphans its pending
    futures). Assert both batched commands are cancelled and neither completes."""
    started, completed = [], []
    release = asyncio.Event()

    async def slow_exec(command):
        started.append(command)
        await release.wait()          # hang like a long-running scanner
        completed.append(command)
        return type("R", (), {"exit_code": 0, "output": "o"})()

    cmds = [f"toola {IN}", f"toolb {IN}"]
    run = AutopilotRun(
        RunConfig(engagement_id="e", target="target.local", scope_json=SCOPE,
                  engagement_type="pentest"),
        select_step=lambda s, a, c: None, select_batch=lambda s, a, c: cmds,
        execute=slow_exec, now=lambda: 0.0, lint=_NO_LINT,
        tools=[_tool("toola"), _tool("toolb")],
    )
    emit = _emitter()
    task = asyncio.create_task(driver.drive(db_run, run, distill=lambda c, o: None, emit=emit))
    for _ in range(200):              # wait until BOTH children are in-flight
        if len(started) >= 2:
            break
        await asyncio.sleep(0.005)
    assert len(started) == 2          # the batch fanned out concurrently

    task.cancel()                     # operator halt cancels the driving task
    with pytest.raises(asyncio.CancelledError):
        await task
    await driver.halt(db_run, run, emit=emit)

    assert run.status == RunStatus.HALTED
    assert completed == []            # BOTH in-flight commands torn down, neither finished
    release.set()                     # let the cancelled coroutines unwind


async def test_as_completed_bounded_cancels_pending_on_consumer_cancellation():
    """Unit-level guard on the fix: when the consumer of as_completed_bounded is cancelled, every
    still-in-flight task is cancelled (not orphaned). This is the primitive-level root cause of
    the halt bug above."""
    cancelled = []

    async def worker(i):
        try:
            await asyncio.Event().wait()      # never completes on its own
        except asyncio.CancelledError:
            cancelled.append(i)
            raise

    async def consume():
        async for _ in as_completed_bounded((worker(i) for i in range(4)), limit=4):
            pass

    t = asyncio.create_task(consume())
    await asyncio.sleep(0.02)                 # let all 4 workers reach their await
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert sorted(cancelled) == [0, 1, 2, 3]  # every in-flight task cancelled, none orphaned


# ── W3/W4 composition: the batch path must not waste an LLM call ────────────────

def _cfg(**kw):
    scope = {**SCOPE, "domains": list(SCOPE["domains"]), "ips": [], "cidrs": []}
    return RunConfig(engagement_id="e", target="target.local", scope_json=scope,
                     engagement_type="pentest", **kw)


async def test_batch_path_uses_chain_first_and_skips_llm_selector():
    """On the batch path (the only path drive() uses in production), a chainable step must run via
    the deterministic chainer and consult NEITHER LLM selector — else W4's whole savings are lost."""
    ex = _Exec()
    batch_calls, step_calls = [], []

    def spy_batch(stage, allowed, ctx):
        batch_calls.append(stage)
        return [f"toolb {IN}"]

    def spy_step(stage, allowed, ctx):
        step_calls.append(stage)
        return None

    run = AutopilotRun(
        _cfg(), select_step=spy_step, select_batch=spy_batch,
        chain=lambda s, a, f: f"toola {IN}",         # facts imply the next command
        execute=ex, now=lambda: 0.0, lint=_NO_LINT, tools=[_tool("toola"), _tool("toolb")])
    events = await run.step_batch()
    assert [e.command for e in events] == [f"toola {IN}"]   # the chained command ran
    assert events[0].selected_by == "chain"
    assert batch_calls == [] and step_calls == []           # NO LLM selection call spent
    assert ex.calls == [f"toola {IN}"] and run.step_count == 1


async def test_single_eligible_batch_command_runs_without_reselecting():
    """When the batch selector yields exactly one clean Tier-1 command, run it directly — do not
    discard it and re-enter step(), which would spend a SECOND LLM select_step call."""
    ex = _Exec()
    step_calls = []

    def spy_step(stage, allowed, ctx):
        step_calls.append(stage)
        return None

    run = AutopilotRun(
        _cfg(), select_step=spy_step, select_batch=lambda s, a, c: [f"toola {IN}"],
        chain=None, execute=ex, now=lambda: 0.0, lint=_NO_LINT, tools=[_tool("toola")])
    events = await run.step_batch()
    assert [e.command for e in events] == [f"toola {IN}"]
    assert events[0].selected_by == "llm"
    assert step_calls == []                                 # serial selector NOT re-consulted
    assert run.step_count == 1
