"""Recon Engine run caps (ADR R6) — enforcement in the driver, the stage runners and the run manager.

A run that hits a cap ends 'capped': in-flight work is cancelled, the record is finished
'capped:<cap>', a terminal recon_done{status:'capped', cap, detail} is emitted and the run is pruned,
with the funnel left as persisted. Everything is driven through injected seams / monkeypatched stage
runners, so the tests stay offline — no DB, no network, no real probe. The pure cap policy is in
test_recon_caps.py.
"""
from __future__ import annotations

import asyncio

import pytest

from src.osint.active_funnel import stages as S
from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import driver as D
from src.recon import manager as M
from src.recon import runners as R
from src.recon.autonomy import Autonomy
from src.recon.caps import CapExceeded, CapTracker, MeteredEmit, RunCaps


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


async def _noop_seed(engagement_id, target, funnel, *, emit):
    return 0


async def _noop_attr(engagement_id, target, *, emit):
    return {"candidates": 0, "owned": 0, "asns": 0}


def _funnel(n: int, stage: Stage = Stage.SEED) -> Funnel:
    f = Funnel("eng-1")
    for i in range(n):
        f.nodes[f"h{i}"] = Node(f"h{i}", NodeType.HOST, stage=stage)
    return f


def _registered(caps: RunCaps, level=Autonomy.AUTO_WITHIN_SCOPE, **tracker_kw):
    """A run registered in an isolated registry (a cap only finalizes a run that is still live)."""
    reg = M.ReconManager()
    run = M.ReconRun(run_id="r", engagement_id="eng-1", level=level, select_top_n=5,
                     tracker=CapTracker(caps, **tracker_kw))
    reg.register(run)
    return run, reg


class _Harness:
    """Injected seams for M.drive/M.advance around the REAL driver: a recording persist + finisher,
    and a runner factory whose run_stage is supplied per test."""
    def __init__(self, funnel, run_stage=None):
        self.funnel = funnel
        self.persists = 0
        self.finished: list[tuple[str, str]] = []
        self.stages: list[Stage] = []
        self._run_stage = run_stage

    async def load(self, _eng):
        return self.funnel

    async def persist(self, _funnel):
        self.persists += 1

    def finish(self, rid, *, status):
        self.finished.append((rid, status))

    def runners(self, _emit):
        async def run_stage(stage, funnel, only=None):
            self.stages.append(stage)
            if self._run_stage is not None:
                await self._run_stage(stage, funnel)
        async def run_select(funnel, top_n):  # pragma: no cover - capped before SELECT
            pass
        return run_stage, run_select

    async def drive_fn(self, funnel, **kw):
        kw["persist"] = self.persist           # keep the real driver off the DB
        return await D.drive_recon(funnel, **kw)

    def kw(self, reg, build_runners=None):
        return dict(load_funnel=self.load, build_runners=build_runners or self.runners,
                    drive_fn=self.drive_fn, seed_phase=_noop_seed, attr_phase=_noop_attr,
                    finish=self.finish, registry=reg)


# ── driver: the guard runs before a stage is run OR paused for ───────────────────
async def test_driver_guard_stops_before_running_a_stage():
    ran = []
    async def run_stage(stage, funnel):
        ran.append(stage)
    def guard(stage, funnel):
        raise CapExceeded("hosts", "too many")
    events, emit = _emitter()
    with pytest.raises(CapExceeded):
        await D.drive_recon(_funnel(2), level="auto-within-scope", run_stage=run_stage,
                            run_select=None, emit=emit, persist=None, guard=guard)
    assert ran == [] and events == []        # nothing ran, nothing emitted by the driver


async def test_driver_guard_stops_before_pausing_for_approval():
    def guard(stage, funnel):
        raise CapExceeded("time", "out of time")
    events, emit = _emitter()
    with pytest.raises(CapExceeded):
        await D.drive_recon(_funnel(2), level="approve-per-phase", run_stage=None,
                            run_select=None, emit=emit, persist=None, guard=guard)
    assert events == []                      # no recon_paused: a capped run never asks for approval


async def test_driver_without_guard_is_unchanged():
    events, emit = _emitter()
    status = await D.drive_recon(_funnel(2), level="approve-per-phase", run_stage=None,
                                 run_select=None, emit=emit, persist=None)
    assert status == "paused"
    assert events == [{"type": "recon_paused", "pause_kind": "stage", "stage": "resolve"}]


async def test_run_stage_live_cap_persists_without_recon_error():
    persists = []
    async def persist(f):
        persists.append(f)
    async def body():
        raise CapExceeded("requests", "budget spent")
    events, emit = _emitter()
    with pytest.raises(CapExceeded):
        await D.run_stage_live(body, "liveness", emit=emit, persist=persist, funnel="F")
    assert persists == ["F"]                 # partial stage work is kept, exactly like a crash
    assert [e["type"] for e in events] == ["recon_stage"]   # start only — no recon_error for a cap


# ── manager: host cap ────────────────────────────────────────────────────────────
async def test_drive_host_cap_ends_run_capped_before_any_active_stage():
    run, reg = _registered(RunCaps.of(max_hosts=3))
    h = _Harness(_funnel(4))
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, **h.kw(reg))
    assert status == "capped" and run.status == "capped" and run.cap == "hosts"
    assert h.stages == []                                  # no active stage ran: no target traffic
    assert h.finished == [("r", "capped:hosts")]           # record finished once, naming the cap
    assert events[-1]["type"] == "recon_done" and events[-1]["status"] == "capped"
    assert events[-1]["cap"] == "hosts" and "4 hosts" in events[-1]["detail"]
    assert sum(e["type"] == "recon_done" for e in events) == 1   # exactly one terminal frame
    assert reg.get("r") is None                            # pruned — the engagement isn't wedged
    assert len(h.funnel.nodes) == 4                        # the funnel is left intact for a later run


async def test_drive_host_cap_within_limit_runs_normally():
    run, reg = _registered(RunCaps.of(max_hosts=4))
    async def advance_all(stage, funnel):
        for n in funnel.nodes.values():
            n.advance_to(stage)
    h = _Harness(_funnel(4), run_stage=advance_all)
    events, emit = _emitter()

    def factory(e):
        run_stage, _ = h.runners(e)
        async def run_select(funnel, top_n):
            for n in funnel.nodes.values():
                n.advance_to(Stage.SELECT)
        return run_stage, run_select

    status = await M.drive(run, emit=emit, **h.kw(reg, build_runners=factory))
    assert status == "done"
    assert h.stages == [Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT]
    assert h.finished == [("r", "done")]
    assert events[-1] == {"type": "recon_done", "status": "done"}   # the done frame is unchanged


async def test_advance_host_cap_blocks_the_approved_stage():
    run, reg = _registered(RunCaps.of(max_hosts=1), level=Autonomy.APPROVE_PER_PHASE)
    h = _Harness(_funnel(2))
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, persist=h.persist, **h.kw(reg))
    assert status == "capped" and run.cap == "hosts"
    assert h.stages == []                    # operator approval can't push a run past a cap
    assert h.finished == [("r", "capped:hosts")]


# ── manager: time cap ────────────────────────────────────────────────────────────
async def test_time_cap_cancels_in_flight_stage():
    cancelled = []
    async def slow(stage, funnel):
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.append(stage)          # the same cancellation a Halt delivers
            raise
    # RunCaps built directly (unclamped) so the deadline is test-sized.
    run, reg = _registered(RunCaps(time_cap_secs=0.05))
    h = _Harness(_funnel(1), run_stage=slow)
    events, emit = _emitter()
    status = await asyncio.wait_for(M.drive(run, emit=emit, **h.kw(reg)), timeout=5)
    assert status == "capped" and run.cap == "time"
    assert cancelled == [Stage.RESOLVE]
    assert h.finished == [("r", "capped:time")]
    assert events[-1]["type"] == "recon_done" and events[-1]["cap"] == "time"
    assert not any(e["type"] == "recon_error" for e in events)   # a cap is not a stage error
    assert reg.get("r") is None


async def test_time_cap_already_spent_caps_before_any_work():
    run, reg = _registered(RunCaps.of(time_cap_secs=60), level=Autonomy.APPROVE_PER_PHASE,
                           driving=100.0)                           # 100s already driven > 60s cap
    loaded = []
    h = _Harness(_funnel(1))
    async def load(eng):
        loaded.append(eng)
        return h.funnel
    kw = h.kw(reg); kw["load_funnel"] = load
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, persist=h.persist, **kw)
    assert status == "capped" and run.cap == "time"
    assert loaded == [] and h.stages == []   # a run that has used up its run time does no more work
    assert h.finished == [("r", "capped:time")]


async def test_cap_never_overwrites_a_run_that_already_finished():
    # The run finished + pruned itself (not registered): a late cap must not flip its record.
    reg = M.ReconManager()
    run = M.ReconRun(run_id="r", engagement_id="eng-1", level=Autonomy.AUTO_WITHIN_SCOPE,
                     select_top_n=5, status="done")
    finished = []
    events, emit = _emitter()
    out = await M._capped(run, CapExceeded("time", "late"), emit,
                          finish=lambda rid, *, status: finished.append(status), registry=reg)
    assert out == "done" and finished == [] and events == []


# ── stage runners: footprint + consecutive-failure caps, metered mid-stage ───────
async def test_request_cap_trips_mid_stage_and_keeps_partial_progress(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def fake_resolve(funnel, *, governor=None, rerun=False, only=None):
        for n in list(funnel.nodes.values()):
            governor.sent += 2
            n.advance_to(Stage.RESOLVE)
            yield {"node": n.value, "stage": "resolve", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_resolve", fake_resolve)

    run, reg = _registered(RunCaps.of(max_requests=4))
    h = _Harness(_funnel(5))
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, **h.kw(reg, build_runners=R.build_recon_runners))
    assert status == "capped" and run.cap == "requests"
    assert h.finished == [("r", "capped:requests")]
    assert h.funnel.total_requests == 4          # footprint folded into the funnel meter
    assert run.tracker.requests == 4
    assert h.persists == 1                       # the partial stage was persisted
    done = [n for n in h.funnel.nodes.values() if n.stage is Stage.RESOLVE]
    assert len(done) == 2                        # stopped after the 2nd host, 3 hosts untouched
    assert not any(e.get("type") == "recon_error" for e in events)


async def test_consecutive_failure_cap_trips_on_runner_warnings(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def flaky(funnel, *, governor=None, rerun=False, only=None):
        for i in range(10):
            yield {"type": "warning", "message": f"probe batch {i} timed out"}
    monkeypatch.setattr(S, "run_resolve", flaky)

    run, reg = _registered(RunCaps.of(max_consecutive_failures=3))
    h = _Harness(_funnel(2))
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, **h.kw(reg, build_runners=R.build_recon_runners))
    assert status == "capped" and run.cap == "failures"
    # Runner warnings reach the operator as recon_node frames that keep their own type as `kind`.
    assert sum(e.get("type") == "recon_node" and e.get("kind") == "warning" for e in events) == 3   # stopped at the threshold
    assert h.finished == [("r", "capped:failures")]


async def test_governor_pushbacks_trip_the_failure_cap(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def blocked(funnel, *, governor=None, rerun=False, only=None):
        for n in list(funnel.nodes.values()):
            governor.note_block(n.value)         # the target is pushing back (403/429/WAF)
            yield {"node": n.value, "stage": "liveness", "passed": False, "reason": "blocked"}
    monkeypatch.setattr(S, "run_liveness", blocked)

    tracker = CapTracker(RunCaps.of(max_consecutive_failures=2))
    events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    f = _funnel(5, stage=Stage.RESOLVE)
    with pytest.raises(CapExceeded) as exc:
        await run_stage(Stage.LIVENESS, f)
    assert exc.value.cap == "failures"
    assert f.total_blocks == 2                   # folded despite the cap unwinding the stage


async def test_bare_emit_runs_unmetered(monkeypatch):
    # No tracker (a plain emit): the runners behave exactly as before the caps existed.
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def noisy(funnel, *, governor=None, rerun=False, only=None):
        for i in range(50):
            yield {"type": "warning", "message": "w"}
    monkeypatch.setattr(S, "run_resolve", noisy)
    events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(emit)
    await run_stage(Stage.RESOLVE, _funnel(1))
    assert len(events) == 50


# ── start: the caps are attached to the run and the time cap is recorded ─────────
def test_start_recon_run_attaches_caps_and_records_time_cap(monkeypatch):
    monkeypatch.setattr(M, "manager", M.ReconManager())
    seen = {}
    def fake_create(engagement_id, *, target, autonomy, time_cap_secs=None, run_id=None):
        seen["time_cap_secs"] = time_cap_secs
        return run_id
    monkeypatch.setattr(M, "create_recon_run", fake_create)
    caps = RunCaps.of(time_cap_secs=120, max_hosts=9)
    run = M.start_recon_run("eng-1", target="ex.com", autonomy="approve-per-phase", caps=caps)
    assert run.tracker.caps == caps
    assert seen["time_cap_secs"] == 120.0


def test_start_recon_run_defaults_caps_from_config(monkeypatch):
    monkeypatch.setattr(M, "manager", M.ReconManager())
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "rid")
    monkeypatch.setattr(M, "_configured_caps", lambda: RunCaps.of(max_hosts=42))
    run = M.start_recon_run("eng-1", target="ex.com", autonomy="approve-per-phase")
    assert run.tracker.caps.max_hosts == 42


def test_configured_caps_degrade_to_defaults_when_config_fails(monkeypatch):
    import src.config as cfg
    def boom():
        raise RuntimeError("config unreadable")
    monkeypatch.setattr(cfg, "get_config", boom)
    assert M._configured_caps() == RunCaps()     # still finite caps — never "no caps"


async def test_time_paused_for_approval_does_not_cap_the_run():
    # Drive to the first pause, leave the run paused for a day, then approve: still not capped.
    now = [0.0]
    run, reg = _registered(RunCaps.of(time_cap_secs=60), level=Autonomy.APPROVE_PER_PHASE,
                           clock=lambda: now[0])
    async def advance_all(stage, funnel):
        now[0] += 5.0                                    # each stage takes 5s of driving
        for n in funnel.nodes.values():
            n.advance_to(stage)
    h = _Harness(_funnel(1), run_stage=advance_all)
    events, emit = _emitter()
    assert await M.drive(run, emit=emit, **h.kw(reg)) == "paused"
    now[0] += 86_400.0                                   # the operator comes back a day later
    assert await M.advance(run, emit=emit, persist=h.persist, **h.kw(reg)) == "paused"
    assert h.stages == [Stage.RESOLVE]
    assert run.tracker.elapsed() == 5.0                  # only the driving was charged
    assert h.finished == [] and reg.get("r") is run      # still live, not capped


async def test_driving_time_accumulates_across_approvals_and_caps():
    now = [0.0]
    run, reg = _registered(RunCaps.of(time_cap_secs=60), level=Autonomy.APPROVE_PER_PHASE,
                           clock=lambda: now[0])
    async def slow(stage, funnel):
        now[0] += 35.0
        for n in funnel.nodes.values():
            n.advance_to(stage)
    h = _Harness(_funnel(1), run_stage=slow)
    events, emit = _emitter()
    assert await M.advance(run, emit=emit, persist=h.persist, **h.kw(reg)) == "paused"   # 35s
    now[0] += 9_999.0                                                                    # paused
    # The 2nd stage takes the run to 70s of driving; the next pre-stage guard caps it.
    assert await M.advance(run, emit=emit, persist=h.persist, **h.kw(reg)) == "capped"
    assert run.cap == "time" and h.finished == [("r", "capped:time")]
    assert h.stages == [Stage.RESOLVE, Stage.LIVENESS]


# ── footprint: batched stages are charged one request per host, before they run ──
async def test_batched_stage_charges_one_request_per_host(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def fake_liveness(funnel, *, governor=None, rerun=False, only=None):
        governor.sent += 1                               # one governed re-probe on top of the batch
        for n in list(funnel.nodes.values()):
            yield {"node": n.value, "stage": "liveness", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_liveness", fake_liveness)
    tracker = CapTracker(RunCaps.of(max_requests=100))
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    f = _funnel(4, stage=Stage.RESOLVE)
    await run_stage(Stage.LIVENESS, f)
    assert tracker.requests == 5                         # 4 batch hosts + 1 governor request
    assert f.total_requests == 1                         # the funnel's own meter is unchanged


async def test_batched_stage_that_would_overrun_the_budget_never_starts(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    started = []
    async def fake_visual(funnel, engagement_id, *, rerun=False, only=None):
        started.append(1)
        yield {"node": "x", "stage": "visual", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_visual", fake_visual)
    tracker = CapTracker(RunCaps.of(max_requests=3))
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    with pytest.raises(CapExceeded) as exc:
        await run_stage(Stage.VISUAL, _funnel(4, stage=Stage.LIVENESS))
    assert exc.value.cap == "requests" and started == []   # no screenshot batch was launched
    assert tracker.requests == 0


async def test_resolve_is_not_charged_as_a_batch(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    async def fake_resolve(funnel, *, governor=None, rerun=False, only=None):
        governor.sent += 2
        yield {"node": "h0", "stage": "resolve", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_resolve", fake_resolve)
    tracker = CapTracker()
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    await run_stage(Stage.RESOLVE, _funnel(7))
    assert tracker.requests == 2                         # governor-metered only — no per-host charge


# ── passive external-API budget: counted + refused at the OSINT audit choke point ─
async def test_passive_api_budget_refuses_calls_and_caps_the_run(monkeypatch):
    from src.osint import audit_exec
    made = []
    async def seed(engagement_id, target, funnel, *, emit):
        # A passive tool: five audited keyed-API calls; like the real tools it swallows a failure.
        for i in range(5):
            try:
                await audit_exec.record_api_call("shodan", f"/host/{i}")
                made.append(i)                           # the request would be sent here
            except Exception:
                pass
        funnel.seed(["a.ex.com"], [])
        return 1
    attr_ran = []
    async def attr(engagement_id, target, *, emit):
        attr_ran.append(1)
    run, reg = _registered(RunCaps.of(max_api_calls=3))
    h = _Harness(Funnel("eng-1"))
    kw = h.kw(reg); kw["seed_phase"] = seed; kw["attr_phase"] = attr
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, **kw)
    assert made == [0, 1, 2]                             # calls 4 and 5 were refused before sending
    assert status == "capped" and run.cap == "api_calls"
    assert h.finished == [("r", "capped:api_calls")]
    assert events[-1]["type"] == "recon_done" and events[-1]["cap"] == "api_calls"
    assert attr_ran == [] and h.stages == []             # nothing further ran: no attribution, no funnel
    assert run.tracker.api_calls == 3


async def test_passive_api_budget_counts_tool_spawns_and_refuses_before_spawning(monkeypatch):
    from src.osint import audit_exec
    spawned = []
    async def fake_exec(program, *args, **kwargs):
        spawned.append(program)
        return object()
    monkeypatch.setattr(audit_exec.asyncio, "create_subprocess_exec", fake_exec)
    async def seed(engagement_id, target, funnel, *, emit):
        await audit_exec.create_subprocess_exec("subfinder", "-d", target)
        await audit_exec.create_subprocess_exec("amass", "enum", "-d", target)   # over budget: raises
        return 0
    run, reg = _registered(RunCaps.of(max_api_calls=1))
    h = _Harness(Funnel("eng-1"))
    kw = h.kw(reg); kw["seed_phase"] = seed
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, **kw)
    assert spawned == ["subfinder"]                      # the 2nd tool was never spawned
    assert status == "capped" and run.cap == "api_calls"


async def test_passive_api_budget_within_limit_and_scoped_to_the_passive_phase(monkeypatch):
    from src.osint import audit_exec
    async def seed(engagement_id, target, funnel, *, emit):
        await audit_exec.record_api_call("shodan", "/x")
        funnel.seed(["a.ex.com"], [])
        return 1
    async def attr(engagement_id, target, *, emit):
        await audit_exec.record_api_call("whois", "/y")
    async def stage(stage_, funnel):
        # Active-phase calls go through the same choke point but are NOT passive budget.
        await audit_exec.record_api_call("internetdb", "/z")
        for n in funnel.nodes.values():
            n.advance_to(stage_)
    run, reg = _registered(RunCaps.of(max_api_calls=2), level=Autonomy.APPROVE_PER_PHASE)
    h = _Harness(Funnel("eng-1"), run_stage=stage)
    kw = h.kw(reg); kw["seed_phase"] = seed; kw["attr_phase"] = attr
    events, emit = _emitter()
    assert await M.drive(run, emit=emit, **kw) == "paused"
    assert await M.advance(run, emit=emit, persist=h.persist, **kw) == "paused"
    assert run.tracker.api_calls == 2                    # seed + attribution only
    await audit_exec.record_api_call("outside", "/n")    # no observer outside a run: a no-op
