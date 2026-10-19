"""Recon Engine — the recon run manager's advance() (src.recon.manager.advance).

advance() runs the ONE stage the operator approved at a pause (a probe stage via the live runner, or
SELECT via the injected select_stream honoring the dial), moves the resume point forward, then
continues on the same loaded funnel to the next pause / terminal. A fresh run advanced without a
prior drive() still gets its seed+attribution FRONT phase. These tests use injected seams, so they
stay offline. The start/registry/halt core is in test_recon_manager.py; drive() is in
test_recon_manager_drive.py.
"""
from __future__ import annotations

from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import manager as M
from src.recon.autonomy import Autonomy


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


async def _noop_seed(engagement_id, target, funnel, *, emit):
    """No-op passive seed for advance() tests that don't exercise the FRONT phase."""
    return 0


async def _noop_attr(engagement_id, target, *, emit):
    """No-op attribution enrichment for advance() tests that don't exercise the FRONT phase."""
    return {"candidates": 0, "owned": 0, "asns": 0}


def _runners_stub(emit):
    """A build_recon_runners stand-in: two inert async runners (used where advance resolves without
    running a stage)."""
    async def run_stage(stage, funnel):  # pragma: no cover - never invoked
        pass
    async def run_select(funnel, top_n):  # pragma: no cover
        pass
    return run_stage, run_select


def _run(level=Autonomy.AUTO_WITHIN_SCOPE, reached=None, top_n=7):
    return M.ReconRun(run_id="r", engagement_id="eng-1", level=level,
                      select_top_n=top_n, reached=reached)


async def _noop_persist(_funnel):
    pass


def _advancing_runners(record):
    """build_recon_runners stand-in whose run_stage advances every node to the run stage (so the
    funnel's reached stage moves forward) and records which stage ran; run_select is unused —
    advance drives SELECT through the injected select_stream, not this."""
    def factory(_emit):
        async def run_stage(stage, funnel):
            record.append(stage)
            for n in funnel.nodes.values():
                n.advance_to(stage)
        async def run_select(funnel, top_n):  # pragma: no cover - not used by advance
            pass
        return run_stage, run_select
    return factory


# ── advance: operator-approved single-stage step (the approve-* levels) ──────────

async def test_advance_runs_pending_probe_stage_then_redrives():
    ran: list[Stage] = []
    captured = {}
    funnel = Funnel("eng-1")
    funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.RESOLVE)
    async def load(_eng):
        return funnel
    async def drive_fn(_funnel, *, from_stage, **kw):
        captured["from_stage"] = from_stage
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=Stage.RESOLVE)
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, load_funnel=load, build_runners=_advancing_runners(ran),
                             persist=_noop_persist, drive_fn=drive_fn, finish=lambda *a, **k: None,
                             registry=M.ReconManager())
    assert ran == [Stage.LIVENESS]                              # ran exactly the one pending stage
    assert {"type": "recon_stage", "event": "start", "stage": "liveness"} in events
    assert {"type": "recon_stage", "event": "done", "stage": "liveness"} in events
    assert run.reached is Stage.LIVENESS                        # resume point moved forward
    assert captured["from_stage"] is Stage.LIVENESS            # re-drove from the advanced stage
    assert status == "paused"


async def test_advance_select_uses_operator_gate_not_auto_promotion():
    ran: list[Stage] = []
    select_calls = []
    finished = []
    funnel = Funnel("eng-1")
    funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.FINGERPRINT)
    async def load(_eng):
        return funnel
    async def select_stream(f, _emit, *, top_n=None):
        select_calls.append(top_n)
        f.nodes["a"].advance_to(Stage.SELECT)
    async def drive_fn(_funnel, **kw):
        return "done"

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=Stage.FINGERPRINT)
    _events, emit = _emitter()
    status = await M.advance(run, emit=emit, load_funnel=load, build_runners=_advancing_runners(ran),
                             select_stream=select_stream, persist=_noop_persist, drive_fn=drive_fn,
                             finish=lambda rid, *, status: finished.append((rid, status)),
                             registry=M.ReconManager())
    assert select_calls == [None]              # operator gate — NO scored auto-promotion cap
    assert ran == []                           # the probe run_stage was not used for SELECT
    assert status == "done"
    assert finished == [("r", "done")]         # terminal → record finished


async def test_advance_select_auto_promotes_for_auto_within_scope():
    # If an auto-within-scope run is stepped through advance at SELECT, it must still auto-promote
    # the scored top-N (honor the dial), not fall back to the bare operator gate.
    select_calls = []
    funnel = Funnel("eng-1")
    funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.FINGERPRINT)
    async def load(_eng):
        return funnel
    async def select_stream(f, _emit, *, top_n=None):
        select_calls.append(top_n)
        f.nodes["a"].advance_to(Stage.SELECT)
    async def drive_fn(_funnel, **kw):
        return "done"

    run = _run(level=Autonomy.AUTO_WITHIN_SCOPE, top_n=7, reached=Stage.FINGERPRINT)
    _events, emit = _emitter()
    await M.advance(run, emit=emit, load_funnel=load, build_runners=_advancing_runners([]),
                    select_stream=select_stream, persist=_noop_persist, drive_fn=drive_fn,
                    finish=lambda *a, **k: None, registry=M.ReconManager())
    assert select_calls == [7]                 # auto dial → scored top-N cap, not the bare gate


async def test_advance_past_select_resolves_as_done():
    # A late/duplicate approve on a run already past SELECT must not hang the operator or leak the
    # run: it resolves as done (terminal event + finish + prune), without loading the funnel.
    loaded = []
    finished = []
    async def load(_eng):
        loaded.append(_eng)
        return Funnel("eng-1")

    run = _run(reached=Stage.SELECT)
    run.seeded = True                                        # a run at SELECT already seeded
    reg = M.ReconManager()
    reg.register(run)
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                             seed_phase=_noop_seed, attr_phase=_noop_attr, persist=_noop_persist,
                             finish=lambda rid, *, status: finished.append((rid, status)), registry=reg)
    assert status == "done"
    assert {"type": "recon_done", "status": "done"} in events  # operator gets a terminal event
    assert finished == [("r", "done")]
    assert reg.get("r") is None                              # resolved + pruned, not dangling


async def test_advance_progresses_when_stage_eliminates_all_nodes():
    # If the approved stage eliminates every host, the resume point must still move FORWARD (to the
    # stage that ran), so the run keeps progressing to completion instead of stalling on a None
    # resume point (deriving reached from alive nodes alone would regress and re-pause forever).
    funnel = Funnel("eng-1")
    funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.RESOLVE)
    async def load(_eng):
        return funnel
    def eliminating_runners(_emit):
        async def run_stage(stage, f):
            for n in f.nodes.values():
                n.eliminate(stage, "all dead")               # the stage kills everyone
        async def run_select(f, top_n):  # pragma: no cover
            pass
        return run_stage, run_select
    captured = {}
    async def drive_fn(_funnel, *, from_stage, **kw):
        captured["from_stage"] = from_stage
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=Stage.RESOLVE)
    _events, emit = _emitter()
    status = await M.advance(run, emit=emit, load_funnel=load, build_runners=eliminating_runners,
                             persist=_noop_persist, drive_fn=drive_fn, finish=lambda *a, **k: None,
                             registry=M.ReconManager())
    assert run.reached is Stage.LIVENESS             # moved forward despite every node eliminated
    assert captured["from_stage"] is Stage.LIVENESS  # re-drove from LIVENESS, not stuck at RESOLVE
    assert status == "paused"


async def test_advance_seeds_a_fresh_run_before_stepping():
    # A fresh run advanced without a prior drive() must still run the passive-seed FRONT phase, so
    # discovery never silently skips on a non-start-then-advance caller order.
    seeded = []
    funnel = Funnel("eng-1")
    async def load(_eng):
        return funnel                              # empty = fresh
    async def seed(engagement_id, _target, f, *, emit):
        seeded.append(engagement_id)
        f.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.SEED)
        return 1
    async def drive_fn(_f, **kw):
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=None)
    _events, emit = _emitter()
    await M.advance(run, emit=emit, load_funnel=load, build_runners=_advancing_runners([]),
                    seed_phase=seed, attr_phase=_noop_attr, drive_fn=drive_fn, persist=_noop_persist,
                    finish=lambda *a, **k: None, registry=M.ReconManager())
    assert seeded == ["eng-1"]                     # advance ran the seed for the fresh run


async def test_advance_stage_failure_marks_failed_and_emits_terminal():
    finished = []
    funnel = Funnel("eng-1")
    funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.RESOLVE)
    async def load(_eng):
        return funnel
    def failing_runners(_emit):
        async def run_stage(stage, _funnel):
            raise RuntimeError("probe blew up")
        async def run_select(_funnel, top_n):  # pragma: no cover
            pass
        return run_stage, run_select

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=Stage.RESOLVE)
    reg = M.ReconManager()
    reg.register(run)
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, load_funnel=load, build_runners=failing_runners,
                             persist=_noop_persist,
                             finish=lambda rid, *, status: finished.append((rid, status)), registry=reg)
    assert status == "failed"
    assert {"type": "recon_error", "stage": "liveness"} in events   # from the stage envelope's crash path
    assert {"type": "recon_done", "status": "failed"} in events     # run-terminal failure
    assert finished == [("r", "failed")]
    assert reg.get("r") is None
