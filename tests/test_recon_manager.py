"""Recon Engine P2.3a — the recon run manager (src.recon.manager).

start_recon_run persists a kind='recon' record and registers a process-local ReconRun; drive()
wires the pure driver to the live runners and owns the record's terminal state. These tests drive
the lifecycle with injected seams (loader / runner factory / driver / record-finisher), so they
stay offline — no DB, no network, no real funnel runs.
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import manager as M
from src.recon.autonomy import DEFAULT_AUTONOMY, MAX_SELECT_TOP_N, Autonomy


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


async def _noop_seed(engagement_id, target, funnel, *, emit):
    """No-op passive seed for drive() tests that don't exercise the FRONT phase (default seed_phase
    would do real passive OSINT + DB)."""
    return 0


async def _noop_attr(engagement_id, target, *, emit):
    """No-op attribution enrichment for drive()/advance() tests that don't exercise the FRONT phase
    (the default attr_phase would do real attribution + network)."""
    return {"candidates": 0, "owned": 0, "asns": 0}


def _runners_stub(emit):
    """A build_recon_runners stand-in: returns two inert async runners (the driver is stubbed too,
    so these are never actually called — the factory just has to hand back a (run_stage, run_select)
    pair)."""
    async def run_stage(stage, funnel):  # pragma: no cover - never invoked (drive_fn is stubbed)
        pass
    async def run_select(funnel, top_n):  # pragma: no cover
        pass
    return run_stage, run_select


# ── start_recon_run: persist + register ─────────────────────────────────────────

def test_start_recon_run_persists_registers_and_normalizes(monkeypatch):
    monkeypatch.setattr(M, "manager", M.ReconManager())   # isolate the process-wide singleton
    seen = {}
    def fake_create(engagement_id, *, target, autonomy, time_cap_secs=None, run_id=None):
        seen.update(engagement_id=engagement_id, target=target, autonomy=autonomy, run_id=run_id)
        return "rid-1"
    monkeypatch.setattr(M, "create_recon_run", fake_create)

    run = M.start_recon_run("eng-1", target="example.com", autonomy="auto-within-scope",
                            select_top_n=5, run_id="rid-1")
    assert run.run_id == "rid-1"                            # run_id pre-generated, passed to the record
    assert run.level is Autonomy.AUTO_WITHIN_SCOPE
    assert run.select_top_n == 5
    assert run.target == "example.com"
    assert seen["autonomy"] is Autonomy.AUTO_WITHIN_SCOPE   # normalized dial reaches the record
    assert seen["run_id"] == "rid-1"                        # same id in-memory and in the record
    assert M.manager.get("rid-1") is run                    # registered in the singleton
    M.manager.remove("rid-1")


def test_start_recon_run_degrades_garbage_level_and_clamps_cap(monkeypatch):
    monkeypatch.setattr(M, "manager", M.ReconManager())   # isolate the process-wide singleton
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "rid-2")
    run = M.start_recon_run("eng-1", target="t", autonomy="nonsense", select_top_n=10**9,
                            run_id="rid-2")
    assert run.level is DEFAULT_AUTONOMY               # garbage dial → safe default
    assert run.select_top_n == MAX_SELECT_TOP_N        # out-of-range cap clamped to the ceiling
    M.manager.remove("rid-2")


def _mk(run_id, engagement_id="eng-1"):
    return M.ReconRun(run_id=run_id, engagement_id=engagement_id,
                      level=Autonomy.APPROVE_PER_PHASE, select_top_n=10)


def test_register_exclusive_is_atomic_one_per_engagement():
    reg = M.ReconManager()
    a = _mk("a")
    assert reg.register_exclusive(a) is None               # registered
    assert reg.register_exclusive(_mk("b")) is a           # contention → returns the EXISTING run
    assert reg.register_exclusive(_mk("c", "eng-2")) is None  # a different engagement is fine


def test_start_recon_run_raises_with_active_run_id(monkeypatch):
    existing = _mk("other")
    monkeypatch.setattr(M.manager, "register_exclusive", lambda run: existing)   # contention
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "rid")
    with pytest.raises(M.ReconRunActive) as exc:
        M.start_recon_run("eng-1", target="t", autonomy="approve-per-phase")
    assert exc.value.run_id == "other"                 # names the REAL active run, not the new id


def test_start_recon_run_rolls_back_reservation_on_record_failure(monkeypatch):
    removed = []
    monkeypatch.setattr(M.manager, "register_exclusive", lambda run: None)   # reserve succeeds
    monkeypatch.setattr(M.manager, "remove", lambda rid: removed.append(rid))
    def boom(*a, **k):
        raise RuntimeError("db insert failed")
    monkeypatch.setattr(M, "create_recon_run", boom)
    with pytest.raises(RuntimeError):
        M.start_recon_run("eng-1", target="t", autonomy="approve-per-phase", run_id="rX")
    assert removed == ["rX"]                            # reservation rolled back, engagement not wedged


async def test_halt_noops_when_run_already_finished():
    # If the run completed (and pruned itself) while the WS awaited cancellation, halt must not
    # re-finish the record (flip done->halted) or emit a second terminal event.
    finished = []
    reg = M.ReconManager()
    run = _run()
    run.status = "done"                                # already terminal; NOT registered (pruned)
    events, emit = _emitter()
    status = await M.halt(run, emit=emit,
                          finish=lambda rid, *, status: finished.append((rid, status)), registry=reg)
    assert status == "done"                            # returns the final status, unchanged
    assert finished == []                              # record NOT re-finished
    assert events == []                                # no second terminal event


async def test_halt_finalizes_marks_and_prunes():
    finished = []
    reg = M.ReconManager()
    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    reg.register(run)
    events, emit = _emitter()
    status = await M.halt(run, emit=emit,
                          finish=lambda rid, *, status: finished.append((rid, status)), registry=reg)
    assert status == "halted"
    assert run.status == "halted"
    assert {"type": "recon_done", "status": "halted"} in events   # operator gets confirmation
    assert finished == [("r", "halted")]
    assert reg.get("r") is None                                    # record finished + slot freed


async def test_finalize_prunes_even_when_cancelled_mid_finish():
    # A 'halt' cancels the in-flight drive task; if the cancellation lands while _finalize is awaiting
    # the record-finish, the prune must STILL run — else the just-completed run stays registered and
    # halt()'s is-gone guard wrongly flips its 'done' record to 'halted' and double-emits. The prune
    # is in a finally because CancelledError is a BaseException the except-Exception won't catch.
    import asyncio
    import threading

    reg = M.ReconManager()
    run = _run()
    reg.register(run)
    release = threading.Event()
    def blocking_finish(_rid, *, status):     # runs in a worker thread, blocks until released
        release.wait(timeout=5)

    task = asyncio.create_task(
        M._finalize(run, "done", finish=blocking_finish, registry=reg))
    for _ in range(5):
        await asyncio.sleep(0)                # let the task reach the finish await
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert reg.get("r") is None               # pruned despite the cancellation mid-finish
    release.set()                             # unblock the worker thread so it doesn't linger


# ── drive: lifecycle outcomes ────────────────────────────────────────────────────

def _run(level=Autonomy.AUTO_WITHIN_SCOPE, reached=None, top_n=7):
    return M.ReconRun(run_id="r", engagement_id="eng-1", level=level,
                      select_top_n=top_n, reached=reached)


async def test_drive_done_finishes_record_done():
    finished = []
    async def load(_eng):
        return Funnel("eng-1")
    async def drive_fn(funnel, **kw):
        return "done"

    run = _run()
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "done"
    assert run.status == "done"
    assert finished == [("r", "done")]                 # record finished exactly once, as done


async def test_drive_paused_does_not_finish_record():
    finished = []
    async def load(_eng):
        return Funnel("eng-1")
    async def drive_fn(funnel, **kw):
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, finish=lambda *a, **k: finished.append(a))
    assert status == "paused"
    assert run.status == "paused"
    assert finished == []                              # a paused run is still live — never finished


async def test_drive_failure_marks_failed_and_swallows():
    finished = []
    async def load(_eng):
        return Funnel("eng-1")
    async def drive_fn(funnel, **kw):
        raise RuntimeError("probe blew up mid-stage")

    run = _run()
    _events, emit = _emitter()
    # The re-raised driver error must NOT propagate out of the manager.
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "failed"
    assert run.status == "failed"
    assert finished == [("r", "failed")]               # record finished 'failed', never left 'running'


async def test_drive_threads_from_stage_level_and_cap():
    captured = {}
    async def load(_eng):
        return Funnel("eng-1")
    async def drive_fn(funnel, *, level, run_stage, run_select, emit, from_stage, select_top_n,
                       persist):
        captured.update(level=level, from_stage=from_stage, select_top_n=select_top_n)
        return "paused"

    run = _run(level=Autonomy.APPROVE_EACH, reached=Stage.LIVENESS, top_n=3)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                  drive_fn=drive_fn, finish=lambda *a, **k: None)
    assert captured["level"] is Autonomy.APPROVE_EACH       # the run's dial reaches the driver
    assert captured["from_stage"] is Stage.LIVENESS          # resume point handed back as from_stage
    assert captured["select_top_n"] == 3                     # the clamped cap is forwarded


async def test_drive_setup_failure_emits_terminal_fails_and_prunes():
    # A failure loading the funnel happens BEFORE the driver runs, so the driver never emitted —
    # the manager must still send a run-terminal event, mark the run failed, and prune it from its
    # (injected) registry.
    finished = []
    reg = M.ReconManager()
    async def load(_eng):
        raise RuntimeError("sqlite is locked")

    run = _run()
    reg.register(run)
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=lambda *a, **k: None, registry=reg,
                           finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "failed"
    assert {"type": "recon_done", "status": "failed"} in events   # operator's stream isn't left silent
    assert finished == [("r", "failed")]
    assert reg.get("r") is None                                   # pruned from the injected registry


async def test_drive_driver_failure_refreshes_reached_and_emits_terminal():
    # A mid-stage driver crash: the driver already emitted a per-stage recon_error (not stubbed
    # here); the manager adds the run-terminal recon_done{failed} and refreshes the resume point.
    async def load(_eng):
        f = Funnel("eng-1")
        f.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.LIVENESS)  # advanced before the crash
        return f
    async def drive_fn(funnel, **kw):
        raise RuntimeError("probe blew up mid-stage")

    run = _run(reached=Stage.RESOLVE)                  # was at RESOLVE when the stage started
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, finish=lambda *a, **k: None)
    assert status == "failed"
    assert run.reached is Stage.LIVENESS               # refreshed from the partial funnel, not stale RESOLVE
    assert {"type": "recon_done", "status": "failed"} in events
    assert not any(e.get("type") == "recon_error" for e in events)  # manager adds no per-stage error


async def test_drive_terminal_emit_failure_still_finishes_and_prunes():
    # If emitting the terminal event fails (dead socket), the record must still be finished and the
    # run pruned — the guarded emit can't block the bookkeeping.
    finished = []
    reg = M.ReconManager()
    async def load(_eng):
        raise RuntimeError("load blew up")
    async def emit(_ev):
        raise RuntimeError("socket is gone")

    run = _run()
    reg.register(run)
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=lambda *a, **k: None, registry=reg,
                           finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "failed"
    assert finished == [("r", "failed")]
    assert reg.get("r") is None


async def test_drive_record_finish_db_error_is_swallowed_and_still_prunes():
    # A transient DB error while finishing the record must NOT escape drive() or leak the run:
    # the error is logged, the run pruned, the caller's task survives.
    reg = M.ReconManager()
    async def load(_eng):
        return Funnel("eng-1")
    def boom_finish(rid, *, status):
        raise RuntimeError("database is locked")

    run = _run()
    reg.register(run)
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=lambda *a, **k: _done(), registry=reg, finish=boom_finish)
    assert status == "done"                 # outcome unchanged despite the finish failure
    assert reg.get("r") is None             # pruned anyway — the registry slot is freed


async def test_drive_streaming_emit_failure_does_not_fail_the_run():
    # A dropped display socket mid-run must NOT mark an otherwise-successful, persisted run failed:
    # the manager hands the driver a GUARDED emit, so a transport error is swallowed, not conflated
    # with a stage failure.
    finished = []
    async def load(_eng):
        return Funnel("eng-1")
    async def emit(_ev):
        raise RuntimeError("display socket dropped")
    async def drive_fn(funnel, *, emit, **kw):
        await emit({"type": "recon_node", "node": "a"})   # transport blows up here
        return "done"                                      # ...but the backend stage succeeded

    run = _run()
    reg = M.ReconManager()
    reg.register(run)
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, registry=reg,
                           finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "done"                 # transport failure != run outcome
    assert finished == [("r", "done")]


async def test_drive_done_prunes_registry():
    reg = M.ReconManager()
    async def load(_eng):
        return Funnel("eng-1")
    run = _run()
    reg.register(run)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                  drive_fn=lambda *a, **k: _done(), registry=reg, finish=lambda *a, **k: None)
    assert reg.get("r") is None                        # a completed run is pruned


async def test_drive_paused_stays_registered():
    reg = M.ReconManager()
    async def load(_eng):
        return Funnel("eng-1")
    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    reg.register(run)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                  drive_fn=lambda *a, **k: _paused(), registry=reg, finish=lambda *a, **k: None)
    assert reg.get("r") is run                         # a paused run is still live — not pruned


async def _done():
    return "done"


async def _paused():
    return "paused"


async def test_drive_reached_is_least_advanced_alive_node_ignoring_dead():
    # The resume point must be the LEAST-advanced ALIVE node, so a retry re-runs the next stage for
    # the laggard rather than skipping it (resuming from the furthest node would strand 'b'). Dead
    # nodes are out of the funnel and must not drag the resume point forward.
    async def load(_eng):
        f = Funnel("eng-1")
        f.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.FINGERPRINT)   # furthest alive
        f.nodes["b"] = Node("b", NodeType.HOST, stage=Stage.RESOLVE)       # laggard alive
        dead = Node("c", NodeType.HOST, stage=Stage.VISUAL)
        dead.eliminate(Stage.LIVENESS, "no response")                      # excluded despite VISUAL
        f.nodes["c"] = dead
        return f
    async def drive_fn(funnel, **kw):
        return "done"

    run = _run(reached=None)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                  drive_fn=drive_fn, finish=lambda *a, **k: None)
    assert run.reached is Stage.RESOLVE                # least-advanced alive node; dead node ignored


async def test_drive_unexpected_terminal_status_is_finished_and_pruned():
    # Defensive: any non-'paused' return (the expected 'done', or an unforeseen status from a future
    # driver) is terminal — finish the record with it and prune, never leave the row in 'running'.
    finished = []
    reg = M.ReconManager()
    async def load(_eng):
        return Funnel("eng-1")
    async def drive_fn(funnel, **kw):
        return "weird"

    run = _run()
    reg.register(run)
    events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                           drive_fn=drive_fn, registry=reg,
                           finish=lambda rid, *, status: finished.append((rid, status)))
    assert status == "weird"
    assert {"type": "recon_done", "status": "weird"} in events  # terminal event for a non-'done' status
    assert finished == [("r", "weird")]                # finished with whatever terminal status came back
    assert reg.get("r") is None                        # and pruned, not left registered


# ── drive: passive seed FRONT phase on a fresh run ───────────────────────────────

async def test_drive_reconciles_reached_from_resumed_funnel():
    # An interrupted run reconnects with a stale in-memory reached (None after a mid-flight cancel);
    # drive must resume from the funnel's real progress, not re-walk from SEED.
    captured = {}
    async def load(_eng):
        f = Funnel("eng-1")
        f.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.LIVENESS)   # persisted progress
        return f
    async def drive_fn(_f, *, from_stage, **kw):
        captured["from_stage"] = from_stage
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE, reached=None)           # stale in-memory reached
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub, seed_phase=_noop_seed, attr_phase=_noop_attr,
                  drive_fn=drive_fn, finish=lambda *a, **k: None, registry=M.ReconManager())
    assert captured["from_stage"] is Stage.LIVENESS   # resumed from the funnel, not SEED/None


async def test_drive_seeds_fresh_funnel_then_drives():
    seeded = []
    async def load(_eng):
        return Funnel("eng-1")                 # empty = fresh run
    async def seed(engagement_id, target, funnel, *, emit):
        seeded.append((engagement_id, target))
        funnel.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.SEED)
        return 1
    async def drive_fn(_f, **kw):
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    run.target = "example.com"
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                           seed_phase=seed, drive_fn=drive_fn, finish=lambda *a, **k: None,
                           registry=M.ReconManager())
    assert seeded == [("eng-1", "example.com")]   # fresh run ran the passive seed first
    assert status == "paused"


async def test_drive_skips_seed_when_funnel_already_populated():
    seeded = []
    async def load(_eng):
        f = Funnel("eng-1")
        f.nodes["a"] = Node("a", NodeType.HOST, stage=Stage.SEED)   # already seeded
        return f
    async def seed(*_a, **_k):
        seeded.append(1)
        return 0
    async def drive_fn(_f, **kw):
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                  seed_phase=seed, drive_fn=drive_fn, finish=lambda *a, **k: None,
                  registry=M.ReconManager())
    assert seeded == []                            # pre-seeded funnel → passive seed skipped


async def test_drive_skips_seed_when_already_seeded_even_if_funnel_empty():
    # A run that already ran the passive phase (seeded=True) must NOT re-sweep on resume, even when
    # the sweep surfaced zero in-scope hosts so the funnel stayed empty — the reconnect idempotency.
    seeded = []
    async def load(_eng):
        return Funnel("eng-1")                     # still empty (a 0-seed run)
    async def seed(*_a, **_k):
        seeded.append(1)
        return 0
    async def drive_fn(_f, **kw):
        return "paused"

    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    run.seeded = True
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                  seed_phase=seed, drive_fn=drive_fn, finish=lambda *a, **k: None,
                  registry=M.ReconManager())
    assert seeded == []                            # already seeded → no re-sweep


async def test_drive_seeds_fresh_run_through_stale_dead_cohort():
    # A funnel left with only ELIMINATED nodes from a prior run must not block a fresh run's seed —
    # the guard checks alive-ness, not mere node presence.
    seeded = []
    async def load(_eng):
        f = Funnel("eng-1")
        dead = Node("old", NodeType.HOST, stage=Stage.SEED)
        dead.eliminate(Stage.SEED, "out of scope")          # dead node from a prior run
        f.nodes["old"] = dead
        return f
    async def seed(engagement_id, _target, funnel, *, emit):
        seeded.append(engagement_id)
        return 0
    async def drive_fn(_f, **kw):
        return "done"

    run = _run()                                   # fresh run: seeded=False
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                  seed_phase=seed, drive_fn=drive_fn, finish=lambda *a, **k: None,
                  registry=M.ReconManager())
    assert seeded == ["eng-1"]                     # dead-only cohort → fresh sweep still runs


async def test_drive_seed_failure_marks_failed():
    finished = []
    async def load(_eng):
        return Funnel("eng-1")
    async def seed(*_a, **_k):
        raise RuntimeError("passive blew up")

    run = _run()
    reg = M.ReconManager()
    reg.register(run)
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                           seed_phase=seed, drive_fn=lambda *a, **k: _done(),
                           finish=lambda rid, *, status: finished.append((rid, status)), registry=reg)
    assert status == "failed"                      # a passive-seed failure fails the run
    assert finished == [("r", "failed")]
    assert reg.get("r") is None


# ── advance: operator-approved single-stage step (the approve-* levels) ──────────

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
                    seed_phase=seed, drive_fn=drive_fn, persist=_noop_persist,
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
