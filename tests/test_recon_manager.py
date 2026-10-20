"""Recon Engine P2.3a — the recon run manager: start/registry/halt lifecycle (src.recon.manager).

start_recon_run persists a kind='recon' record and atomically registers a process-local ReconRun;
halt/_finalize own the record's terminal state and the registry prune. These tests cover that
registry+lifecycle core; drive() lives in test_recon_manager_drive.py and advance() in
test_recon_manager_advance.py. All offline — injected finish/registry seams, no DB.
"""
from __future__ import annotations

import pytest

from src.recon import manager as M
from src.recon.autonomy import DEFAULT_AUTONOMY, MAX_SELECT_TOP_N, Autonomy


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


def _run(level=Autonomy.AUTO_WITHIN_SCOPE, reached=None, top_n=7):
    return M.ReconRun(run_id="r", engagement_id="eng-1", level=level,
                      select_top_n=top_n, reached=reached)


def _mk(run_id, engagement_id="eng-1"):
    return M.ReconRun(run_id=run_id, engagement_id=engagement_id,
                      level=Autonomy.APPROVE_PER_PHASE, select_top_n=10)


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


# ── start_recon_run: TTL reaper for abandoned runs ──────────────────────────────

def test_start_reaps_stale_active_run_then_starts(monkeypatch):
    # A registered run that has shown no activity within the TTL is abandoned → reaped (record
    # finished 'expired', pruned) so the new run isn't wedged behind a permanent 409.
    monkeypatch.setattr(M, "manager", M.ReconManager())
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "new")
    finished = []
    stale = _mk("stale")
    stale.last_activity = 0.0                    # cold — far outside the TTL relative to `now`
    M.manager.register(stale)

    run = M.start_recon_run("eng-1", target="t", autonomy="approve-per-phase", run_id="new",
                            ttl_secs=1800, now=10_000.0,
                            finish=lambda rid, *, status: finished.append((rid, status)))
    assert run.run_id == "new"
    assert M.manager.get("new") is run           # new run claimed the freed slot
    assert M.manager.get("stale") is None        # abandoned run reaped from the registry
    assert finished == [("stale", "expired")]    # its record finished 'expired'
    assert stale.status == "expired"


def test_start_does_not_reap_fresh_active_run(monkeypatch):
    # A run that showed activity within the TTL is live, not abandoned → the start still 409s (naming
    # the live run for recovery) and never touches its record.
    monkeypatch.setattr(M, "manager", M.ReconManager())
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "new")
    finished = []
    fresh = _mk("fresh")
    fresh.last_activity = 9_950.0                 # 50s before `now` — well inside the 1800s TTL
    M.manager.register(fresh)

    with pytest.raises(M.ReconRunActive) as exc:
        M.start_recon_run("eng-1", target="t", autonomy="approve-per-phase", run_id="new",
                          ttl_secs=1800, now=10_000.0,
                          finish=lambda rid, *, status: finished.append((rid, status)))
    assert exc.value.run_id == "fresh"            # the live run is named, not reaped
    assert M.manager.get("fresh") is fresh        # untouched
    assert finished == []                         # record never finished


def test_reap_failure_to_register_after_race_raises(monkeypatch):
    # If another start claims the freed slot between reaping the stale run and re-registering, the
    # loser must 409 naming the NEW winner — never silently proceed to a second run on the funnel.
    monkeypatch.setattr(M, "manager", M.ReconManager())
    monkeypatch.setattr(M, "create_recon_run", lambda *a, **k: "mine")
    stale = _mk("stale"); stale.last_activity = 0.0
    M.manager.register(stale)
    winner = _mk("winner")
    orig_remove = M.manager.remove
    def remove_then_let_winner_in(rid):           # simulate a concurrent winner slipping in at reap
        orig_remove(rid)
        M.manager.register(winner)
    monkeypatch.setattr(M.manager, "remove", remove_then_let_winner_in)

    with pytest.raises(M.ReconRunActive) as exc:
        M.start_recon_run("eng-1", target="t", autonomy="approve-per-phase", run_id="mine",
                          ttl_secs=1800, now=10_000.0, finish=lambda *a, **k: None)
    assert exc.value.run_id == "winner"           # loser names the run that actually holds the slot


async def test_emit_bumps_last_activity_keeping_a_live_run_off_the_reaper():
    # A driven run refreshes last_activity on every emitted frame — this is what guarantees the reaper
    # can never kill a run with a long-but-live stage (the manager can't see the WS drive task).
    run = _run()
    run.last_activity = 0.0
    async def _sink(_ev):
        pass
    emit_safe = M._guarded_emit(_sink, run)
    await emit_safe({"type": "recon_node", "node": "a"})
    assert run.last_activity > 0.0                 # the frame refreshed the activity clock (monotonic)


# ── halt / _finalize: terminal bookkeeping ───────────────────────────────────────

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
