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
