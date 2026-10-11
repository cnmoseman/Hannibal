"""Recon Engine P2.2 — the recon driver loop (crank).

drive_recon sequences the active funnel under the autonomy plan, emitting wire events and
persisting after each stage. Stage execution / SELECT / persist / emit are injected, so these
tests drive it with stubs — no network, no DB — and assert the stage order, the emitted
events, and the pause/done behaviour per dial level.
"""
from __future__ import annotations

from src.osint.active_funnel.model import Stage
from src.recon import driver as D


class _Rec:
    """Records the sequence of stages run and SELECT calls, mutating nothing real."""
    def __init__(self):
        self.stages: list[Stage] = []
        self.selected = 0
        self.select_cap = None
        self.persists = 0

    async def run_stage(self, stage, funnel):
        self.stages.append(stage)

    async def run_select(self, funnel, top_n):
        self.selected += 1
        self.select_cap = top_n

    async def persist(self, funnel):
        self.persists += 1


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


FUNNEL = object()   # opaque to the driver; only the injected stubs touch it


async def test_auto_within_scope_runs_full_funnel_to_done():
    rec = _Rec()
    events, emit = _emitter()
    status = await D.drive_recon(FUNNEL, level="auto-within-scope", select_top_n=7,
                                 run_stage=rec.run_stage, run_select=rec.run_select,
                                 emit=emit, persist=rec.persist)
    assert status == "done"
    # Every active stage ran in order, then SELECT auto-ran.
    assert rec.stages == [Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT]
    assert rec.selected == 1
    assert rec.select_cap == 7                        # the configured cap reaches run_select (ADR R4)
    assert rec.persists == 5                          # 4 stages + select
    assert events[-1] == {"type": "recon_done", "status": "done"}
    assert {"type": "recon_stage", "event": "done", "stage": "select"} in events


async def test_approve_per_phase_pauses_before_first_active_stage():
    rec = _Rec()
    events, emit = _emitter()
    status = await D.drive_recon(FUNNEL, level="approve-per-phase",
                                 run_stage=rec.run_stage, run_select=rec.run_select,
                                 emit=emit, persist=rec.persist)
    assert status == "paused"
    assert rec.stages == []                          # nothing ran — paused at the boundary
    assert events == [{"type": "recon_paused", "pause_kind": "stage", "stage": "resolve"}]


async def test_resume_from_stage_continues_forward():
    # Caller resumes after approving RESOLVE: from_stage=RESOLVE under approve-per-phase pauses
    # again before LIVENESS (the next boundary).
    rec = _Rec()
    events, emit = _emitter()
    status = await D.drive_recon(FUNNEL, level="approve-per-phase", from_stage=Stage.RESOLVE,
                                 run_stage=rec.run_stage, run_select=rec.run_select,
                                 emit=emit, persist=rec.persist)
    assert status == "paused"
    assert events == [{"type": "recon_paused", "pause_kind": "stage", "stage": "liveness"}]


async def test_select_operator_pauses_at_select_under_approve_levels():
    rec = _Rec()
    events, emit = _emitter()
    status = await D.drive_recon(FUNNEL, level="approve-per-phase", from_stage=Stage.FINGERPRINT,
                                 run_stage=rec.run_stage, run_select=rec.run_select,
                                 emit=emit, persist=rec.persist)
    assert status == "paused"
    assert rec.selected == 0                         # SELECT is operator-driven, not auto
    assert events == [{"type": "recon_paused", "pause_kind": "select", "stage": "select"}]


async def test_garbage_level_degrades_to_default_and_pauses():
    rec = _Rec()
    _events, emit = _emitter()
    status = await D.drive_recon(FUNNEL, level="nonsense",
                                 run_stage=rec.run_stage, run_select=rec.run_select,
                                 emit=emit, persist=rec.persist)
    # default = approve-per-phase → pauses before RESOLVE, runs nothing.
    assert status == "paused"
    assert rec.stages == []


async def test_mid_stage_error_persists_partial_progress_then_reraises():
    # A stage runner that blows up mid-run must not cost us the partial work: the driver persists
    # before surfacing the error, emits recon_error, and re-raises for the manager to handle.
    import pytest

    rec = _Rec()
    events, emit = _emitter()

    async def boom(stage, funnel):
        rec.stages.append(stage)
        raise RuntimeError("probe blew up")

    with pytest.raises(RuntimeError):
        await D.drive_recon(FUNNEL, level="auto-within-scope",
                            run_stage=boom, run_select=rec.run_select,
                            emit=emit, persist=rec.persist)
    assert rec.stages == [Stage.RESOLVE]                 # failed on the first active stage
    assert rec.persists == 1                             # persisted the partial progress anyway
    assert {"type": "recon_error", "stage": "resolve"} in events
    assert not any(e.get("type") == "recon_done" for e in events)   # no 'done' on a failed run
