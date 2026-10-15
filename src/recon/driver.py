"""The recon driver — turns the pure planner (src.recon.plan) into a live run (P2.2).

`drive_recon` steps the active funnel forward one stage at a time according to `plan_next`,
persisting after each stage and emitting wire events through an injected async `emit` (the
WebSocket handler forwards them to the operator). It stops the moment the plan says to pause
(a stage boundary under an approve-* level, or an operator SELECT) and returns "paused";
otherwise it runs to the terminal "done".

Stage execution, SELECT, persistence and emit are all injected so the loop is pure
orchestration — unit-testable with stubs, and in production wired to the real funnel runners
(src.osint.active_funnel) + store + the StealthGovernor those runners enforce. The driver does
NOT touch the run record: the manager (P2.3) owns create/finish of the recon_run.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from src.osint.active_funnel.model import Funnel, Stage
from src.recon.autonomy import DEFAULT_SELECT_TOP_N, normalize
from src.recon.plan import ReconAction, plan_next

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]
RunStage = Callable[[Stage, Funnel], Awaitable[None]]   # run one objective/enrich stage
RunSelect = Callable[[Funnel, int], Awaitable[None]]    # scored auto-select, bounded to top-N
Persist = Callable[[Funnel], Awaitable[None]]


async def _default_persist(funnel: Funnel) -> None:
    """Save the funnel off the event loop (save_funnel is blocking sqlite)."""
    from src.osint.active_funnel.store import save_funnel
    await asyncio.to_thread(save_funnel, funnel)


async def run_stage_live(
    body: Callable[[], Awaitable[None]],
    stage_value: str,
    *,
    emit: Emit,
    persist: Persist,
    funnel: Funnel,
) -> None:
    """Execute one funnel stage `body` wrapped in the wire envelope: emit recon_stage 'start', run
    it, persist, emit recon_stage 'done'. On a mid-stage crash STILL persist first (the partial node
    results + the runner's folded footprint), surface a recon_error, then re-raise — a crash must
    never silently discard work. The single place this start/persist/error/done contract lives,
    shared by drive_recon's auto loop and the run manager's operator-approved advance."""
    await emit({"type": "recon_stage", "event": "start", "stage": stage_value})
    try:
        await body()
    except Exception:
        await persist(funnel)
        await emit({"type": "recon_error", "stage": stage_value})
        raise
    await persist(funnel)
    await emit({"type": "recon_stage", "event": "done", "stage": stage_value})


async def drive_recon(
    funnel: Funnel,
    *,
    level,
    run_stage: RunStage,
    run_select: RunSelect,
    emit: Emit,
    from_stage: Stage | None = None,
    select_top_n: int = DEFAULT_SELECT_TOP_N,
    persist: Persist = _default_persist,
) -> str:
    """Drive the funnel from `from_stage` (default SEED) under the autonomy `level`.

    Returns "done" when the funnel completes, or "paused" at the first seam the dial gates
    (a stage boundary, or operator SELECT). Resuming is re-entry with `from_stage` set to the
    stage the cohort has reached — the caller (manager) tracks and supplies it. `select_top_n`
    is the auto-select cap (ADR R4) forwarded to run_select for scored auto-promotion; the
    caller clamps it to [1, MAX_SELECT_TOP_N] via autonomy.clamp_select_top_n.

    If a stage runner raises mid-stage, the funnel is still persisted (partial node results + the
    runner's folded footprint), a recon_error event is emitted, and the exception propagates to
    the caller (the run manager) rather than being swallowed — work is never silently lost."""
    level = normalize(level)
    current = from_stage or Stage.SEED

    while True:
        plan = plan_next(current, level)

        if plan.action is ReconAction.DONE:
            await emit({"type": "recon_done", "status": "done"})
            return "done"

        if plan.action is ReconAction.PAUSE_STAGE:
            await emit({"type": "recon_paused", "pause_kind": "stage", "stage": plan.stage.value})
            return "paused"

        if plan.action is ReconAction.SELECT_OPERATOR:
            await emit({"type": "recon_paused", "pause_kind": "select", "stage": Stage.SELECT.value})
            return "paused"

        if plan.action is ReconAction.SELECT_AUTO:
            await run_stage_live(lambda: run_select(funnel, select_top_n), Stage.SELECT.value,
                                 emit=emit, persist=persist, funnel=funnel)
            current = Stage.SELECT
            continue

        # RUN_STAGE — an active objective/enrich stage.
        stage = plan.stage
        await run_stage_live(lambda stage=stage: run_stage(stage, funnel), stage.value,
                             emit=emit, persist=persist, funnel=funnel)
        current = stage
