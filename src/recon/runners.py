"""Production stage-runner adapters for the recon driver (P2.2b).

The pure driver (`src.recon.driver`) takes injected `run_stage` / `run_select` callables so its
loop stays unit-testable. This module builds the REAL ones: they dispatch a funnel `Stage` to the
actual active-funnel runner (`src.osint.active_funnel.stages` / `web_stages`), drain its per-node
event generator under a `StealthGovernor`, forward each event to the operator through the driver's
`emit`, and fold the governor's footprint meter back into the funnel — mirroring the SSE advance
route (`src.api.routes.active_funnel.advance`), which is the production precedent for driving a
funnel stage.

`run_select` additionally performs ADR-R4 scored auto-promotion: under `auto-within-scope` the
driver calls it, and here it marks the top-N alive hosts by EASM funnel score as operator-selected
before running the pure SELECT judgment gate, which then advances exactly those and eliminates the
rest (the operator can always reinstate).
"""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from src.osint.active_funnel import stages as _stages
from src.osint.active_funnel.governor import StealthGovernor, get_profile
from src.osint.active_funnel.model import Funnel, Stage
from src.osint.audit_exec import audit_context

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]


def _schedule_reindex(engagement_id: str) -> None:
    """Best-effort intel-RAG refresh after a recon stage, so the new node data (ports/tech/status,
    and the narrowed alive set after SELECT) reaches chat memory — parity with the manual advance
    route (advance.py), which reindexes after every stage. Debounced + delta; never fails a stage."""
    try:
        from src.rag.store import schedule_reindex
        schedule_reindex(engagement_id)
    except Exception:  # pragma: no cover - reindex is advisory
        log.debug("recon intel reindex trigger failed after stage", exc_info=True)


def _auto_promote_top_n(funnel: Funnel, top_n: int) -> None:
    """ADR R4: set the SELECT cohort's selection to EXACTLY the top-`top_n` alive hosts by EASM
    funnel score (highest first), so the pure SELECT gate advances exactly them. This RECONCILES
    the whole cohort — any pre-existing selection outside the top-N (a stale flag, or one an
    operator set in the UI) is cleared — so the scored cap stays authoritative under auto mode and
    can't be silently exceeded. Scoreless hosts sort last; a cap <= 0 promotes nothing. The cohort
    is `ready_for(SELECT)` — the alive nodes whose furthest-passed stage is FINGERPRINT, i.e. the
    ones awaiting the SELECT decision (hosts already past SELECT keep their flag; they aren't here)."""
    ranked = sorted(funnel.ready_for(Stage.SELECT),
                    key=lambda n: n.data.get("score") or 0, reverse=True)
    keep = max(0, top_n)
    for i, node in enumerate(ranked):
        node.selected = i < keep


def build_recon_runners(emit: Emit) -> tuple[Callable, Callable]:
    """Build the (run_stage, run_select) pair the driver injects, closing over `emit` so each
    underlying runner's per-node events stream to the operator (as `recon_node`) alongside the
    driver's own `recon_stage` start/done events."""

    async def run_stage(stage: Stage, funnel: Funnel) -> None:
        # VISUAL reads the profile off the funnel and is concurrency-bound (no request meter);
        # the other three share one per-run StealthGovernor built from the same stealth dial.
        governor = (None if stage is Stage.VISUAL
                    else StealthGovernor(get_profile(funnel.stealth_profile)))
        try:
            with audit_context(funnel.engagement_id, "recon"):
                # The probe/enrich stages dispatch through the shared stage_runner mapping (the
                # single source the SSE advance route also uses). SELECT never reaches here — the
                # driver routes it to run_select below; stage_runner raises for it and for SEED.
                async for ev in _stages.stage_runner(stage, funnel, governor=governor):
                    await emit({"type": "recon_node", **ev})
        finally:
            # Fold the footprint meter even if the runner halts mid-stage, so requests already
            # sent aren't lost from the cumulative count (mirrors the advance route's finally).
            # The driver persists this funnel after run_stage returns AND on a mid-stage error
            # (drive_recon's except), so the fold reaches SQLite on both paths.
            if governor is not None:
                funnel.total_requests += governor.sent
                funnel.total_blocks += governor.blocks
            _schedule_reindex(funnel.engagement_id)

    async def run_select(funnel: Funnel, top_n: int) -> None:
        # The auto-within-scope SELECT: scored auto-promotion to the top-N cap, then the gate.
        await stream_select(funnel, emit, top_n=top_n)

    return run_stage, run_select


async def stream_select(funnel: Funnel, emit: Emit, *, top_n: int | None = None) -> None:
    """Run the SELECT judgment gate and stream its per-node verdicts to the operator as recon_node
    events. With `top_n` set (the auto-within-scope path) scored auto-promotion first marks EXACTLY
    the top-N alive hosts selected; with `top_n=None` (the operator-approved SELECT, after the
    operator has hand-picked in the funnel UI) their selection stands as-is — no auto-promotion.
    SELECT sends no target traffic, so there's no governor/footprint, just the gate + an intel
    reindex. The single place the SELECT streaming contract lives, shared by the driver's auto
    SELECT and the run manager's operator-approved advance."""
    if top_n is not None:
        _auto_promote_top_n(funnel, top_n)
    with audit_context(funnel.engagement_id, "recon"):
        async for ev in _stages.run_select(funnel):
            await emit({"type": "recon_node", **ev})
    _schedule_reindex(funnel.engagement_id)
