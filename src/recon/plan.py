"""The pure recon planner (ADR R3/R4) — the orchestration policy for a recon run.

Given the cohort's furthest-passed funnel stage and the autonomy dial level, `plan_next`
returns the next action: run the upcoming stage automatically, pause for operator approval,
perform SELECT (scored auto-select or operator hand-pick), or finish. It composes the
autonomy predicates (src.recon.autonomy) with the funnel's canonical stage order
(src.osint.active_funnel.model) and does NO I/O — the driver (P2.2) executes the decision.

Stage granularity: this planner decides at the cohort stage boundary, so here approve-each and
approve-per-phase both return PAUSE_STAGE. The finer approve-each seam is the driver's: it turns
that boundary pause into one pause per host (`pause_kind: "probe"`, src.recon.driver), and the
run manager's advance() then probes only the approved host.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from src.osint.active_funnel.model import Stage, next_stage
from src.recon import autonomy as _auto


class ReconAction(str, Enum):
    RUN_STAGE = "run_stage"              # proceed: execute the next stage automatically
    PAUSE_STAGE = "pause_stage"          # await operator approval before the next stage
    SELECT_AUTO = "select_auto"          # scored auto-select (top-N by score)
    SELECT_OPERATOR = "select_operator"  # operator hand-picks the targets
    DONE = "done"                        # funnel is complete (past SELECT)


@dataclass(frozen=True)
class ReconPlan:
    action: ReconAction
    stage: Stage | None   # the stage to run / pause before / select; None for DONE


def plan_next(passed_stage: Stage | None, level) -> ReconPlan:
    """Decide the next action given the furthest stage the cohort has PASSED and the dial
    `level` (an Autonomy or a raw string, normalized here). `passed_stage=None` means "nothing
    active-passed yet" and is treated as SEED (the funnel floor), so a fresh cohort advances to
    RESOLVE rather than being declared DONE. next_stage() clamps retired stages internally."""
    nxt = next_stage(passed_stage or Stage.SEED)
    if nxt is None:
        return ReconPlan(ReconAction.DONE, None)
    if nxt is Stage.SELECT:
        # The judgment stage: scored auto-select only under auto-within-scope, else operator.
        action = ReconAction.SELECT_AUTO if _auto.select_auto(level) else ReconAction.SELECT_OPERATOR
        return ReconPlan(action, nxt)
    # An active objective/enrich stage (RESOLVE/LIVENESS/VISUAL/FINGERPRINT) — it sends packets
    # to the target, so the approve-* levels pause at the boundary; auto-within-scope proceeds.
    if _auto.pauses_at_stage_boundary(level):
        return ReconPlan(ReconAction.PAUSE_STAGE, nxt)
    return ReconPlan(ReconAction.RUN_STAGE, nxt)
