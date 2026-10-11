"""Recon Engine P2.1 — the pure recon planner.

Given the cohort's furthest-passed stage and the autonomy level, decide the next action:
run the next stage, pause for operator approval, do SELECT (auto or operator), or finish.
Pure policy — no funnel I/O — so the whole dial × stage matrix is unit-testable.
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.model import Stage
from src.recon import plan as P
from src.recon.autonomy import Autonomy


def test_seed_advances_toward_resolve():
    # From SEED, the next stage is RESOLVE (an active objective stage).
    for level in Autonomy:
        pl = P.plan_next(Stage.SEED, level)
        assert pl.stage is Stage.RESOLVE


def test_none_passed_stage_is_treated_as_seed_start():
    # A fresh cohort with "nothing active-passed yet" (None) must advance to RESOLVE, not DONE.
    assert P.plan_next(None, Autonomy.AUTO_WITHIN_SCOPE) == P.ReconPlan(P.ReconAction.RUN_STAGE, Stage.RESOLVE)
    assert P.plan_next(None, Autonomy.APPROVE_PER_PHASE) == P.ReconPlan(P.ReconAction.PAUSE_STAGE, Stage.RESOLVE)


def test_active_stage_pauses_under_both_approve_levels():
    for level in (Autonomy.APPROVE_EACH, Autonomy.APPROVE_PER_PHASE):
        assert P.plan_next(Stage.SEED, level).action is P.ReconAction.PAUSE_STAGE


def test_active_stage_runs_under_auto_within_scope():
    assert P.plan_next(Stage.SEED, Autonomy.AUTO_WITHIN_SCOPE).action is P.ReconAction.RUN_STAGE


@pytest.mark.parametrize("passed,nxt", [
    (Stage.RESOLVE, Stage.LIVENESS),
    (Stage.LIVENESS, Stage.VISUAL),
    (Stage.VISUAL, Stage.FINGERPRINT),
])
def test_objective_and_enrich_stages_chain_in_order(passed, nxt):
    assert P.plan_next(passed, Autonomy.AUTO_WITHIN_SCOPE) == P.ReconPlan(P.ReconAction.RUN_STAGE, nxt)


def test_select_is_auto_only_under_auto_within_scope():
    # The stage before SELECT is FINGERPRINT; passing it brings SELECT next.
    assert P.plan_next(Stage.FINGERPRINT, Autonomy.AUTO_WITHIN_SCOPE) == \
        P.ReconPlan(P.ReconAction.SELECT_AUTO, Stage.SELECT)
    assert P.plan_next(Stage.FINGERPRINT, Autonomy.APPROVE_PER_PHASE) == \
        P.ReconPlan(P.ReconAction.SELECT_OPERATOR, Stage.SELECT)
    assert P.plan_next(Stage.FINGERPRINT, Autonomy.APPROVE_EACH) == \
        P.ReconPlan(P.ReconAction.SELECT_OPERATOR, Stage.SELECT)


def test_select_is_terminal_done():
    for level in Autonomy:
        assert P.plan_next(Stage.SELECT, level) == P.ReconPlan(P.ReconAction.DONE, None)


def test_retired_stage_folds_to_select_then_done():
    # A node persisted at the retired DEEP/PORTS stage clamps to SELECT, so the plan is DONE.
    assert P.plan_next(Stage.DEEP, Autonomy.AUTO_WITHIN_SCOPE).action is P.ReconAction.DONE
    assert P.plan_next(Stage.PORTS, Autonomy.APPROVE_EACH).action is P.ReconAction.DONE


def test_level_accepts_raw_string_via_normalize():
    # The planner tolerates a stored/config string level, not just the enum.
    assert P.plan_next(Stage.SEED, "auto-within-scope").action is P.ReconAction.RUN_STAGE
    assert P.plan_next(Stage.SEED, "garbage").action is P.ReconAction.PAUSE_STAGE  # → default
