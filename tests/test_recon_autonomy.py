"""Recon Engine P1 — the graded-autonomy dial (ADR R3 / R2 / R4).

Pure policy: given a dial level and a phase, pause or proceed? Passive OSINT always runs
auto (no target contact, R2); only the active funnel's behaviour varies by level; scope
expansion always pauses (R5). Nothing executes here.
"""
from __future__ import annotations

import pytest

from src.recon import autonomy as A


def test_three_levels_exist_with_stable_wire_values():
    assert A.Autonomy.APPROVE_EACH.value == "approve-each"
    assert A.Autonomy.APPROVE_PER_PHASE.value == "approve-per-phase"
    assert A.Autonomy.AUTO_WITHIN_SCOPE.value == "auto-within-scope"


def test_normalize_coerces_strings_and_is_case_insensitive():
    assert A.normalize("auto-within-scope") is A.Autonomy.AUTO_WITHIN_SCOPE
    assert A.normalize("  Approve-Each ") is A.Autonomy.APPROVE_EACH
    assert A.normalize(A.Autonomy.APPROVE_PER_PHASE) is A.Autonomy.APPROVE_PER_PHASE


def test_normalize_falls_back_to_default_for_none_or_garbage():
    # A corrupt/absent setting must never hard-fail a run — it degrades to the safe default.
    assert A.normalize(None) is A.DEFAULT_AUTONOMY
    assert A.normalize("nonsense") is A.DEFAULT_AUTONOMY
    assert A.normalize(42) is A.DEFAULT_AUTONOMY


def test_default_is_a_conservative_non_full_auto_level():
    # Default must require at least per-phase operator consent on the active path.
    assert A.DEFAULT_AUTONOMY in (A.Autonomy.APPROVE_EACH, A.Autonomy.APPROVE_PER_PHASE)


@pytest.mark.parametrize("level", list(A.Autonomy))
def test_passive_always_runs_auto_regardless_of_level(level):
    # ADR R2: passive never contacts the target, so it is auto at every level.
    assert A.passive_runs_auto(level) is True


def test_pause_before_each_active_probe_only_at_approve_each():
    assert A.pauses_before_active_probe(A.Autonomy.APPROVE_EACH) is True
    assert A.pauses_before_active_probe(A.Autonomy.APPROVE_PER_PHASE) is False
    assert A.pauses_before_active_probe(A.Autonomy.AUTO_WITHIN_SCOPE) is False


def test_pause_at_stage_boundary_for_both_approve_levels():
    assert A.pauses_at_stage_boundary(A.Autonomy.APPROVE_EACH) is True
    assert A.pauses_at_stage_boundary(A.Autonomy.APPROVE_PER_PHASE) is True
    assert A.pauses_at_stage_boundary(A.Autonomy.AUTO_WITHIN_SCOPE) is False


def test_select_is_automatic_only_under_auto_within_scope():
    assert A.select_auto(A.Autonomy.AUTO_WITHIN_SCOPE) is True
    assert A.select_auto(A.Autonomy.APPROVE_EACH) is False
    assert A.select_auto(A.Autonomy.APPROVE_PER_PHASE) is False


@pytest.mark.parametrize("level", list(A.Autonomy))
def test_scope_expansion_always_pauses(level):
    # ADR R5: new adjacent domains/ASNs never widen scope silently, at any level.
    assert A.scope_expansion_pauses(level) is True


def test_select_default_cap_is_top_ten():
    assert A.DEFAULT_SELECT_TOP_N == 10
