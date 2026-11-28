"""Graded-autonomy dial for the recon engine (ADR R3, with R2/R4/R5).

Pure policy. The driver asks "given this dial level and this seam, pause or proceed?" and
this module answers; nothing executes here. The central safety axis (ADR R2) is baked in:
passive OSINT never contacts the target, so it runs auto at every level — only the active
funnel's behaviour varies by level, and scope expansion always pauses (ADR R5).

Mapping (matches the PRD autonomy table):

    level              passive   active probe        stage boundary   SELECT
    approve-each       auto      pause before each   pause            operator
    approve-per-phase  auto      proceed             pause            operator
    auto-within-scope  auto      proceed             proceed          scored auto ≤ cap
"""
from __future__ import annotations

from enum import Enum


class Autonomy(str, Enum):
    APPROVE_EACH = "approve-each"
    APPROVE_PER_PHASE = "approve-per-phase"
    AUTO_WITHIN_SCOPE = "auto-within-scope"


# Conservative default: the active path still stops at every stage boundary for operator
# consent. A run opts up to auto-within-scope explicitly; it is never the implicit default.
DEFAULT_AUTONOMY = Autonomy.APPROVE_PER_PHASE

# ADR R4 — under auto-within-scope, SELECT auto-promotes at most the top-N live hosts by
# funnel score into active scanning; the rest go to the operator.
DEFAULT_SELECT_TOP_N = 10
# Hard ceiling on that cap. The cap's purpose is to BOUND unattended active scanning, so it
# must itself be bounded — without a ceiling a config/API value like 1e8 would auto-promote
# effectively every host and defeat the dial. Generous (most funnels have far fewer live
# hosts) but finite.
MAX_SELECT_TOP_N = 500


def clamp_select_top_n(value) -> int:
    """Coerce a top-N cap to the valid range [1, MAX_SELECT_TOP_N]; non-numeric → default."""
    try:
        return max(1, min(MAX_SELECT_TOP_N, int(value)))
    except (TypeError, ValueError):
        return DEFAULT_SELECT_TOP_N


def normalize(value) -> Autonomy:
    """Coerce a stored/config value (str or Autonomy) to an Autonomy. None or an unknown
    value degrades to DEFAULT_AUTONOMY so a corrupt setting never hard-fails a run."""
    if isinstance(value, Autonomy):
        return value
    try:
        return Autonomy(str(value).strip().lower())
    except (ValueError, AttributeError):
        return DEFAULT_AUTONOMY


def passive_runs_auto(level) -> bool:
    """ADR R2: passive OSINT sends no target traffic, so it is auto at EVERY level. `level` is
    accepted for symmetry with the level-varying predicates (a caller can query every seam
    uniformly) but is intentionally ignored — this seam is invariant by ADR R2."""
    return True


def pauses_before_active_probe(level) -> bool:
    """Pause before each individual active funnel probe — only under approve-each. The unit is
    one HOST at one active stage (the stage runners' `only=[host]` scoping): the driver pauses
    naming the host, and the approval probes only that host. One host's stage work can be several
    requests (e.g. liveness tries https then http); the stage runners cannot pause between those."""
    return normalize(level) is Autonomy.APPROVE_EACH


def pauses_at_stage_boundary(level) -> bool:
    """Pause at each active-funnel stage boundary — under both approve-* levels."""
    return normalize(level) in (Autonomy.APPROVE_EACH, Autonomy.APPROVE_PER_PHASE)


def select_auto(level) -> bool:
    """SELECT auto-promotes (scored, within the top-N cap) only under auto-within-scope."""
    return normalize(level) is Autonomy.AUTO_WITHIN_SCOPE


def scope_expansion_pauses(level) -> bool:
    """ADR R5: new adjacent domains/ASNs never widen scope silently — always a pause, at EVERY
    level. `level` is accepted for symmetry with the level-varying predicates but is
    intentionally ignored — this seam is invariant by ADR R5."""
    return True
