"""CP degrade-stub for HC's ``src.scoring.persist``.

``report_full`` (both try-wrapped) reads:
  * ``load_surface(eng_id)`` → gated on ``_surf["assets"]`` (Attack-Surface
    Leaderboard). Empty ``assets`` drops the section.
  * ``load_ranking(eng_id)`` → gated on ``_ia.get("targets")`` (Initial-Access
    Targets). Empty ``targets`` drops the section.

The Command Post has no attack-surface scoring in Tier-1, so both return empty
shells with the keys the callers index into.
"""
from __future__ import annotations


def load_surface(engagement_id: str) -> dict:
    """Empty attack-surface scoring shell (no leaderboard on the CP)."""
    return {"assets": [], "report_score": 0}


def load_ranking(engagement_id: str) -> dict:
    """Empty initial-access ranking shell (no ranking on the CP)."""
    return {"targets": []}
