"""CP degrade-stub for HC's ``src.methodology``.

``report_full`` (try-wrapped) does ``methodology.load(eng_id)`` and only emits the
Methodology section when ``_m.get("status") == "approved"`` with non-empty content.
The Command Post carries no methodology docs in Tier-1, so ``load`` returns an
empty dict and the section drops.
"""
from __future__ import annotations


def load(engagement_id: str) -> dict:
    """No methodology on the CP; empty dict → section dropped (status != approved)."""
    return {}
