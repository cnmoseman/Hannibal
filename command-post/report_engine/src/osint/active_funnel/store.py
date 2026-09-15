"""CP degrade-stub for HC's ``src.osint.active_funnel.store``.

HC's real ``load_funnel`` returns a ``Funnel`` (never None) — an EMPTY one when
nothing is stored. ``report_full._active_recon_html`` relies on that: it does
``funnel = load_funnel(...)`` then ``if not funnel.nodes`` OUTSIDE the try/except,
so a ``None`` return would raise ``AttributeError`` there. We therefore return an
empty ``Funnel`` object (``.nodes == {}``), which makes both the Technical
builder (``if not funnel.nodes``) and the Exec builder (``if _funnel is not None
and _funnel.nodes``) fall through to their 'no funnel' branch and drop the Active
Recon section. Tier-1 CP has no active-recon funnel.
"""
from __future__ import annotations

from src.osint.active_funnel.model import Funnel


def load_funnel(engagement_id: str, conn=None) -> Funnel:
    """Always an empty :class:`Funnel` (no active-recon data on the CP)."""
    return Funnel()
