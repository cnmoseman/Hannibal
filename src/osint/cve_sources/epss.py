"""EPSS signal adapter — a thin wrapper over the ONE FIRST.org client that already exists.

FIRST.org EPSS (exploit-prediction probability) was built before this layer, living in
``cve_db.fetch_epss``. Rather than duplicate a second FIRST client, this SignalSource delegates
to it so EPSS enters the registry uniformly with the other overlays and there is a single source
of truth. Returns ``{cve_id: {"epss": prob}}`` for scored ids; ``{}`` on any failure (never raises).
"""
from __future__ import annotations

import httpx

from src.osint import cve_db


async def enrich(cve_ids, *, client: httpx.AsyncClient) -> dict:
    """Overlay EPSS probabilities onto the given CVE ids via cve_db.fetch_epss (never raises)."""
    try:
        scores = await cve_db.fetch_epss(cve_ids, client=client)
    except Exception:
        return {}
    return {cid: {"epss": prob} for cid, prob in (scores or {}).items() if prob is not None}
