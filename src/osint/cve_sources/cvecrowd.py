"""CVE Crowd trending/exploited SIGNAL adapter (live-only).

CVE Crowd surfaces CVEs currently being discussed / seen in the wild across the fediverse and
other public chatter. This SignalSource fetches the current trending set and overlays
``trending=True`` (and ``exploited=True`` when the provider flags in-the-wild activity) onto any
of the queried CVE ids that appear in it.

LIVE-ONLY by design: trending is time-sensitive, so it is NEVER persisted to the offline mirror
(a stale "trending" chip in a week-old report would mislead). Every run reflects point-in-time
chatter. Optional ``cvecrowd_api_key`` raises the rate limit; keyless still works for the public
trending feed. Returns ``{}`` on any failure (never raises).

Written against CVE Crowd's own published API; no third-party aggregator code involved.
"""
from __future__ import annotations

import re
from typing import Optional

import httpx

from src.osint import audit_exec

_URL = "https://cvecrowd.com/api/v1/trending"
_TIMEOUT = httpx.Timeout(10.0)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,}", re.I)


def _rows(data) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("data") or data.get("cves") or data.get("results") or []
    return []


async def enrich(cve_ids, *, client: httpx.AsyncClient, api_key: Optional[str] = None) -> dict:
    """Overlay trending/exploited for any of ``cve_ids`` in CVE Crowd's current trending set."""
    wanted = {str(c).strip().upper() for c in (cve_ids or []) if _CVE_RE.match(str(c).strip())}
    if not wanted:
        return {}
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    try:
        await audit_exec.record_api_call("cvecrowd", _URL, target=next(iter(wanted)))
        r = await client.get(_URL, headers=headers, timeout=_TIMEOUT)
        if r.status_code != 200:
            return {}
        data = r.json()
    except Exception:
        return {}
    out: dict = {}
    for row in _rows(data):
        if isinstance(row, str):
            cid, in_wild = row.strip().upper(), None
        elif isinstance(row, dict):
            cid = str(row.get("cve") or row.get("cve_id") or row.get("id") or "").strip().upper()
            in_wild = True if (row.get("exploited") or row.get("in_the_wild")) else None
        else:
            continue
        if cid and cid in wanted:
            overlay = {"trending": True}
            if in_wild:
                overlay["exploited"] = True
            out[cid] = overlay
    return out
