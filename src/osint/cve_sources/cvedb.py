"""Shodan CVEDB discovery adapter (keyless).

Relocated from ``cve_lookup._lookup_cvedb`` unchanged. Carries EPSS + KEV, which NVD's keyword
endpoint doesn't. NOTE ON TERMS: Shodan CVEDB is free for NON-commercial use only — keep it OFF
for paid engagements (the registry order can drop it). ``cve_lookup._lookup_cvedb`` aliases here.
"""
from __future__ import annotations

from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _CVEDB_URL, _TIMEOUT, _clean


async def lookup(product: str, version: str, *, limit: int,
                 client: httpx.AsyncClient) -> Optional[list[dict]]:
    """Query Shodan CVEDB by product (keyless). Returns list on success, None if unavailable."""
    term = _clean(f"{product} {version}")
    await audit_exec.record_api_call("cvedb", _CVEDB_URL, target=term or product)
    r = await client.get(_CVEDB_URL, params={"product": term or product}, timeout=_TIMEOUT)
    if r.status_code != 200:
        return None
    data = r.json()
    if not isinstance(data, dict):                   # valid JSON, wrong shape — no data
        return None
    out: list[dict] = []
    for c in (data.get("cves") or [])[:limit]:
        out.append({"cve_id": c.get("cve_id") or c.get("id"),
                    "cvss": c.get("cvss"), "severity": None,
                    "epss": c.get("epss"), "kev": c.get("kev"),
                    "summary": str(c.get("summary") or "")[:300], "source": "cvedb",
                    "sources": ["cvedb"], "trending": None, "exploited": None})
    return out


async def discover(product: str, version: str, *, client: httpx.AsyncClient,
                   limit: int) -> Optional[list[dict]]:
    """Uniform DiscoverySource entrypoint."""
    return await lookup(product, version, limit=limit, client=client)
