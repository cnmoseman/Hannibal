"""NVD 2.0 keyword discovery adapter.

Relocated verbatim from ``cve_lookup._lookup_nvd`` — the body is unchanged; it just lives
here now so every discovery provider is a peer module behind the registry. ``cve_lookup``
keeps a bound ``_lookup_nvd`` alias to this function so existing monkeypatches still bind.

NVD is US-gov public-domain data (no ToS constraint on paid engagements). Set ``NVD_API_KEY``
to raise the keyless rate limit; the keyless keyword endpoint throttles at ~5 req/30s, which
the funnel paces between product lookups (not here — one lookup is one call).
"""
from __future__ import annotations

from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _NVD_URL, _TIMEOUT, _nvd_cvss


async def lookup(term: str, *, api_key: Optional[str], limit: int,
                 client: httpx.AsyncClient) -> Optional[list[dict]]:
    """Query NVD 2.0 by keyword. Returns a (possibly empty) list on success, or None when NVD
    is unavailable (non-200 / error) so the caller can fall back offline."""
    headers = {"apiKey": api_key} if api_key else {}
    await audit_exec.record_api_call("nvd", _NVD_URL, target=term)
    r = await client.get(_NVD_URL, params={"keywordSearch": term, "resultsPerPage": limit},
                         headers=headers, timeout=_TIMEOUT)
    if r.status_code != 200:
        return None
    data = r.json()
    if not isinstance(data, dict):                   # valid JSON, wrong shape — no data
        return None
    out: list[dict] = []
    for v in (data.get("vulnerabilities") or [])[:limit]:
        cve = v.get("cve") or {}
        cid = cve.get("id")
        if not cid:
            continue
        desc = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score, sev = _nvd_cvss(cve.get("metrics") or {})
        out.append({"cve_id": cid, "cvss": score, "severity": sev, "epss": None,
                    "kev": None, "summary": desc[:300], "source": "nvd",
                    "sources": ["nvd"], "trending": None, "exploited": None})
    return out


async def discover(product: str, version: str, *, client: httpx.AsyncClient, limit: int,
                   api_key: Optional[str] = None) -> Optional[list[dict]]:
    """Uniform DiscoverySource entrypoint — build the keyword term and delegate to lookup()."""
    term = " ".join(f"{product} {version}".split()).strip()
    return await lookup(term or product, api_key=api_key, limit=limit, client=client)
