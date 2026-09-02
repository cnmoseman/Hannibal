"""VulnCheck NVD++ discovery adapter (keyed) with exploit-intel signal.

VulnCheck's ``/v3/index/nist-nvd2`` index mirrors NVD 2.0 records (NVD++), so each item is the
familiar NVD ``cve`` object and we reuse Hannibal's own NVD parsers. VulnCheck also tracks
known-exploited intel (its own KEV + exploit feeds); when an item carries that marker we set
``exploited=True``. Requires a Bearer ``vulncheck_api_key``; skips with ``None`` when absent.

Written against VulnCheck's own published v3 REST API; no third-party aggregator code involved.
"""
from __future__ import annotations

from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _clean, _nvd_cvss

_URL = "https://api.vulncheck.com/v3/index/nist-nvd2"
_TIMEOUT = httpx.Timeout(15.0)


def _exploited(item: dict) -> Optional[bool]:
    """True when VulnCheck flags the CVE as known-exploited (its KEV / exploit intel)."""
    if item.get("vulncheck_kev") or item.get("cisaExploitAdd"):
        return True
    xdb = item.get("vulncheck_xdb") or item.get("exploits")
    if isinstance(xdb, list) and xdb:
        return True
    return None


async def discover(product: str, version: str, *, client: httpx.AsyncClient, limit: int,
                   api_key: Optional[str] = None) -> Optional[list[dict]]:
    """Query VulnCheck NVD++ for a product+version. None when unavailable/no key; [] when empty."""
    term = _clean(f"{product} {version}") or _clean(product)
    if not term or not api_key:
        return None
    try:
        await audit_exec.record_api_call("vulncheck", _URL, target=term)
        r = await client.get(_URL, params={"keywordSearch": term, "resultsPerPage": limit},
                             headers={"Authorization": f"Bearer {api_key}"}, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:                                # unavailable — drives fallback
        return None
    if not isinstance(data, dict):                   # valid JSON, wrong shape — no data
        return None
    items = data.get("data") or data.get("vulnerabilities") or []
    out: list[dict] = []
    for it in items[:limit]:
        if not isinstance(it, dict):
            continue
        cve = it.get("cve") if isinstance(it.get("cve"), dict) else it
        cid = str(cve.get("id") or "").upper()
        if not cid:
            continue
        desc = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score, sev = _nvd_cvss(cve.get("metrics") or {})
        out.append({"cve_id": cid, "cvss": score, "severity": sev, "epss": None,
                    "kev": True if (cve.get("cisaExploitAdd") or it.get("vulncheck_kev")) else None,
                    "summary": desc[:300], "source": "vulncheck", "sources": ["vulncheck"],
                    "trending": None, "exploited": _exploited(it) or _exploited(cve)})
    return out
