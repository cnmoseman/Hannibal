"""ENISA EU Vulnerability Database (EUVD) discovery adapter (keyless).

ENISA's EUVD publishes its own vulnerability records that cross-reference CVE ids via
``aliases``. We query the public REST API by product text and map each record's aliases → CVE
id, with ``baseScore`` → CVSS. Keyless and ADDITIVE — a miss never suppresses an NVD/CVEDB hit.

Written against ENISA's own published EUVD REST API; no third-party aggregator code involved.
"""
from __future__ import annotations

import re
from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _clean

_URL = "https://euvd.enisa.europa.eu/api/search"
_TIMEOUT = httpx.Timeout(15.0)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,}", re.I)


def _aliases(item: dict) -> list[str]:
    """EUVD ``aliases`` may be a list or a newline/space-separated string — normalize to CVE ids."""
    raw = item.get("aliases")
    text = " ".join(raw) if isinstance(raw, list) else str(raw or "")
    return [m.group(0).upper() for m in _CVE_RE.finditer(text)]


def _score(item: dict) -> Optional[float]:
    for k in ("baseScore", "base_score", "cvssBaseScore"):
        raw = item.get(k)
        if raw is not None:
            try:
                return float(raw)
            except (TypeError, ValueError):
                pass
    return None


async def discover(product: str, version: str, *, client: httpx.AsyncClient,
                   limit: int) -> Optional[list[dict]]:
    """Query EUVD for a product. None when unavailable; [] when nothing matched."""
    term = _clean(f"{product} {version}") or _clean(product)
    if not term:
        return None
    try:
        await audit_exec.record_api_call("euvd", _URL, target=term)
        r = await client.get(_URL, params={"text": term, "size": limit}, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:                                # unavailable — drives fallback
        return None
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("items") or data.get("vulnerabilities") or []
    else:                                            # valid JSON, wrong shape — no data
        return None
    out: list[dict] = []
    seen: set[str] = set()
    for it in (items or []):
        if not isinstance(it, dict):
            continue
        score = _score(it)
        summary = str(it.get("description") or it.get("summary") or "")[:300]
        for cid in _aliases(it):
            if cid in seen:
                continue
            seen.add(cid)
            out.append({"cve_id": cid, "cvss": score, "severity": None, "epss": None,
                        "kev": None, "summary": summary, "source": "euvd",
                        "sources": ["euvd"], "trending": None, "exploited": None})
            if len(out) >= limit:
                return out
    return out
