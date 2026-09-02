"""OSV.dev discovery adapter (keyless).

Google's Open Source Vulnerabilities database aggregates advisories across language ecosystems
(npm, PyPI, Maven, Go, crates.io, …). We POST the query API with the fingerprinted product as a
package name and map each returned vuln's ``aliases`` to its CVE id(s). Ecosystem-oriented, so a
Server-banner token often won't match — treated as purely ADDITIVE: a hit augments the NVD/CVEDB
set, a miss ([] or None) never suppresses it.

Written against OSV's own published query API (https://google.github.io/osv.dev/post-v1-query/);
no third-party aggregator code is involved.
"""
from __future__ import annotations

import re
from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _clean

_OSV_URL = "https://api.osv.dev/v1/query"
_TIMEOUT = httpx.Timeout(15.0)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{3,}$", re.I)

# Conservative product-token → OSV ecosystem guesses. Unknown tokens query without an ecosystem
# (OSV accepts a bare package+version for some records) and simply miss when it can't resolve.
_ECOSYSTEM_HINTS: dict[str, str] = {
    "php": "Packagist", "wordpress": "Packagist", "drupal": "Packagist",
    "node": "npm", "nodejs": "npm", "express": "npm",
    "python": "PyPI", "django": "PyPI", "flask": "PyPI",
    "rails": "RubyGems", "ruby": "RubyGems",
    "tomcat": "Maven", "struts": "Maven", "log4j": "Maven",
}


def _severity_label(v: dict) -> Optional[str]:
    ds = v.get("database_specific") or {}
    sev = ds.get("severity") or v.get("severity_label")
    return str(sev).lower() if sev else None


def _cvss_score(v: dict) -> Optional[float]:
    """A numeric base score if OSV happens to carry one (rare — usually a CVSS vector string)."""
    for s in (v.get("severity") or []):
        if isinstance(s, dict):
            raw = s.get("score")
            try:
                return float(raw)
            except (TypeError, ValueError):
                continue
    return None


async def discover(product: str, version: str, *, client: httpx.AsyncClient,
                   limit: int) -> Optional[list[dict]]:
    """Query OSV for a package+version. None on unavailability; [] when nothing matched."""
    name = _clean(product)
    if not name:
        return None
    body: dict = {"package": {"name": name}}
    if version:
        body["version"] = version
    eco = _ECOSYSTEM_HINTS.get(name.lower())
    if eco:
        body["package"]["ecosystem"] = eco
    try:
        await audit_exec.record_api_call("osv", _OSV_URL, target=name)
        r = await client.post(_OSV_URL, json=body, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:                                # unavailable (network/parse) — drives fallback
        return None
    if not isinstance(data, dict):                   # valid JSON, wrong shape — treat as no data
        return None
    out: list[dict] = []
    seen: set[str] = set()
    for v in (data.get("vulns") or []):
        if not isinstance(v, dict):
            continue
        aliases = [a for a in (v.get("aliases") or []) if _CVE_RE.match(str(a))]
        if not aliases:
            continue
        sev, score = _severity_label(v), _cvss_score(v)
        summary = str(v.get("summary") or v.get("details") or "")[:300]
        for cid in aliases:
            cid = cid.upper()
            if cid in seen:
                continue
            seen.add(cid)
            out.append({"cve_id": cid, "cvss": score, "severity": sev, "epss": None,
                        "kev": None, "summary": summary, "source": "osv",
                        "sources": ["osv"], "trending": None, "exploited": None})
            if len(out) >= limit:
                return out
    return out
