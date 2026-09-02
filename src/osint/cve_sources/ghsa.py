"""GitHub Security Advisories (GHSA) discovery adapter.

Queries GitHub's GraphQL ``securityVulnerabilities`` connection for a package and maps each
advisory's CVE identifier + CVSS + severity. Reuses the existing ``github_api_key`` (no new
credential); skips cleanly with ``None`` when no token is configured. Ecosystem-oriented like
OSV, so it's ADDITIVE — a miss never suppresses an NVD/CVEDB hit.

Written against GitHub's own published GraphQL schema; no third-party aggregator code involved.
"""
from __future__ import annotations

import re
from typing import Optional

import httpx

from src.osint import audit_exec
from src.osint.cve_lookup import _clean

_GQL_URL = "https://api.github.com/graphql"
_TIMEOUT = httpx.Timeout(15.0)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{3,}$", re.I)

# GitHub's SecurityAdvisoryEcosystem enum values, guessed conservatively from the product token.
_ECOSYSTEM_HINTS: dict[str, str] = {
    "php": "COMPOSER", "wordpress": "COMPOSER", "drupal": "COMPOSER",
    "node": "NPM", "nodejs": "NPM", "express": "NPM",
    "python": "PIP", "django": "PIP", "flask": "PIP",
    "rails": "RUBYGEMS", "ruby": "RUBYGEMS",
    "tomcat": "MAVEN", "struts": "MAVEN", "log4j": "MAVEN",
}

_QUERY = (
    "query($ecosystem:SecurityAdvisoryEcosystem,$package:String!){"
    "securityVulnerabilities(ecosystem:$ecosystem,package:$package,first:%d){"
    "nodes{severity advisory{summary identifiers{type value} "
    "cvss{score}}}}}"
)


def _severity(node: dict) -> Optional[str]:
    sev = node.get("severity")
    return str(sev).lower() if sev else None


async def discover(product: str, version: str, *, client: httpx.AsyncClient, limit: int,
                   token: Optional[str] = None) -> Optional[list[dict]]:
    """Query GHSA for a package. None when unavailable/no token; [] when nothing matched."""
    name = _clean(product)
    if not name or not token:
        return None
    eco = _ECOSYSTEM_HINTS.get(name.lower())
    variables = {"package": name, "ecosystem": eco}
    payload = {"query": _QUERY % max(1, min(limit, 50)), "variables": variables}
    try:
        await audit_exec.record_api_call("ghsa", _GQL_URL, target=name)
        r = await client.post(_GQL_URL, json=payload,
                              headers={"Authorization": f"bearer {token}"}, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:                                # unavailable — drives fallback
        return None
    if not isinstance(data, dict):                   # valid JSON, wrong shape — no data
        return None
    nodes = (((data.get("data") or {}).get("securityVulnerabilities") or {}).get("nodes")) or []
    out: list[dict] = []
    seen: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        adv = node.get("advisory") or {}
        cid = ""
        for ident in (adv.get("identifiers") or []):
            val = str(ident.get("value") or "")
            if (ident.get("type") == "CVE" or _CVE_RE.match(val)) and _CVE_RE.match(val):
                cid = val.upper()
                break
        if not cid or cid in seen:
            continue
        seen.add(cid)
        score = (adv.get("cvss") or {}).get("score")
        try:
            score = float(score) if score not in (None, 0, 0.0) else None
        except (TypeError, ValueError):
            score = None
        out.append({"cve_id": cid, "cvss": score, "severity": _severity(node), "epss": None,
                    "kev": None, "summary": str(adv.get("summary") or "")[:300],
                    "source": "ghsa", "sources": ["ghsa"], "trending": None, "exploited": None})
        if len(out) >= limit:
            break
    return out
