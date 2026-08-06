"""CVE correlation source.

Given a product (+ optional version), return REAL CVEs that apply to it. An online
source (NVD by default; Shodan CVEDB optional) is tried first, with an offline
`searchsploit`/Exploit-DB fallback so lookups still work air-gapped. Results are
cached per (source, product, version).

This module never invents CVE IDs — it only returns data from a real source. The LLM
layer consumes these to reason about which CVEs *apply* vs *could apply*; grounding it
in real data is what keeps weak/local models from hallucinating CVE identifiers.

Data model — each CVE is a dict:
    {cve_id, cvss, severity, epss, kev, summary, source[, edb_id]}
Fields not provided by a given source are None.

NOTE ON TERMS: Shodan CVEDB (source="cvedb") is free for NON-commercial use only.
NVD (default) is US-gov public data with no such restriction — prefer it for paid
engagements. Set an optional NVD_API_KEY env var to raise NVD's rate limit.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
from typing import Optional

import httpx

from src.osint import http_client
from src.osint import audit_exec

log = logging.getLogger(__name__)

_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVEDB_URL = "https://cvedb.shodan.io/cves"
_TIMEOUT = httpx.Timeout(15.0)
_MAX_CVES = 15

# Cache per (source, product, version) — CVE data is slow-moving; avoids re-querying
# the same product across many hosts in one scan.
_cache: dict[tuple[str, str, str], dict] = {}


def _clean(s: Optional[str]) -> str:
    return " ".join(str(s or "").split()).strip()


# Versioned product tokens in Server / X-Powered-By / tech strings, e.g.
# "Microsoft-IIS/10.0", "nginx/1.18.0", "Apache/2.4.49 (Ubuntu)", "PHP/7.4.3".
_PRODUCT_TOKEN_RE = re.compile(r"([A-Za-z][A-Za-z0-9._+-]*?)/(\d[\w.]*)")


def _fingerprint_products(*header_values: str) -> list[tuple[str, str]]:
    """Extract (product, version) pairs from Server/X-Powered-By/tech strings,
    de-duplicated and order-preserving. Pure. Tokens without a version are ignored
    (can't version-match a CVE without one)."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for val in header_values:
        for m in _PRODUCT_TOKEN_RE.finditer(val or ""):
            name, ver = m.group(1), m.group(2)
            key = (name.lower(), ver)
            if key not in seen:
                seen.add(key)
                out.append((name, ver))
    return out


def _preferred_metric(arr: list) -> dict:
    """Choose the authoritative CVSS entry from one NVD metrics array.

    A single CVE can carry several scorings — NVD's own analysis plus one or more
    CNA/secondary scores — and they appear in arbitrary order. Prefer NVD's own
    (`source == nvd@nist.gov`), then any `type == Primary`, else the first entry.

    Concretely: Zerologon (CVE-2020-1472) lists its V3.1 metrics as
    `[secure@microsoft.com 5.5 MEDIUM, nvd@nist.gov 10.0 CRITICAL]` — index 0 is
    Microsoft's secondary score, so a naive `arr[0]` reports 5.5 where NVD (and CISA)
    say 10.0. This selection reads the 10.0."""
    for e in arr:
        if isinstance(e, dict) and (e.get("source") or "").strip().lower() == "nvd@nist.gov":
            return e
    for e in arr:
        if isinstance(e, dict) and (e.get("type") or "").strip().lower() == "primary":
            return e
    return (arr[0] if arr and isinstance(arr[0], dict) else {})


def _nvd_cvss(metrics: dict) -> tuple[Optional[float], Optional[str]]:
    """Pull the authoritative CVSS base score/severity from NVD's metrics block.

    Within a CVSS version, prefer NVD's own scoring over secondary/CNA scores
    (see `_preferred_metric`); across versions, prefer newer (V3.1 → V3.0 → V2)."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            entry = _preferred_metric(arr)
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or entry.get("baseSeverity")
            try:
                score = float(score) if score is not None else None
            except (TypeError, ValueError):
                score = None
            return score, (str(sev).lower() if sev else None)
    return None, None


# ── CWE → coarse exploit category (deterministic; no LLM) ──────────────────────
# Drives the report's per-CVE label/tint. Kept small and high-signal: the CWEs an
# operator actually triages by. A CVE with none of these maps to category=None.
_CWE_CATEGORY: dict[str, str] = {
    # remote code / command execution — the "drop everything" bucket
    "CWE-94": "rce", "CWE-95": "rce", "CWE-77": "rce", "CWE-78": "rce",
    "CWE-88": "rce", "CWE-98": "rce", "CWE-434": "rce", "CWE-502": "rce", "CWE-917": "rce",
    "CWE-89": "sqli",
    "CWE-79": "xss",
    "CWE-22": "path-traversal", "CWE-23": "path-traversal", "CWE-36": "path-traversal",
    "CWE-918": "ssrf",
    "CWE-287": "auth-bypass", "CWE-306": "auth-bypass", "CWE-862": "auth-bypass",
    "CWE-863": "auth-bypass", "CWE-798": "auth-bypass", "CWE-522": "auth-bypass",
    "CWE-352": "csrf",
    "CWE-269": "priv-esc", "CWE-250": "priv-esc", "CWE-276": "priv-esc",
    "CWE-119": "memory-safety", "CWE-120": "memory-safety", "CWE-125": "memory-safety",
    "CWE-787": "memory-safety", "CWE-416": "memory-safety", "CWE-476": "memory-safety",
    "CWE-190": "memory-safety",
    "CWE-400": "dos", "CWE-770": "dos", "CWE-674": "dos", "CWE-835": "dos",
    "CWE-200": "info-disclosure", "CWE-209": "info-disclosure",
    "CWE-532": "info-disclosure", "CWE-359": "info-disclosure",
}

# Worst-first: when a CVE carries several CWEs, report the most offensive category.
_CATEGORY_PRIORITY: tuple[str, ...] = (
    "rce", "sqli", "ssrf", "auth-bypass", "path-traversal", "xss",
    "priv-esc", "memory-safety", "csrf", "dos", "info-disclosure",
)

# Short human labels for the report chips/tooltips.
CATEGORY_LABEL: dict[str, str] = {
    "rce": "RCE", "sqli": "SQL injection", "xss": "XSS", "ssrf": "SSRF",
    "auth-bypass": "Auth bypass", "path-traversal": "Path traversal", "csrf": "CSRF",
    "priv-esc": "Priv-esc", "memory-safety": "Memory safety", "dos": "DoS",
    "info-disclosure": "Info disclosure",
}

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{3,}$", re.I)


def _categorize(cwes: list[str]) -> Optional[str]:
    """Map a CVE's CWE list to a single coarse exploit category (worst-first)."""
    cats = {_CWE_CATEGORY[c] for c in cwes if c in _CWE_CATEGORY}
    return next((c for c in _CATEGORY_PRIORITY if c in cats), None)


def _nvd_cwes(cve: dict) -> list[str]:
    """CWE identifiers from an NVD CVE record's `weaknesses` block, de-duplicated."""
    out: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = str(d.get("value") or "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


async def _lookup_nvd(term: str, *, api_key: Optional[str], limit: int,
                      client: httpx.AsyncClient) -> Optional[list[dict]]:
    """Query NVD 2.0 by keyword. Returns a (possibly empty) list on success, or None
    when NVD is unavailable (non-200 / error) so the caller can fall back offline."""
    headers = {"apiKey": api_key} if api_key else {}
    await audit_exec.record_api_call("nvd", _NVD_URL, target=term)
    r = await client.get(_NVD_URL, params={"keywordSearch": term, "resultsPerPage": limit},
                         headers=headers, timeout=_TIMEOUT)
    if r.status_code != 200:
        return None
    data = r.json()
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
                    "kev": None, "summary": desc[:300], "source": "nvd"})
    return out


async def _lookup_cvedb(product: str, version: str, *, limit: int,
                        client: httpx.AsyncClient) -> Optional[list[dict]]:
    """Query Shodan CVEDB by product (keyless). Returns list on success, None if
    unavailable. Carries EPSS + KEV, which NVD's keyword endpoint doesn't."""
    term = _clean(f"{product} {version}")
    await audit_exec.record_api_call("cvedb", _CVEDB_URL, target=term or product)
    r = await client.get(_CVEDB_URL, params={"product": term or product}, timeout=_TIMEOUT)
    if r.status_code != 200:
        return None
    data = r.json()
    out: list[dict] = []
    for c in (data.get("cves") or [])[:limit]:
        out.append({"cve_id": c.get("cve_id") or c.get("id"),
                    "cvss": c.get("cvss"), "severity": None,
                    "epss": c.get("epss"), "kev": c.get("kev"),
                    "summary": str(c.get("summary") or "")[:300], "source": "cvedb"})
    return out


async def _lookup_searchsploit(term: str) -> list[dict]:
    """Offline fallback: Exploit-DB via `searchsploit --json`. Returns exploit leads
    (with a CVE id when the entry carries one). Empty list if not installed."""
    if not shutil.which("searchsploit") or not term:
        return []
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            "searchsploit", "--json", *term.split(),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
    except Exception:
        # Kill the child on timeout/error so a slow searchsploit isn't left orphaned
        # (repeated CVE lookups would otherwise accumulate detached processes).
        if proc is not None and proc.returncode is None:
            try: proc.kill()
            except ProcessLookupError: pass
        return []
    try:
        data = json.loads(out.decode("utf-8", "replace") or "{}")
    except ValueError:
        return []
    results: list[dict] = []
    for e in (data.get("RESULTS_EXPLOIT") or [])[:_MAX_CVES]:
        codes = str(e.get("Codes") or "")
        cve = next((c for c in codes.split(";") if c.strip().startswith("CVE-")), "")
        results.append({"cve_id": cve.strip() or None, "cvss": None, "severity": None,
                        "epss": None, "kev": None,
                        "summary": str(e.get("Title") or "").strip(),
                        "edb_id": e.get("EDB-ID"), "source": "exploitdb"})
    return results


async def lookup_cves(product: str, version: Optional[str] = None, *,
                      source: str = "nvd", limit: int = _MAX_CVES,
                      api_key: Optional[str] = None,
                      client: Optional[httpx.AsyncClient] = None) -> dict:
    """Return applicable CVEs for a product (+ optional version).

    Tries the online `source` first; on unavailability (network/HTTP error, not an
    empty result) falls back to offline searchsploit. Returns:
        {product, version, cves:[...], count, source[, error]}
    """
    product = _clean(product)
    version = _clean(version)
    if not product:
        return {"product": "", "version": version, "cves": [], "count": 0,
                "source": source, "error": "no product"}

    key = (source, product.lower(), version.lower())
    if key in _cache:
        return _cache[key]

    term = _clean(f"{product} {version}")
    api_key = api_key or os.environ.get("NVD_API_KEY")

    own_client = client is None
    if own_client:
        client = http_client.async_client(headers={"Accept": "application/json"})
    try:
        online: Optional[list[dict]] = None
        try:
            if source == "cvedb":
                online = await _lookup_cvedb(product, version, limit=limit, client=client)
            else:
                online = await _lookup_nvd(term, api_key=api_key, limit=limit, client=client)
        except Exception as exc:  # timeout / connect / parse — treat as unavailable
            log.info("online CVE lookup failed for %r (%s) — trying searchsploit", term, exc)
            online = None

        if online is None:                       # online UNAVAILABLE → offline fallback
            offline = await _lookup_searchsploit(term)
            result = {"product": product, "version": version, "cves": offline,
                      "count": len(offline), "source": "exploitdb" if offline else source}
        else:                                    # online available (may be empty) — trust it
            result = {"product": product, "version": version, "cves": online,
                      "count": len(online), "source": source}
    finally:
        if own_client:
            await client.aclose()

    _cache[key] = result
    return result
