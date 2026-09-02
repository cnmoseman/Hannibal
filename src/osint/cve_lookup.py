"""CVE correlation source.

Given a product (+ optional version), return REAL CVEs that apply to it. An online
source (NVD by default; Shodan CVEDB optional) is tried first, with an offline
`searchsploit`/Exploit-DB fallback so lookups still work air-gapped. Results are
cached per (source, product, version).

This module never invents CVE IDs — it only returns data from a real source. The LLM
layer consumes these to reason about which CVEs *apply* vs *could apply*; grounding it
in real data is what keeps weak/local models from hallucinating CVE identifiers.

Data model — each CVE is a dict:
    {cve_id, cvss, severity, epss, kev, summary, source, sources, trending, exploited[, edb_id]}
Fields not provided by a given source are None (`""` for summary). `sources` is the union of
every provider that reported the id (multi-source mode); `source` stays the primary provider
string for back-compat consumers. `trending`/`exploited` come from the CVE Crowd signal overlay.

Discovery now runs through the pluggable `cve_sources` registry: `source="auto"` fans out over
every enabled provider (NVD, Shodan CVEDB, OSV, GHSA, VulnCheck, ENISA EUVD) and overlays EPSS +
CVE Crowd signals; `source="nvd"`/`"cvedb"` force a single provider for back-compat. The offline
searchsploit + local SQLite mirror fallback is unchanged: if every online provider is
unavailable, the offline lead is returned exactly as before.

NOTE ON TERMS: Shodan CVEDB (source="cvedb") is free for NON-commercial use only.
NVD (default) is US-gov public data with no such restriction — prefer it for paid
engagements. Set an optional NVD_API_KEY env var to raise NVD's rate limit.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Optional

import httpx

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



async def lookup_cves(product: str, version: Optional[str] = None, *,
                      source: str = "nvd", limit: int = _MAX_CVES,
                      api_key: Optional[str] = None,
                      client: Optional[httpx.AsyncClient] = None) -> dict:
    """Return applicable CVEs for a product (+ optional version).

    Delegates discovery to the pluggable ``cve_sources`` registry (lazy-imported to avoid an
    import cycle). ``source="auto"`` fans out over every enabled provider and overlays EPSS +
    CVE Crowd signals; ``source="nvd"``/``"cvedb"``/``"exploitdb"`` force a single provider for
    back-compat. On total online unavailability the registry falls back to offline searchsploit
    exactly as before. Cached per (source, product, version). Returns:
        {product, version, cves:[...], count, source[, error]}
    where ``source`` is a ``+``-joined provenance string of the providers that were available and
    each CVE dict also carries ``epss``/``trending``/``exploited``/``sources``.
    """
    product = _clean(product)
    version = _clean(version)
    if not product:
        return {"product": "", "version": version, "cves": [], "count": 0,
                "source": source, "error": "no product"}

    key = (source, product.lower(), version.lower())
    if key in _cache:
        return _cache[key]

    # Lazy import: the registry's adapters import this module's shared parsers, so importing it
    # at module scope would be a cycle. Matches the codebase's function-local import pattern.
    from src.osint.cve_sources import registry

    records, sources_used = await registry.discover_all(
        product, version, source=source, limit=limit, api_key=api_key, client=client)
    src = "+".join(sources_used) if sources_used else source
    result = {"product": product, "version": version, "cves": records,
              "count": len(records), "source": src}
    _cache[key] = result
    return result


# ── Discovery adapters (relocated to the cve_sources package) ─────────────────────────────────
# The per-provider bodies now live in src/osint/cve_sources/*.py so every provider is a peer
# module behind the registry. These module-level aliases are kept so existing callers/tests that
# reference cve_lookup._lookup_nvd / _lookup_cvedb / _lookup_searchsploit (including
# monkeypatch.setattr on this module) still bind — the registry invokes them THROUGH this module,
# so a test's monkeypatch is honored. Imported at the bottom, after the shared parsers above are
# defined, so the adapters can import those parsers back from here without a partial-init failure.
from src.osint.cve_sources import cvedb as _cvedb_mod  # noqa: E402
from src.osint.cve_sources import nvd as _nvd_mod  # noqa: E402
from src.osint.cve_sources import searchsploit as _searchsploit_mod  # noqa: E402

_lookup_nvd = _nvd_mod.lookup
_lookup_cvedb = _cvedb_mod.lookup
_lookup_searchsploit = _searchsploit_mod.lookup
