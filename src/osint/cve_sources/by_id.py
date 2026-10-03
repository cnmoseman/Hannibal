"""CVE-id-keyed multi-source resolver.

The registry's ``discover_all`` answers "what CVEs apply to this product+version?" and is
PRODUCT+VERSION keyed. The standalone grade stage (``active_funnel.cve_enrich.enrich_cve_severity``)
holds only BARE CVE ids with no product context, so it cannot call ``discover_all``. This module
is the id-keyed sibling: given a set of CVE ids, fan out over the id-capable providers, merge
each id's records with the same ``base.merge_records`` authority rules, overlay FIRST.org EPSS,
and return a grade-shaped dict per id.

Providers (each a thin peer of its adapter's ``discover()``):
  • NVD  — GET the 2.0 API by ``cveId`` (the id endpoint, not keywordSearch); carries the CWE
    list, so this is the one provider that fills ``category`` (via cve_lookup._categorize).
  • VulnCheck (keyed) — GET the NVD++ index by ``cve``; surfaces VulnCheck's own KEV beyond the
    lagging mirror ``cisaExploitAdd``.
  • Shodan CVEDB (keyless) — GET the single-CVE ``/cve/{id}`` endpoint (distinct from the product
    ``/cves`` endpoint the discovery adapter uses); carries CVSS/KEV/EPSS. Non-commercial terms —
    droppable via the same ``osint.cve_sources`` config order the discovery path honors.
  • OSV (keyless) — GET ``/v1/vulns/{id}``; a numeric CVSS is rare (usually a vector string), so
    treated as additive.

GHSA / ENISA EUVD are omitted from v1: they are ecosystem/text keyed with no clean single-id
endpoint. A documented coverage gap, not a regression (neither was ever in the grade-stage
fallback). Every ``*_by_id`` returns a ``base.normalized``-shaped dict (plus a ``category`` key)
or ``None`` when the provider is unavailable/keyless, and never raises. ``resolve_ids`` never
raises. Written against each provider's OWN published API — no third-party aggregator code.
"""
from __future__ import annotations

import logging
import os
from typing import Iterable, Optional

import httpx

from src.osint import audit_exec, http_client
from src.osint.api_services import field_value
from src.osint.cve_lookup import (_CVE_ID_RE, _NVD_URL, _TIMEOUT, _categorize, _nvd_cvss,
                                   _nvd_cwes)
from src.osint.cve_sources import base, registry, vulncheck
from src.severity import from_cvss

log = logging.getLogger(__name__)

# Single-CVE endpoints — distinct from the product endpoints the discovery adapters hit.
_CVEDB_ID_URL = "https://cvedb.shodan.io/cve/"
_OSV_ID_URL = "https://api.osv.dev/v1/vulns/"


async def nvd_by_id(cve_id: str, *, api_key: Optional[str],
                    client: httpx.AsyncClient) -> Optional[dict]:
    """Resolve one CVE via NVD's 2.0 ``cveId`` endpoint → normalized record with ``category``
    (from the CWE list), or ``None`` when unavailable. Never raises."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return None
    headers = {"apiKey": api_key} if api_key else {}
    try:
        await audit_exec.record_api_call("nvd", _NVD_URL, target=cid)
        r = await client.get(_NVD_URL, params={"cveId": cid}, headers=headers, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:                                # unavailable — additive, never sinks resolve
        return None
    if not isinstance(data, dict):                   # valid JSON, wrong shape — no data
        return None
    vulns = data.get("vulnerabilities") or []
    if not vulns or not isinstance(vulns[0], dict):
        return None
    cve = vulns[0].get("cve")
    if not isinstance(cve, dict):
        return None
    rid = str(cve.get("id") or cid).upper()
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    score, sev = _nvd_cvss(cve.get("metrics") or {})
    rec = base.normalized(rid, cvss=score, severity=sev,
                          kev=True if cve.get("cisaExploitAdd") else None,
                          summary=desc[:300], source="nvd", sources=["nvd"])
    rec["category"] = _categorize(_nvd_cwes(cve))
    return rec


async def vulncheck_by_id(cve_id: str, *, api_key: Optional[str],
                          client: httpx.AsyncClient) -> Optional[dict]:
    """Resolve one CVE via VulnCheck's NVD++ index by ``cve`` (keyed). ``None`` without a key or
    when unavailable. Surfaces VulnCheck KEV beyond the mirror's lagging cisaExploitAdd. Never raises."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid) or not api_key:
        return None
    try:
        await audit_exec.record_api_call("vulncheck", vulncheck._URL, target=cid)
        r = await client.get(vulncheck._URL, params={"cve": cid},
                             headers={"Authorization": f"Bearer {api_key}"}, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    items = data.get("data") or data.get("vulnerabilities") or []
    item = next((it for it in items if isinstance(it, dict)), None)
    if item is None:
        return None
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    score, sev = _nvd_cvss(cve.get("metrics") or {})
    kev = True if (cve.get("cisaExploitAdd") or item.get("vulncheck_kev")) else None
    rec = base.normalized(cid, cvss=score, severity=sev, kev=kev, summary=desc[:300],
                          source="vulncheck", sources=["vulncheck"],
                          exploited=(vulncheck._exploited(item) or vulncheck._exploited(cve)))
    rec["category"] = None
    return rec


async def cvedb_by_id(cve_id: str, *, client: httpx.AsyncClient) -> Optional[dict]:
    """Resolve one CVE via Shodan CVEDB's single-CVE ``/cve/{id}`` endpoint (keyless) → CVSS/KEV/EPSS,
    or ``None`` when unavailable. Non-commercial terms; droppable via config order. Never raises."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return None
    url = _CVEDB_ID_URL + cid
    try:
        await audit_exec.record_api_call("cvedb", url, target=cid)
        r = await client.get(url, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    rid = str(data.get("cve_id") or data.get("id") or cid).upper()
    rec = base.normalized(rid, cvss=data.get("cvss"), epss=data.get("epss"), kev=data.get("kev"),
                          summary=str(data.get("summary") or "")[:300],
                          source="cvedb", sources=["cvedb"])
    rec["category"] = None
    return rec


async def osv_by_id(cve_id: str, *, client: httpx.AsyncClient) -> Optional[dict]:
    """Resolve one CVE via OSV's single-vuln ``/v1/vulns/{id}`` endpoint (keyless). Additive — a
    numeric CVSS is rare. ``None`` when unavailable. Never raises."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return None
    url = _OSV_ID_URL + cid
    try:
        await audit_exec.record_api_call("osv", url, target=cid)
        r = await client.get(url, timeout=_TIMEOUT)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    from src.osint.cve_sources import osv as _osv
    sev = _osv._severity_label(data)
    score = _osv._cvss_score(data)
    summary = str(data.get("summary") or data.get("details") or "")[:300]
    rec = base.normalized(cid, cvss=score, severity=sev, summary=summary,
                          source="osv", sources=["osv"])
    rec["category"] = None
    return rec


async def resolve_ids(cve_ids: Iterable[str], *, client: Optional[httpx.AsyncClient] = None,
                      creds: Optional[dict] = None, limit: int = 200) -> dict[str, dict]:
    """Fan out over the id-capable providers for each CVE id, merge per id (NVD-authoritative CVSS,
    KEV OR-ed, EPSS filled), overlay batched FIRST.org EPSS, and return a grade-shaped dict per id
    that produced any record:
        {CID_UPPER: {"cvss", "severity", "category", "kev", "epss", "sources"}}
    Never raises; ids that no provider resolves are simply absent."""
    ids: list[str] = []
    seen: set[str] = set()
    for x in (cve_ids or []):
        c = str(x or "").strip().upper()
        if _CVE_ID_RE.match(c) and c not in seen:
            seen.add(c)
            ids.append(c)
            if len(ids) >= limit:
                break
    if not ids:
        return {}

    creds = creds if creds is not None else registry._load_creds()
    nvd_key = field_value("nvd_api_key", creds) or os.environ.get("NVD_API_KEY") or None
    vc_key = field_value("vulncheck_api_key", creds) or None

    own_client = client is None
    if own_client:
        # Pin IPv4 like cve_db: the no-IPv6 box can't reach services.nvd.nist.gov / api.first.org
        # otherwise (httpx does not fall back from a dead AAAA to A on connect).
        client = http_client.async_client(headers={"Accept": "application/json"}, ipv4=True)
    try:
        # id-capable adapters, keyed by name, gated on credentials, in the configured provider order.
        catalog = {
            "nvd": lambda cid: nvd_by_id(cid, api_key=nvd_key, client=client),
            "vulncheck": lambda cid: vulncheck_by_id(cid, api_key=vc_key, client=client),
            "cvedb": lambda cid: cvedb_by_id(cid, client=client),
            "osv": lambda cid: osv_by_id(cid, client=client),
        }
        enabled = {"nvd": True, "vulncheck": bool(vc_key), "cvedb": True, "osv": True}
        order = [n for n in registry._configured_order() if n in catalog and enabled[n]]
        if not order:
            return {}

        async def _run(cid, factory):
            try:
                return cid, await factory(cid)
            except Exception:                        # one provider must never sink the pass
                return cid, None

        coros = [_run(cid, catalog[name]) for cid in ids for name in order]
        buckets: dict[str, list[dict]] = {cid: [] for cid in ids}
        from src.common.fanout import FANOUT_LIMIT, as_completed_bounded
        async for cid, rec in as_completed_bounded(coros, limit=min(len(coros), FANOUT_LIMIT)):
            if rec is not None:
                buckets[cid].append(rec)

        merged: dict[str, dict] = {}
        for cid in ids:
            recs = buckets.get(cid) or []
            if not recs:
                continue
            m = base.merge_records([recs])
            if not m:
                continue
            rec = m[0]
            # merge_records (_coerce) doesn't carry 'category'; overlay it from the provider that
            # set one (only NVD-by-id does, via the CWE list).
            rec["category"] = next((s.get("category") for s in recs if s.get("category")), None)
            merged[cid] = rec

        # EPSS overlay: fill only ids the merged records left unscored, in one batched FIRST call.
        need_epss = [cid for cid, rec in merged.items() if rec.get("epss") is None]
        if need_epss:
            from src.osint import cve_db
            try:
                emap = await cve_db.fetch_epss(need_epss, client=client)
            except Exception:
                emap = {}
            for cid, prob in (emap or {}).items():
                cu = str(cid).upper()
                if cu in merged and merged[cu].get("epss") is None and prob is not None:
                    merged[cu]["epss"] = prob

        out: dict[str, dict] = {}
        for cid, rec in merged.items():
            cvss = rec.get("cvss")
            out[cid] = {
                "cvss": cvss,
                "severity": rec.get("severity") or from_cvss(cvss),
                "category": rec.get("category"),
                "kev": bool(rec.get("kev")),
                "epss": rec.get("epss"),
                "sources": list(rec.get("sources") or []),
            }
        return out
    finally:
        if own_client:
            await client.aclose()
