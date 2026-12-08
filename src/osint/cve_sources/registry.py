"""Registry + orchestrator for the pluggable multi-source CVE enrichment layer.

``discover_all(product, version, source=…)`` builds the ordered set of enabled DISCOVERY
adapters (gated on config + available credentials), runs them CONCURRENTLY within a bounded
budget (reusing the shared ``common.fanout.as_completed_bounded`` primitive), merges their
records (``base.merge_records`` — NVD-authoritative CVSS wins, sources unioned), then overlays
the SIGNAL adapters (EPSS + CVE Crowd). Returns ``(records, sources_used)``.

Offline-graceful contract, identical to the pre-existing single-source path:
  • Every adapter is wrapped so one bad/slow/keyless provider never sinks the pass.
  • A missing key silently skips its provider.
  • If EVERY online discovery provider is unavailable (all returned ``None``), it falls through
    to the offline Exploit-DB searchsploit adapter (via the ``cve_lookup`` alias, so test
    monkeypatches still bind) exactly as before.
  • ``None`` (unavailable) vs ``[]`` (available-but-empty) is preserved: a single available
    provider — even empty — suppresses the offline fallback.
  • Signal overlays are pure additions; they run only in multi-source ("auto") mode so the
    single-provider back-compat path makes exactly the calls it always did.

``source``: ``"nvd"``/``"cvedb"``/``"exploitdb"`` force a single provider (back-compat);
``"auto"`` (the multi-source default the HTTP surface uses) runs the full enabled registry.
"""
from __future__ import annotations

import logging
import os
from typing import Optional

import httpx

from src.osint import cve_lookup, http_client
from src.osint.api_services import field_value
from src.osint.cve_sources import base, circl, cvecrowd, epss, euvd, ghsa, osv, vulncheck

log = logging.getLogger(__name__)

_MAX = cve_lookup._MAX_CVES

# Default discovery order (best-provenance first). VulnCheck (NVD++, keyed) and GHSA (keyed)
# only appear when their key is present; the rest are keyless. searchsploit is NOT in this list
# — it is the offline fallback, run only when every online provider is unavailable.
_DEFAULT_ORDER = ["vulncheck", "nvd", "osv", "euvd", "ghsa", "cvedb"]


def _load_creds() -> dict:
    try:
        from src.osint import breach
        return breach._load_creds()
    except Exception:
        return {}


def _circl_enabled() -> bool:
    """CIRCL's known-exploited overlay is opt-in (``config.osint.circl_signals``). Never raises."""
    try:
        from src.config import get_config
        return bool(getattr(get_config().osint, "circl_signals", False))
    except Exception:
        return False


def _configured_order() -> list[str]:
    """Provider order from ``config.osint.cve_sources`` when set, else the default. Never raises."""
    try:
        from src.config import get_config
        order = list(getattr(get_config().osint, "cve_sources", None) or [])
    except Exception:
        order = []
    order = [str(x).strip().lower() for x in order if str(x).strip()]
    return order or list(_DEFAULT_ORDER)


async def discover_all(product: str, version: Optional[str] = None, *, source: str = "auto",
                       limit: int = _MAX, api_key: Optional[str] = None,
                       client: Optional[httpx.AsyncClient] = None,
                       creds: Optional[dict] = None) -> tuple[list[dict], list[str]]:
    """Run the enabled discovery adapters → merge → signal overlay. Returns (records, sources_used).
    Never raises; a totally-unavailable online set falls through to offline searchsploit."""
    product = cve_lookup._clean(product)
    version = cve_lookup._clean(version)
    if not product:
        return [], []
    term = cve_lookup._clean(f"{product} {version}")
    creds = creds if creds is not None else _load_creds()

    nvd_key = api_key or field_value("nvd_api_key", creds) or os.environ.get("NVD_API_KEY")
    gh_key = field_value("github_api_key", creds) or None
    vc_key = field_value("vulncheck_api_key", creds) or None
    cc_key = field_value("cvecrowd_api_key", creds) or None
    circl_key = field_value("circl_api_key", creds) or None

    own_client = client is None
    if own_client:
        client = http_client.async_client(headers={"Accept": "application/json"})
    try:
        # ── build the enabled discovery adapter list (name, zero-arg async factory) ──
        # nvd/cvedb go through the cve_lookup aliases so a monkeypatch on that module binds.
        def _nvd():
            return cve_lookup._lookup_nvd(term or product, api_key=nvd_key or None,
                                          limit=limit, client=client)

        def _cvedb():
            return cve_lookup._lookup_cvedb(product, version, limit=limit, client=client)

        catalog = {
            "vulncheck": ("vulncheck",
                          lambda: vulncheck.discover(product, version, client=client,
                                                     limit=limit, api_key=vc_key),
                          bool(vc_key)),
            "nvd": ("nvd", _nvd, True),
            "osv": ("osv", lambda: osv.discover(product, version, client=client, limit=limit), True),
            "euvd": ("euvd", lambda: euvd.discover(product, version, client=client, limit=limit), True),
            "ghsa": ("ghsa",
                     lambda: ghsa.discover(product, version, client=client, limit=limit, token=gh_key),
                     bool(gh_key)),
            "cvedb": ("cvedb", _cvedb, True),
        }

        if source == "nvd":
            adapters = [catalog["nvd"][:2]]
        elif source == "cvedb":
            adapters = [catalog["cvedb"][:2]]
        elif source == "exploitdb":
            adapters = []
        else:  # "auto" / anything else → full enabled registry in configured order
            adapters = [catalog[n][:2] for n in _configured_order()
                        if n in catalog and catalog[n][2]]

        results: dict[str, Optional[list]] = {}

        async def _run(name, factory):
            try:
                return name, await factory()
            except Exception as exc:                 # one provider must never sink the pass
                log.info("CVE provider %s failed for %r: %s", name, term, exc)
                return name, None

        if adapters:
            from src.common.fanout import as_completed_bounded
            coros = [_run(name, factory) for name, factory in adapters]
            async for name, res in as_completed_bounded(coros, limit=max(1, len(adapters))):
                results[name] = res

        available = [name for name, _ in adapters if results.get(name) is not None]
        records = base.merge_records([results[name] for name, _ in adapters
                                      if results.get(name) is not None])

        if not available:                            # every online provider unavailable → offline
            offline = await cve_lookup._lookup_searchsploit(term)
            offline = base.merge_records([offline]) if offline else []
            return offline, (["exploitdb"] if offline else [])

        # ── SIGNAL overlays (multi-source mode only; additive, never removes core fields) ──
        if source not in ("nvd", "cvedb", "exploitdb") and records:
            cids = [r["cve_id"] for r in records if r.get("cve_id")]
            if cids:
                await _apply_signals(records, cids, client=client, cc_key=cc_key,
                                     circl_key=circl_key)

        return records, available
    finally:
        if own_client:
            await client.aclose()


_SIGNAL_FIELDS = ("epss", "trending", "exploited", "kev", "exploited_by")


async def signals_for(cve_ids, *, client: Optional[httpx.AsyncClient] = None,
                      creds: Optional[dict] = None, skip_epss=()) -> dict[str, dict]:
    """The signal overlays (EPSS, CVE Crowd, CIRCL when enabled) for CVE ids already in hand,
    e.g. ones Shodan reported for a host, which never went through ``discover_all``. Returns
    ``{cve_id: {field: value}}`` holding only the fields some overlay set; never raises.
    ``skip_epss``: ids the caller already holds an EPSS score for, so EPSS isn't asked again
    (an empty remainder makes no EPSS call at all)."""
    cids = sorted({str(c).strip().upper() for c in (cve_ids or []) if str(c).strip()})
    skip = {str(c).strip().upper() for c in (skip_epss or ())}
    if not cids:
        return {}
    creds = creds if creds is not None else _load_creds()
    own_client = client is None
    try:
        if own_client:
            client = http_client.async_client(headers={"Accept": "application/json"})
        records = [{"cve_id": c} for c in cids]
        await _apply_signals(records, cids, client=client,
                             cc_key=field_value("cvecrowd_api_key", creds) or None,
                             circl_key=field_value("circl_api_key", creds) or None,
                             epss_ids=[c for c in cids if c not in skip])
    except Exception as exc:
        log.info("CVE signal overlay failed: %s", exc)
        return {}
    finally:
        if own_client and client is not None:
            try:
                await client.aclose()
            except Exception:
                pass
    out: dict[str, dict] = {}
    for r in records:
        frag = {k: r[k] for k in _SIGNAL_FIELDS if r.get(k) not in (None, False, [])}
        if frag:
            out[r["cve_id"]] = frag
    return out


async def _apply_signals(records: list[dict], cids: list[str], *, client, cc_key,
                         circl_key=None, epss_ids: Optional[list[str]] = None) -> None:
    """Overlay EPSS + CVE Crowd (+ CIRCL when enabled) onto ``records`` in place. Each overlay is
    independent and never raises; a persisted EPSS is best-effort so the report/next run can read
    it offline."""
    by_id = {r["cve_id"]: r for r in records if r.get("cve_id")}
    # EPSS (FIRST.org, via the single cve_db client).
    want_epss = cids if epss_ids is None else epss_ids
    try:
        emap = await epss.enrich(want_epss, client=client) if want_epss else {}
    except Exception:
        emap = {}
    for cid, frag in (emap or {}).items():
        rec = by_id.get(cid)
        if rec is not None and frag.get("epss") is not None and rec.get("epss") is None:
            rec["epss"] = frag["epss"]
            try:
                from src.osint import cve_db
                cve_db.set_epss(cid, frag["epss"])   # persist for the report + next lookup
            except Exception:
                pass
    # CVE Crowd trending / exploited (live-only, never persisted).
    try:
        cmap = await cvecrowd.enrich(cids, client=client, api_key=cc_key)
    except Exception:
        cmap = {}
    for cid, frag in (cmap or {}).items():
        rec = by_id.get(cid)
        if rec is None:
            continue
        if frag.get("trending"):
            rec["trending"] = True
        if frag.get("exploited"):
            rec["exploited"] = True
    # CIRCL known-exploited catalogues (opt-in, live-only, never persisted). OR-in exploited/kev
    # and union the catalogue names, so a CVE Crowd hit and a CIRCL hit combine.
    if not _circl_enabled():
        return
    try:
        kmap = await circl.enrich(cids, client=client, api_key=circl_key)
    except Exception:
        kmap = {}
    for cid, frag in (kmap or {}).items():
        rec = by_id.get(cid)
        if rec is None:
            continue
        if frag.get("exploited"):
            rec["exploited"] = True
        if frag.get("kev"):
            rec["kev"] = True
        names = frag.get("exploited_by") or []
        if names:
            rec["exploited_by"] = sorted(set(rec.get("exploited_by") or []) | set(names))
