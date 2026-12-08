"""CVE enrichment stages for the active-recon funnel.

Two offline/injected post-scan stages that grade and correlate CVEs over the
funnel's nodes, kept out of the core stage runners because they do no probing:

- enrich_cve_severity: grade CVE ids already on a node from the local CVE mirror
  (CVSS -> qualitative band), seeding ids from a node's Shodan data when present.
- enrich_version_cves: correlate a node's product+version fingerprints to CVE ids
  via an injected lookup (keyless NVD by default), bounded per host.

All I/O is injected (grader / lookup), so both are unit-testable offline.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from typing import AsyncIterator, Callable, Iterable, Optional

from src.osint.active_funnel.model import Funnel
from src.osint.cve_lookup import _CVE_ID_RE, _fingerprint_products

log = logging.getLogger(__name__)


# ── CVE severity enrichment (offline, from the local CVE mirror) ────────────────

def _severity_bucket(cvss: Optional[float]) -> Optional[str]:
    """CVSS base score → qualitative band (>=9 critical … ). None when there's no score.
    Delegates to the shared normalizer so every surface bands scores identically."""
    from src.severity import from_cvss
    return from_cvss(cvss)


Grader = Callable[[str], Optional[dict]]


async def enrich_cve_severity(funnel: Funnel, *, grader: Optional[Grader] = None,
                              lazy: bool = False,
                              only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Grade every CVE the funnel surfaced and store it per-node in
    data['shodan']['cve_meta'] = {cve_id: {cvss, severity, category, kev}}, so the report can
    colour each CVE by severity, label its exploit class, and flag known-exploited ones.

    OFFLINE-FIRST: grades from the LOCAL NVD mirror (`src.osint.cve_db`) — one SQLite read per
    CVE, no network, no rate limits, no NVD/IPv6 fragility, works air-gapped and gives the same
    result on every box. On a mirror MISS or a null CVSS (and only with the real grader + the lazy
    network switch on), the miss set falls through to the resilient MULTI-SOURCE online layer
    (`cve_sources.by_id.resolve_ids`: NVD-by-id, VulnCheck, Shodan CVEDB, OSV, + FIRST.org EPSS)
    so a CVE still grades and VulnCheck's fresher KEV can upgrade a lagging mirror row; the mirror
    always wins on any field it already has. Also falls back to any CVSS the keyed-Shodan tier
    carried. With the same online switch, every CVE also gets the live signal overlays (EPSS,
    CVE Crowd, CIRCL when enabled), so Shodan-reported CVEs are flagged exploited/trending like
    version-correlated ones. Build/refresh the mirror once (cve_db.build_or_update, exposed as the CVE-DB
    route/button). Enrich-only: never advances or eliminates. `grader` is injectable for tests
    (an injected grader keeps the stage offline — the online fallback runs only with the default
    grader). Each event carries `unique` + `db_built`/`db_count` so the UI can say 'graded N of M'
    and prompt to build the DB when it's empty."""
    from src.osint import cve_db
    default_grader = grader is None
    if grader is None:
        grader = cve_db.grade
    db = cve_db.status()
    # Opt-in lazy fallback: when the whole-DB mirror isn't built, grade misses by fetching the
    # single CVE from the GitHub mirror on demand. OFF by default so this stage stays offline +
    # deterministic; only active with the real grader (not a test-injected one).
    use_lazy = lazy and default_grader and not db["built"]
    # Multi-source online fallback for the MISS set. Deliberately NOT gated on db["built"]: even a
    # built mirror can miss a CVE or carry a null CVSS, and that per-CVE gap should still get the
    # online layer. Only ever with the real grader (an injected test grader keeps this offline).
    use_registry = lazy and default_grader

    only_set = {v for v in only} if only is not None else None
    alive = [n for n in funnel.alive_nodes()
             if (n.data.get("shodan") or {}).get("vulns")
             and (only_set is None or n.value in only_set)]
    if not alive:
        log.info("CVE grading: no alive hosts carry CVEs (run Shodan first) — nothing to do")
        return

    # CVSS the keyed-Shodan depth tier already gave us (id -> float), unioned across the cohort.
    seed: dict[str, float] = {}
    for n in alive:
        for cid, sc in ((n.data.get("shodan") or {}).get("cvss") or {}).items():
            try:
                seed[str(cid).upper()] = float(sc)
            except (TypeError, ValueError):
                pass

    # Every unique CVE id across the cohort, in a stable first-seen order.
    ids: list[str] = []
    seen: set[str] = set()
    for n in alive:
        for cid in (n.data.get("shodan") or {}).get("vulns") or []:
            u = str(cid).upper()
            if u not in seen:
                seen.add(u)
                ids.append(u)

    unique = len(ids)
    log.info("CVE grading (local mirror built=%s, %d CVEs): %d unique across %d host(s)",
             db["built"], db["count"], unique, len(alive))
    # Resolution pass: read each id's mirror row (+ opt-in lazy GitHub fetch), and collect the ids
    # the mirror can't score (a miss or a null CVSS) that the keyed-Shodan seed doesn't already
    # cover — the miss set the multi-source online layer tries to grade when the fallback is on.
    rows: dict[str, Optional[dict]] = {}
    unresolved: list[str] = []
    for cid in ids:
        row = grader(cid)                                  # local SQLite read — instant
        if not row and use_lazy:                           # miss → lazy GitHub fetch (opt-in)
            row = await cve_db.fetch_grade(cid)
        rows[cid] = row
        if (row is None or row.get("cvss") is None) and cid not in seed:
            unresolved.append(cid)

    # One batched multi-source pass over the miss set (concurrent, cross-source, EPSS-batched).
    # Wrapped so the online fallback NEVER sinks the stage — a failure just leaves those ids
    # ungraded exactly as before. Runs inside the route's partial-save-in-finally generator, so
    # streaming/partial-save behavior is unchanged.
    resolved: dict[str, dict] = {}
    if use_registry and unresolved:
        from src.osint.cve_sources import by_id
        try:
            resolved = await by_id.resolve_ids(unresolved)
        except Exception as exc:
            log.info("CVE multi-source fallback failed: %s", exc)
            resolved = {}

    # Signal overlays (EPSS, CVE Crowd, CIRCL when enabled) for EVERY id on the cohort, so a CVE
    # Shodan reported gets the same exploited/trending flags as one the version-CVE pass found.
    # Same gate as the online fallback; a failure just leaves the signals absent.
    signals: dict[str, dict] = {}
    if use_registry:
        from src.osint.cve_sources import registry
        try:
            # EPSS only for ids the mirror hasn't scored yet; the rest would be a wasted call.
            have = [c for c in ids if (rows.get(c) or {}).get("epss") is not None]
            signals = await registry.signals_for(ids, skip_epss=have)
        except Exception as exc:
            log.info("CVE signal overlay failed: %s", exc)
            signals = {}

    meta: dict[str, dict] = {}
    graded_n = missing_n = 0
    for cid in ids:
        row = rows[cid]
        # epss lives on the mirror row (enriched via grounding / the version-CVE signal overlay);
        # trending/exploited are live-only signals the grader never sees — default them absent
        # here and PRESERVE any that a prior version-correlation run folded (merged in below).
        m = {"cvss": None, "severity": None, "category": None, "kev": False,
             "epss": None, "trending": None, "exploited": None}
        if row:
            m.update({"cvss": row.get("cvss"), "severity": row.get("severity"),
                      "category": row.get("category"), "kev": bool(row.get("kev")),
                      "epss": row.get("epss")})
        # Multi-source online fallback (mirror miss / null CVSS): fill ONLY still-null fields so the
        # mirror always wins on a value it has, but OR-in KEV unconditionally so VulnCheck's fresher
        # known-exploited signal upgrades a lagging mirror row that carries kev=False.
        if m["cvss"] is None and (r := resolved.get(cid)):
            m["cvss"] = r.get("cvss")
            m["category"] = m["category"] or r.get("category")
            m["epss"] = m["epss"] if m["epss"] is not None else r.get("epss")
            if not m["severity"]:
                m["severity"] = r.get("severity")
        if resolved.get(cid):
            m["kev"] = bool(m["kev"] or resolved[cid].get("kev"))
        if s := signals.get(cid):                          # live signals: fill/OR in, never clear
            if m["epss"] is None and s.get("epss") is not None:
                m["epss"] = s["epss"]
            if s.get("trending"):
                m["trending"] = True
            if s.get("exploited"):
                m["exploited"] = True
            if s.get("kev"):                               # CIRCL lists it in CISA KEV
                m["kev"] = True
            if s.get("exploited_by"):
                m["exploited_by"] = sorted({str(x) for x in s["exploited_by"] if x})
        if m["cvss"] is None and cid in seed:              # fall back to keyed-Shodan's score
            m["cvss"] = seed[cid]
        if not m["severity"]:
            m["severity"] = _severity_bucket(m["cvss"])
        outcome = "graded" if m["cvss"] is not None else "no_data"
        if outcome == "graded":
            graded_n += 1
        else:
            missing_n += 1
        meta[cid] = m
        yield {"stage": "cve", "cve": cid, "cvss": m["cvss"], "severity": m["severity"],
               "category": m["category"], "kev": m["kev"], "epss": m["epss"],
               "trending": m["trending"], "exploited": m["exploited"],
               "exploited_by": m.get("exploited_by"), "outcome": outcome,
               "unique": unique, "db_built": db["built"], "db_count": db["count"]}

    # Write each node the slice of meta for the CVEs it actually carries. Merge over any existing
    # cve_meta so the additive signal fields a prior version-CVE run folded (epss/trending/
    # exploited) survive a re-grade: the fresh grade wins on cvss/severity/category/kev, the prior
    # entry wins on a signal field the grader can't provide (prev-wins, never dropped).
    for n in alive:
        blob = n.data.setdefault("shodan", {})
        prev_meta = blob.get("cve_meta") or {}
        node_meta: dict[str, dict] = {}
        for cid in (blob.get("vulns") or []):
            cu = str(cid).upper()
            prev = prev_meta.get(cu) or {}
            if cu in meta:
                mm = dict(meta[cu])
                if mm.get("epss") is None and prev.get("epss") is not None:
                    mm["epss"] = prev.get("epss")
                for k in ("trending", "exploited"):
                    if mm.get(k) is None and prev.get(k) is not None:
                        mm[k] = prev.get(k)
                names = ({str(x) for x in (mm.get("exploited_by") or []) if x}   # CIRCL names:
                         | {str(x) for x in (prev.get("exploited_by") or []) if x})  # union, kept
                if names:
                    mm["exploited_by"] = sorted(names)
                node_meta[cu] = mm
            elif prev:                                     # not freshly graded — keep the prior entry
                node_meta[cu] = prev
        if node_meta:
            blob["cve_meta"] = node_meta
    log.info("CVE grading done (local): %d graded, %d not in mirror (of %d unique)",
             graded_n, missing_n, unique)


# ── Version → CVE correlation ─────────────────────────────────────────────────
# Take the tech-stack VERSIONS the funnel already fingerprinted (server banners, per-port
# banners, response headers, nmap service/versions, Shodan CPEs) and look up REAL CVEs for each
# product+version via the shared CVE source (NVD → Shodan CVEDB → offline searchsploit). Unlike
# the Shodan tier — which only knows CVEs for IPs Shodan already indexed — this covers EVERY
# fingerprinted host, works offline, and folds results into the SAME shodan.vulns/cvss/cve_meta
# store the row chips, the CVE grader, the digest, and both reports already read, so they all
# light up with no downstream change. It never invents CVE ids (cve_lookup only returns real ones).

_MAX_PAIRS_PER_HOST = 12         # cap lookups per host so a noisy fingerprint can't explode the pass
# Only these response headers reveal a product+version — feeding EVERY header to the fingerprinter
# turns protocol tokens (Via: HTTP/1.1, Upgrade: h2) into bogus "product/version" pairs.
_TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                 "x-generator", "x-powered-cms")
# Protocol pseudo-names that a slash token can look like (HTTP/1.1 → 'HTTP') but that are not
# real products — never worth a CVE lookup.
_PROTOCOL_PSEUDO = {"http", "https", "shttp", "spdy", "h2", "h2c", "ftp", "smtp", "ssh2"}
_NVD_KEYLESS_GAP = 6.0           # NVD's keyless keyword endpoint allows ~5 req/30s → pace ~1/6s


def _cpe_pv(cpe: str) -> Optional[tuple[str, str]]:
    """(product, version) from a CPE 2.2 or 2.3 URI, or None when it carries no concrete version.
    e.g. ``cpe:/a:nginx:nginx:1.18.0`` or ``cpe:2.3:a:nginx:nginx:1.18.0:*:*`` → ('nginx','1.18.0')."""
    s = (cpe or "").strip()
    if not s.startswith("cpe:"):
        return None
    parts = s[4:].lstrip("/").split(":")
    if parts and parts[0] in ("2.2", "2.3"):        # drop the 2.3 version prefix → part,vendor,product,version
        parts = parts[1:]
    if len(parts) >= 4:
        product, version = parts[2].strip(), parts[3].strip()
        if product and version and version not in ("*", "-", ""):
            return product, version
    return None


def _version_pairs(node) -> list[tuple[str, str]]:
    """Every (product, version) pair the funnel already fingerprinted for a host, de-duped and
    order-preserving. Only pairs that carry a REAL version are returned — a version is required to
    match a CVE, and a bare product name would pull every CVE for that product across all versions
    (noise). Pure; makes no network contact (reads already-probed node.data)."""
    d = node.data
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, ver: str) -> None:
        name, ver = (name or "").strip(), (ver or "").strip()
        if not name or not ver or name.lower() in _PROTOCOL_PSEUDO:
            return
        key = (name.lower(), ver)
        if key not in seen:
            seen.add(key)
            pairs.append((name, ver))

    # Slash-format banners (Server / X-Powered-By / per-port server) — the exact shape
    # cve_lookup._fingerprint_products parses.
    banners: list[str] = []
    if d.get("server"):
        banners.append(str(d["server"]))
    for p in (d.get("ports") or []):
        if isinstance(p, dict) and p.get("server"):
            banners.append(str(p["server"]))
    rh = d.get("resp_headers")
    if isinstance(rh, dict):
        banners.extend(str(rh[h]) for h in _TECH_HEADERS if rh.get(h))
    for name, ver in _fingerprint_products(*banners):
        add(name, ver)

    # nmap open_ports: explicit version, else split a "product version" blob, else CPE.
    for op in (d.get("open_ports") or []):
        if not isinstance(op, dict):
            continue
        prod, ver = str(op.get("product") or "").strip(), str(op.get("version") or "").strip()
        if prod and ver:
            add(prod, ver)
        elif prod:
            m = re.match(r"^(.*?)[\s/]+(\d[\w.]*)$", prod)      # "OpenSSH 8.9p1" → (OpenSSH, 8.9p1)
            if m:
                add(m.group(1), m.group(2))
        for cpe in (op.get("cpe") or []):
            pv = _cpe_pv(str(cpe))
            if pv:
                add(*pv)

    # Shodan-provided CPEs.
    for cpe in ((d.get("shodan") or {}).get("cpes") or []):
        pv = _cpe_pv(str(cpe))
        if pv:
            add(*pv)

    return pairs


async def enrich_version_cves(funnel: Funnel, *, lookup=None, only: Optional[Iterable[str]] = None,
                              source: str = "nvd") -> AsyncIterator[dict]:
    """Correlate each host's fingerprinted product VERSIONS to real CVEs and fold them into the
    node's shodan.vulns / cvss / cve_meta store. Enrich-only — never advances or eliminates.

    `lookup` is injectable for tests; it defaults to ``cve_lookup.lookup_cves`` (online `source`
    with an offline searchsploit fallback). (product,version) pairs are de-duped across the cohort
    (lookup_cves also caches), so a stack shared by many hosts is looked up once. Yields one event
    per host, plus a running total the UI toasts. `only` scopes to a hand-picked subset."""
    from src.osint import cve_lookup
    from src.severity import normalize as _sev_norm
    if lookup is None:
        lookup = cve_lookup.lookup_cves

    only_set = {v for v in only} if only is not None else None
    nodes = [n for n in funnel.alive_nodes() if only_set is None or n.value in only_set]
    cohort = [(n, pairs) for n in nodes if (pairs := _version_pairs(n))]
    if not cohort:
        log.info("version-CVE: no fingerprinted versions on any alive host — nothing to do")
        return

    # NVD's keyless keyword endpoint throttles hard (~5 req/30s); without pacing, the 6th+ rapid
    # lookup 403s and silently falls back to searchsploit (empty when it isn't installed), so a
    # big cohort would lose CVEs and look like "nothing found". Pace uncached NVD lookups; a key
    # or the CVEDB source lifts the limit. pair_cache dedups, so only the FIRST hit per stack pays.
    nvd_paced = source != "cvedb" and not os.environ.get("NVD_API_KEY")
    did_lookup = False
    pair_cache: dict[tuple[str, str], tuple[list[dict], str]] = {}
    total_cves = 0
    for node, pairs in cohort:
        products_out: list[dict] = []
        host_cves: dict[str, dict] = {}                 # cid (upper) -> first cve dict seen
        for name, ver in pairs[:_MAX_PAIRS_PER_HOST]:
            key = (name.lower(), ver)
            if key not in pair_cache:
                if nvd_paced and did_lookup:
                    await asyncio.sleep(_NVD_KEYLESS_GAP)
                did_lookup = True
                try:
                    res = await lookup(name, ver, source=source)
                    # Record the ACTUAL source (lookup_cves returns 'exploitdb' on offline fallback,
                    # 'cvedb'/'nvd' online) so provenance isn't mislabeled on a cache hit.
                    pair_cache[key] = (res.get("cves") or [], res.get("source") or source)
                except Exception as exc:                # additive — a lookup failure never sinks the pass
                    log.info("version-CVE lookup failed for %s %s: %s", name, ver, exc)
                    pair_cache[key] = ([], source)
            cves, csrc = pair_cache[key]
            products_out.append({"product": name, "version": ver, "source": csrc, "cves": cves})
            for c in cves:
                cid = str(c.get("cve_id") or "").strip().upper()
                if _CVE_ID_RE.match(cid):
                    host_cves.setdefault(cid, c)

        if not host_cves:
            yield {"stage": "version_cve", "host": node.value, "pairs": len(pairs), "found": 0,
                   "trending": 0, "exploited": 0, "total": total_cves}
            continue

        # Fold into the same shodan store enrich_node / the passive tier use, so the row chips,
        # grader, digest, and reports all pick it up. Normalize existing vuln ids to upper-case
        # FIRST so a CVE already present in mixed case from Shodan doesn't double-count; and seed
        # shodan['cvss'] (not just cve_meta) so a later CVE-grading run — which rebuilds cve_meta
        # from the mirror + this seed — keeps the score even when the mirror lacks the CVE.
        blob = node.data.setdefault("shodan", {})
        vulns = {str(v).upper() for v in (blob.get("vulns") or [])}
        meta = blob.setdefault("cve_meta", {})
        cvss_seed = blob.setdefault("cvss", {})
        trending_n = exploited_n = 0
        for cid, c in host_cves.items():
            vulns.add(cid)
            score = c.get("cvss")
            prev = meta.get(cid) or {}
            # Additive signal fields (epss/trending/exploited) fold in prev-wins, exactly like the
            # core fields, so neither a prior grade nor a prior correlation loses its overlay.
            epss = prev.get("epss") if prev.get("epss") is not None else c.get("epss")
            trending = prev.get("trending") if prev.get("trending") is not None else c.get("trending")
            exploited = prev.get("exploited") if prev.get("exploited") is not None else c.get("exploited")
            meta[cid] = {
                "cvss": prev.get("cvss") if prev.get("cvss") is not None else score,
                "severity": prev.get("severity") or _sev_norm(c.get("severity"), score),
                "category": prev.get("category") or c.get("category"),
                "kev": bool(prev.get("kev") or c.get("kev")),
                "epss": epss,
                "trending": trending,
                "exploited": exploited,
            }
            # CIRCL catalogue names (who says it's exploited): union, never dropped; the key is
            # only present when some source named a catalogue, so other rows keep their shape.
            names = sorted({str(x) for x in (prev.get("exploited_by") or []) if x}
                           | {str(x) for x in (c.get("exploited_by") or []) if x})
            if names:
                meta[cid]["exploited_by"] = names
            if trending:
                trending_n += 1
            if exploited:
                exploited_n += 1
            if score is not None and cid not in cvss_seed:
                cvss_seed[cid] = score
        blob["vulns"] = sorted(vulns)
        blob["sources"] = sorted(set(blob.get("sources") or []) | {"version-correlation"})
        node.data["version_cves"] = products_out        # provenance (report cve_correlate shape)
        total_cves += len(host_cves)
        yield {"stage": "version_cve", "host": node.value, "pairs": len(pairs),
               "found": len(host_cves), "trending": trending_n, "exploited": exploited_n,
               "total": total_cves}

    log.info("version-CVE: correlated %d CVE(s) across %d host(s)", total_cves, len(cohort))
