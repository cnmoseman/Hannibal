"""Severity-grouped findings-body renderers for the full OSINT report — extracted
verbatim from report_full.py (stage 2 of its decomposition).

These are the pure "fold near-duplicate findings into one collapsible group" helpers:
Nuclei templates, correlated CVEs (with their research link-chips) and web-service
fingerprints. Each returns (body_html, unique_group_count) and drops no finding — every
host/product/URL stays in the DOM so section-search still matches and print force-opens
the groups. Depends only on _esc (escaping) and the shared severity normalizer; no state,
no I/O beyond the offline CVE mirror read inside _cve_grouped_body.

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _cve_id_link` (etc.) keep working unchanged.
"""
from __future__ import annotations

import re

from src.api.routes.report_blocks import _SEV_RANK  # single source of truth
from src.api.routes.report_common import _esc


def _nuclei_grouped_body(nuclei: list[dict], sev_color: dict, summary: str) -> tuple[str, int]:
    """Fold Nuclei findings that share a template (name + severity) into one
    collapsible group listing every affected host, instead of one flat row per hit.

    Returns (body_html, group_count). No finding is dropped: every host stays in the
    DOM inside the group (so section-search still matches on it) and print force-opens
    the groups. Groups are ordered by severity, then by how many hosts they hit."""
    groups: dict[tuple, list[dict]] = {}
    for f in nuclei:
        key = (f.get("name", ""), (f.get("severity") or "info").lower())
        groups.setdefault(key, []).append(f)
    ordered = sorted(groups.items(),
                     key=lambda kv: (_SEV_RANK.get(kv[0][1], 5), -len(kv[1]), kv[0][0].lower()))
    note = (f"<div class='dim' style='margin-bottom:8px'>{len(ordered)} unique findings "
            f"across {len(nuclei)} occurrences · {summary}</div>")
    parts = [note]
    for (name, sev), items in ordered:
        color = sev_color.get(sev, "var(--muted)")
        # Preserve every host; dedupe only exact-duplicate URLs within one template.
        hosts, seen = [], set()
        for it in items:
            u = it.get("matched_at", "") or ""
            if u not in seen:
                seen.add(u); hosts.append(u)
        tags = sorted({t for it in items for t in (it.get("tags") or [])})
        host_html = "".join(f"<div class='ndhost'>{_esc(hh)}</div>" for hh in hosts)
        tag_html = (f"<div class='dim' style='margin-top:6px'>tags: {_esc(', '.join(tags))}</div>"
                    if tags else "")
        n = len(items)
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndsev' style='color:{color}'>{_esc(sev.upper())}</span>"
            f"<span class='ndname'>{_esc(name)}</span>"
            f"<span class='ndcount'>{n} host{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{host_html}{tag_html}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)


def _cve_severity(cvss, severity: str | None) -> str:
    """Bucket a CVE into a severity band — source-provided name first, else the CVSS score.
    Delegates to the shared normalizer so every surface bands identically."""
    from src.severity import normalize
    return normalize(severity, cvss)


# Curated CVE research pivots (adapted from leebaird/discover misc/cve.sh, which opens the
# same authoritative sources as browser tabs). Rendered as per-CVE link-chips so the operator
# pivots from a correlated CVE to each source in one click — the useful half of that script,
# fitted to our automated report instead of a manual tab-opener.
_CVE_REF_SITES: list[tuple[str, str]] = [
    ("NVD", "https://nvd.nist.gov/vuln/detail/{cve}"),
    ("KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}"),
    ("EPSS", "https://www.first.org/epss/?cve={cve}"),
    ("Exploit-DB", "https://www.exploit-db.com/search?q={cve}"),
    ("GitHub", "https://github.com/advisories?query={cve}"),
]
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _cve_id_link(cid: str) -> str:
    """A CVE id as an NVD link (well-formed ids only), else the escaped id. For the flat
    CVE table where a full chip row would be too wide."""
    norm = (cid or "").strip().upper()
    if not _CVE_ID_RE.match(norm):
        return _esc(cid or "")
    return (f"<a href='https://nvd.nist.gov/vuln/detail/{norm}' target='_blank' "
            f"rel='noopener noreferrer' class='cve-ref'>{norm}</a>")


def _cve_ref_links(cid: str) -> str:
    """A row of outbound research link-chips (NVD/KEV/EPSS/Exploit-DB/GitHub advisories) for a
    CVE id. Empty for a malformed id — the strict regex both gates rendering and guarantees the
    id is URL/HTML-safe, so it's substituted into hrefs directly."""
    cid = (cid or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return ""
    chips = "".join(
        f"<a href='{url.format(cve=cid)}' target='_blank' rel='noopener noreferrer' "
        f"class='cve-ref'>{label}</a>"
        for label, url in _CVE_REF_SITES)
    return f"<div class='cve-refs'>{chips}</div>"


def _cve_grouped_body(cves: list[dict], sev_color: dict) -> tuple[str, int]:
    """Fold CVE-correlation findings that share a CVE id into one collapsible group
    listing every affected product/version, instead of one flat row per (product, CVE)
    pair. A product fingerprinted on N hosts is looked up once per host, so a given CVE
    otherwise repeats N times in the table — this collapses that to one honest entry.

    Returns (body_html, unique_cve_count). No finding is dropped: every affected product
    stays in the DOM (so section-search still matches it) and print force-opens the
    groups. Groups are ordered by severity, then by how many products they affect."""
    groups: dict[str, dict] = {}
    occurrences = 0
    for p in cves:
        prod = " ".join(f"{p.get('product', '')} {p.get('version', '')}".split())
        for c in (p.get("cves") or []):
            cid = c.get("cve_id") or ""
            if not cid:
                continue
            occurrences += 1
            g = groups.setdefault(cid, {"cvss": None, "kev": False, "severity": None,
                                        "epss": None, "trending": False, "exploited": False,
                                        "exploited_by": set(),
                                        "summary": "", "products": [], "seen": set()})
            if g["cvss"] is None and c.get("cvss") is not None:
                g["cvss"] = c.get("cvss")
            if g["epss"] is None and c.get("epss") is not None:
                g["epss"] = c.get("epss")
            g["kev"] = g["kev"] or bool(c.get("kev"))
            g["trending"] = g["trending"] or bool(c.get("trending"))
            g["exploited"] = g["exploited"] or bool(c.get("exploited"))
            g["exploited_by"].update(str(x) for x in (c.get("exploited_by") or []) if x)
            if not g["severity"] and c.get("severity"):
                g["severity"] = c.get("severity")
            if not g["summary"] and c.get("summary"):
                g["summary"] = c.get("summary")
            if prod and prod not in g["seen"]:
                g["seen"].add(prod)
                g["products"].append(prod)

    for _cid, g in groups.items():
        g["sev"] = _cve_severity(g["cvss"], g["severity"])
        # Fill EPSS from the offline mirror when the finding didn't carry it (the chat
        # grounding pass enriches the mirror; a single local SQLite read, no network).
        if g["epss"] is None:
            try:
                from src.osint import cve_db
                g["epss"] = (cve_db.grade(_cid) or {}).get("epss")
            except Exception:
                pass
    ordered = sorted(groups.items(),
                     key=lambda kv: (_SEV_RANK.get(kv[1]["sev"], 5),
                                     -len(kv[1]["products"]), kv[0]))

    sev_counts: dict[str, int] = {}
    for _cid, g in groups.items():
        sev_counts[g["sev"]] = sev_counts.get(g["sev"], 0) + 1
    breakdown = " · ".join(f"{sev_counts[s]} {s}" for s in _SEV_RANK if sev_counts.get(s))
    kev_total = sum(1 for _cid, g in groups.items() if g["kev"])
    epss_high = sum(1 for _cid, g in groups.items() if (g.get("epss") or 0) >= 0.5)
    roll = f"{len(ordered)} unique CVEs across {occurrences} occurrences"
    if breakdown:
        roll += f" · {breakdown}"
    if kev_total:
        roll += f" · {kev_total} KEV"
    if epss_high:
        roll += f" · {epss_high} EPSS≥50%"
    parts = [f"<div class='dim' style='margin-bottom:8px'>{roll}</div>"]

    for cid, g in ordered:
        sev = g["sev"]
        color = sev_color.get(sev, "var(--muted)")
        meta = []
        if g["cvss"] is not None:
            meta.append(f"CVSS {g['cvss']}")
        if g.get("epss") is not None:
            meta.append(f"EPSS {round(float(g['epss']) * 100)}%")
        if g["kev"]:
            meta.append("KEV")
        if g["exploited_by"]:                           # which catalogues say so (CIRCL)
            meta.append(f"exploited ({', '.join(sorted(g['exploited_by']))})")
        elif g["exploited"] and not g["kev"]:
            meta.append("exploited")
        if g["trending"]:
            meta.append("trending")
        meta_html = (f"<span class='dim' style='margin-left:8px;font-size:11px'>"
                     f"{_esc(' · '.join(meta))}</span>" if meta else "")
        prod_html = "".join(f"<div class='ndhost'>{_esc(pp)}</div>" for pp in g["products"])
        summ_html = (f"<div class='dim' style='margin-top:6px'>{_esc(g['summary'][:200])}</div>"
                     if g["summary"] else "")
        n = len(g["products"])
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndsev' style='color:{color}'>{_esc(sev.upper())}</span>"
            f"<span class='ndname'>{_esc(cid)}{meta_html}</span>"
            f"<span class='ndcount'>{n} product{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{prod_html}{summ_html}{_cve_ref_links(cid)}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)


def _web_grouped_body(web: list[dict]) -> tuple[str, int]:
    """Fold web services that share an identical fingerprint (status + title + tech)
    into one collapsible group listing every URL, instead of one flat row per host.
    Load balancers, wildcard hosting and parked pages make many hosts show the exact
    same status+title+tech — this collapses that near-duplicate wall to one entry.

    Returns (body_html, unique_fingerprint_count). No service is dropped: every URL
    stays in the DOM (so section-search still matches it) and print force-opens the
    groups. Groups are ordered by how many hosts share the fingerprint (biggest first)."""
    groups: dict[tuple, list[dict]] = {}
    for w in web:
        key = (str(w.get("status", "")), str(w.get("title", "")), str(w.get("tech", "")))
        groups.setdefault(key, []).append(w)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    note = (f"<div class='dim' style='margin-bottom:8px'>{len(ordered)} unique fingerprints "
            f"across {len(web)} services</div>")
    parts = [note]
    for (status, title, tech), items in ordered:
        urls, seen = [], set()
        for it in items:
            u = it.get("url", "") or ""
            if u not in seen:
                seen.add(u); urls.append(u)
        url_html = "".join(f"<div class='ndhost'>{_esc(u)}</div>" for u in urls)
        bits = [b for b in (status, title, tech) if b]
        label = _esc(" · ".join(bits)) if bits else "(no fingerprint)"
        n = len(items)
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndname'>{label}</span>"
            f"<span class='ndcount'>{n} host{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{url_html}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)

