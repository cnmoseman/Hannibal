"""Section builders for the full OSINT technical report, plus the section-specific
renderers they use. Extracted verbatim from report_full.py (commit B of the
_build_report_html decomposition). Imports ONLY sibling report_* modules + shared
services, never report_full, so there is no import cycle; report_full imports these
back and re-exports the externally-used names (exec_report / tests keep importing
from report_full).
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from src import secrets_scan
from src.api.routes.dns_map import _dns_map_svg
from src.api.routes.report_blocks import (
    _SEV_COLOR,
    _chip_grid,
    _md_lite,
    _table,
)
from src.api.routes.report_common import _esc, _safe_href, promoted_findings_enriched
from src.api.routes.report_dork import (
    _dork_findings_body,
    _dork_verified_body,
    _manual_dork_body,
)
from src.api.routes.report_findings_body import (
    _CVE_ID_RE,
    _cve_grouped_body,
    _cve_id_link,
    _cve_severity,
    _nuclei_grouped_body,
    _web_grouped_body,
)
from src.api.routes.report_people import (
    _ai_recon_table,
    _breach_table_html,
    _dehashed_table_html,
    _hibp_html,
    _people_table_html,
)
from src.api.routes.report_scan_commands import _cmd_row
from src.api.routes.report_surus import _surus_section_html
from src.osint import screenshots as screenshot_svc
from src.osint.subdomain_cat import infer_role

log = logging.getLogger(__name__)


# Shared severity palette with HARD hex fallbacks so severity/CVSS chips, the attack-surface
# leaderboard and the initial-access tier labels render identically in the exec (bronze) and
# full (dark) reports, whichever CSS var set is in scope.
_RATING_COLOR = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)",
                 "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)",
                 "info": "var(--sev-info, #0063a6)"}


def _not_installed_notice(tool: str, purpose: str, install: str = "") -> str:
    """A visible 'tool not installed' notice for a report section, so an empty section
    reads as a missing tool rather than missing data."""
    inst = f" Install it with <code>{_esc(install)}</code>." if install else ""
    return (f"<div class='empty'>⚠ <b>{_esc(tool)}</b> is not installed, so this check "
            f"produced no data.{inst}<br><span class='dim'>{_esc(purpose)}</span></div>")


def _finding_cve_meta(f: dict) -> tuple[str, object, str]:
    """(primary_cve_id, cvss, severity_band) when a finding maps to a CVE, else ('', None, '').

    Reuses the finding's OWN cvss/severity first, then fills any gap from the offline CVE DB
    (`cve_db.grade` — a single local SQLite read). Never invents CVE text: a finding with no
    CVE id resolves to ('', None, '') so the caller falls back to plain title/description."""
    raw = f.get("cve_ids")
    if isinstance(raw, str):
        raw = [raw] if raw else []
    ids = [c for c in (str(x).strip().upper() for x in (raw or [])) if _CVE_ID_RE.match(c)]
    if not ids:
        return "", None, ""
    cid = ids[0]
    cvss = f.get("cvss")
    sev = (f.get("severity") or "").strip()
    if cvss is None or not sev:
        try:
            from src.osint import cve_db
            g = cve_db.grade(cid) or {}
        except Exception:
            g = {}
        if cvss is None:
            cvss = g.get("cvss")
        if not sev:
            sev = g.get("severity") or ""
    band = _cve_severity(cvss, sev) if (cvss is not None or sev) else ""
    return cid, cvss, band


def _cve_rating_chip(cvss, band: str) -> str:
    """Compact CVSS-score + severity-band rating badge, coloured by band. '' when there is
    neither a score nor a band, so a non-CVE finding shows no empty chip."""
    if cvss is None and not band:
        return ""
    txt = ""
    if cvss is not None:
        try:
            txt = f"CVSS {float(cvss):g}"
        except (TypeError, ValueError):
            txt = f"CVSS {str(cvss)}"
    if band:
        txt = (txt + " · " if txt else "") + band.upper()
    color = _RATING_COLOR.get((band or "").lower(), "var(--muted, #888)")
    return (f"<span style='font-family:var(--mono);font-size:10px;font-weight:700;"
            f"padding:1px 7px;border-radius:10px;text-transform:uppercase;letter-spacing:0.04em;"
            f"color:{color};border:1px solid {color};"
            f"background:color-mix(in srgb, {color} 12%, transparent)'>{_esc(txt)}</span>")


def _promoted_findings_html(engagement_id: str) -> tuple[int, str]:
    """(count, html) for the report's Findings section — the operator-PROMOTED findings from the
    unified store (funnel nuclei/CVE/exposure/attack-surface + OSINT), grouped most-severe first.
    Returns (0, '') when nothing is promoted, so the caller can drop the section."""
    items = promoted_findings_enriched(engagement_id)
    if not items:
        return 0, ""
    h = ["<div class='block'>"]
    for f in items:
        sev = (f.get("severity") or "info").lower()
        color = _SEV_COLOR.get(sev, "var(--text-muted)")
        h.append(f"<div style='margin:0 0 12px;padding:8px 10px;border:1px solid var(--border);"
                 f"background:color-mix(in srgb, {color} 8%, var(--surface));border-radius:6px'>")
        # When the finding maps to a CVE, present it professionally: the CVE id (linked) and a
        # CVSS + severity-band rating badge sit next to the finding name; the CVE description and
        # recommendation follow below. Non-CVE findings fall back to plain title/description.
        cve_id, cvss, band = _finding_cve_meta(f)
        cve_html = ((_cve_id_link(cve_id) + _cve_rating_chip(cvss, band)) if cve_id else "")
        h.append("<div style='display:flex;gap:8px;align-items:baseline;flex-wrap:wrap'>"
                 f"<span style='font-family:var(--mono);font-size:10px;letter-spacing:0.05em;"
                 f"text-transform:uppercase;color:{color}'>{_esc(sev)}</span>"
                 f"<b>{_esc(f.get('title', ''))}</b>"
                 + cve_html
                 + (f"<span class='dim'>· {_esc(f.get('asset', ''))}</span>" if f.get("asset") else "")
                 + "</div>")
        if f.get("endpoint"):
            h.append(f"<div class='dim' style='font-family:var(--mono);font-size:11px'>{_esc(f['endpoint'])}</div>")
        if f.get("description"):
            h.append(f"<div style='margin-top:3px'>{_esc(f['description'])}</div>")
        if f.get("remediation"):
            h.append(f"<div class='dim' style='margin-top:3px'><b>Recommendation:</b> {_esc(f['remediation'])}</div>")
        meta = []
        # CVSS + CVE id already read next to the title for CVE findings — don't repeat them here.
        if not cve_id:
            if f.get("cvss") is not None:
                meta.append(f"CVSS {f['cvss']}")
            cves = f.get("cve_ids")
            if cves:
                meta.append(", ".join(cves) if isinstance(cves, list) else str(cves))
        if f.get("source"):
            meta.append(f"source: {f['source']}")
        if meta:
            h.append(f"<div class='dim' style='margin-top:2px;font-size:11px'>{_esc(' · '.join(meta))}</div>")
        h.append("</div>")
    h.append("</div>")
    return len(items), "".join(h)


def _node_findings_count(n) -> int:
    """Per-host finding tally the loud Deep stage produced — nuclei matches + exposed common
    paths + ffuf content hits. Mirrors the Active tab's per-row count (active_funnel._node_dict)."""
    nuclei = n.data.get("nuclei") or {}
    return int(nuclei.get("count") or 0) + len(n.data.get("paths") or []) + len(n.data.get("fuzz") or [])


def _node_label(n) -> str:
    """One-line descriptor for a funnel host: recognized product fingerprint, else the
    operator/AI site-type, else the page title, else the server banner."""
    fps = [f.get("product") for f in (n.data.get("fingerprints") or [])
           if isinstance(f, dict) and f.get("product")]
    if fps:
        return ", ".join(dict.fromkeys(fps))
    op = (n.data.get("operator_type") or "").strip()
    if op:
        return op
    ai = n.data.get("ai_type") or {}
    if isinstance(ai, dict) and (ai.get("type") or "").strip():
        return ai["type"]
    return (n.data.get("title") or n.data.get("server") or "").strip()


def _active_recon_html(engagement_id: str) -> tuple[int, str]:
    """(count, html) for the report's Active Recon section — a summary of the staged active-recon
    funnel: coverage stats (mirroring the Active tab's four cards), the severity strip of active-
    derived promoted findings, and a compact top-priority-hosts highlight. NOT the full host
    inventory. Returns (0, '') when there's no funnel, so the caller can drop the section."""
    from src.osint.active_funnel.model import STAGE_ORDER, Stage
    from src.osint.active_funnel.store import load_funnel
    try:
        funnel = load_funnel(engagement_id)
    except Exception:
        log.warning("could not load funnel for report", exc_info=True)
        return 0, ""
    if not funnel.nodes:
        return 0, ""

    nodes = list(funnel.nodes.values())
    surface = len(nodes)
    _live = STAGE_ORDER.index(Stage.LIVENESS)
    # Alive = hosts that ever passed the liveness gate (answered http/s), counted over ALL nodes so
    # it doesn't shrink once Select eliminates the non-picked ones — matches the Active tab's stat.
    alive_stat = sum(1 for n in nodes if STAGE_ORDER.index(n.stage) >= _live)
    selected = funnel.counts().get("select", 0)
    # Findings = per-host finding counts summed over alive nodes (the Active tab's "Findings" card).
    findings = sum(_node_findings_count(n) for n in funnel.alive_nodes())

    stat_row = "<div style='display:flex;gap:10px;margin:2px 0 14px;flex-wrap:wrap'>" + "".join(
        "<div style='flex:1;min-width:92px;text-align:center;padding:10px 8px;border:1px solid "
        "var(--border);border-radius:6px;background:var(--surface)'>"
        f"<div style='font-family:var(--mono);font-size:22px;color:var(--bronze-bright)'>{val}</div>"
        f"<div style='font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)'>"
        f"{lab}</div></div>"
        for val, lab in ((surface, "Surface"), (alive_stat, "Alive"),
                         (selected, "Selected"), (findings, "Findings"))) + "</div>"
    method = ("Active reconnaissance ran a staged funnel over the discovered surface "
              "(passive seed → liveness → fingerprint → ports → deep), narrowing "
              "hosts at each stage so the loud stages only engaged selected, high-value targets.")
    parts = [stat_row, f"<div class='dim' style='margin:0 0 12px'>{_esc(method)}</div>"]

    # Severity strip over the ACTIVE-derived promoted findings (source starts with 'funnel').
    try:
        from src import findings_store
        promoted = findings_store.list_findings(engagement_id, promoted_only=True)
    except Exception:
        promoted = []
    active_findings = [f for f in promoted if (f.get("source") or "").startswith("funnel")]
    if active_findings:
        from src import findings_store as _fs
        sev_counts = _fs.severity_rollup(active_findings)["counts"]
        strip = "<div class='sevstrip'>"
        for cls, key, lab in (("crit", "critical", "Critical"), ("high", "high", "High"),
                              ("med", "medium", "Medium"), ("low", "low", "Low")):
            num = sev_counts.get(key, 0)
            z = " z" if not num else ""
            strip += (f"<div class='sevtile {cls}{z}'><span class='n'>{num}</span>"
                      f"<span class='l'>{_esc(lab)}</span></div>")
        strip += "</div>"
        parts.append(strip)

    # Top-priority hosts by EASM score — a compact highlight, NOT the full inventory (no ports,
    # screenshots, or fingerprint chips).
    ranked = sorted(
        funnel.alive_nodes(),
        key=lambda n: n.data.get("score") if isinstance(n.data.get("score"), (int, float)) else -1,
        reverse=True)[:10]
    if ranked:
        rows = "".join(
            f"<tr><td style='font-family:var(--mono)'>{_esc(n.value)}</td>"
            f"<td>{int(n.data['score']) if isinstance(n.data.get('score'), (int, float)) else '—'}</td>"
            f"<td>{_esc(_node_label(n) or '—')}</td></tr>"
            for n in ranked)
        parts.append("<h3>Top-priority hosts</h3>")
        parts.append(_table(["Host", "Priority", "Label"], rows))

    return surface, "".join(parts)


def _dns_records_html(dns: dict) -> tuple[int, str]:
    """(record_count, html) for the DNS Records section — grouped by record type, TXT records
    annotated with a service ID (two-pass: word bank first, LLM for any unknowns). Returns
    (0, '') for empty input so the caller can drop the section. Module-level so the section
    registry and other builders can reuse it."""
    if not dns:
        return 0, ""
    from src.api.routes.report_common import annotate_txt, annotate_txt_llm
    _TYPE_ORDER = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV"]

    # Pass 1: collect all TXT values and word-bank annotations; track unknowns.
    all_txt: dict[str, str] = {}   # value → annotation (empty = unknown)
    for _tgt, recs in dns.items():
        for v in (recs.get("TXT") or []):
            val = str(v).split("  ·")[0].strip()
            if val not in all_txt:
                all_txt[val] = annotate_txt(val)
    unknowns = [v for v, ann in all_txt.items() if not ann]
    if unknowns:
        llm_ann = annotate_txt_llm(unknowns)
        all_txt.update(llm_ann)

    # Pass 2: render grouped by type.
    parts, dns_n = [], 0
    for tgt, recs in dns.items():
        parts.append(f"<h3>{_esc(tgt)}</h3>")
        sorted_types = sorted(recs.keys(), key=lambda t: (_TYPE_ORDER.index(t) if t in _TYPE_ORDER else 99, t))
        for rt in sorted_types:
            vals = recs[rt]
            if not vals:
                continue
            is_txt = (rt == "TXT")
            hdrs = ["value", "ttl", "service / protocol"] if is_txt else ["value", "ttl"]
            rrows = ""
            for v in vals:
                dns_n += 1
                value, _, ttl = str(v).partition("  ·")
                ttl_cell = _esc(ttl.replace("TTL", "").strip()) if ttl else "—"
                if is_txt:
                    ann = all_txt.get(value.strip(), "")
                    ann_cell = f"<span style='color:var(--yellow)'>{_esc(ann)}</span>" if ann else "<span class='dim'>—</span>"
                    rrows += (f"<tr class='srow'><td>{_esc(value.strip())}</td>"
                              f"<td class='dim'>{ttl_cell}</td><td>{ann_cell}</td></tr>")
                else:
                    rrows += (f"<tr class='srow'><td>{_esc(value.strip())}</td>"
                              f"<td class='dim'>{ttl_cell}</td></tr>")
            parts.append(f"<h4 style='margin:10px 0 3px;color:var(--bronze-dim)'>{_esc(rt)}</h4>")
            parts.append(_table(hdrs, rrows))
    return dns_n, "".join(parts)


@dataclass(frozen=True)
class _SecCtx:
    """Precomputed, read-only state threaded to every section builder.

    Each _sec_* builder appends its section tuple (name, count, body, open_) to the
    shared `sections` list — core sections unconditionally, enrichment sections only
    when they carry data. _build_report_html just assembles _SECTION_BUILDERS in order.
    """
    eng: dict
    eng_id: str
    runs: list
    a: dict
    subs: dict
    ports: list
    web: list
    shots: list
    scan_cmds: list
    commands: list
    breach_findings: list
    dork_findings: list
    verified_findings: list
    manual_dork_findings: list
    manual_findings: list
    tz: str
    hour: str
    redact: bool
    dedupe: bool
    surus_findings: list



def _sec_methodology(ctx: _SecCtx, sections: list) -> None:
    eng = ctx.eng
    # Approved engagement methodology — the human-reviewed plan the assessment
    # followed. Leads the report; only shown once it reached 'approved'.
    try:
        from src import methodology as _method
        _m = _method.load(eng.get("id", ""))
        if _m.get("status") == "approved" and (_m.get("content") or "").strip():
            sections.append(("Methodology", 1, _md_lite(_m["content"]), True))
    except Exception:
        log.warning("could not load methodology for report", exc_info=True)

def _sec_findings(ctx: _SecCtx, sections: list) -> None:
    eng = ctx.eng
    # Findings (the findings-bridge): operator-PROMOTED findings from every source — the active
    # funnel's nuclei/CVE/exposure/attack-surface signals plus OSINT. Leads the body when present.
    _find_n, _find_body = _promoted_findings_html(eng.get("id", ""))
    if _find_n:
        sections.append(("Findings", _find_n, _find_body, True))

def _sec_active_recon(ctx: _SecCtx, sections: list) -> None:
    eng = ctx.eng
    # Active Recon — first-class summary of the staged active-recon funnel (coverage stats,
    # active-finding severity, top-priority hosts). Follows Findings; omitted when no funnel.
    _ar_n, _ar_body = _active_recon_html(eng.get("id", ""))
    if _ar_n:
        sections.append(("Active Recon", _ar_n, _ar_body, True))

def _sec_attack_surface(ctx: _SecCtx, sections: list) -> None:
    eng = ctx.eng
    # Attack-surface leaderboard (Frogy/Orbis scoring) — riskiest assets first.
    try:
        from src.scoring.persist import load_surface
        _surf = load_surface(eng.get("id", ""))
        if _surf["assets"]:
            note = (f"<div class='dim' style='margin-bottom:6px'>Attack-surface score "
                    f"<b>{_surf['report_score']}</b>/100 (mean of the top-5 assets). Per-asset score = "
                    f"summed, capped Sensitivity + Exposure + Hygiene signals; top signals shown.</div>")
            rows = "".join(
                "<tr>"
                f"<td><b>{_esc(asset.get('host', ''))}</b>{' · apex' if asset.get('is_apex') else ''}</td>"
                f"<td><b style='color:{_RATING_COLOR.get(asset.get('band'), '#7f8c8d')}'>{asset.get('score', 0)}</b>"
                f" <span class='dim'>({_esc(asset.get('band', ''))})</span></td>"
                f"<td class='pw'>{_esc(', '.join(b['desc'] for b in (asset.get('breakdown') or [])[:6]) or '—')}</td>"
                "</tr>"
                for asset in _surf["assets"][:10])
            sections.append(("Attack Surface Leaderboard", len(_surf["assets"]),
                             note + _table(["asset", "score", "top signals"], rows), True))
    except Exception:
        log.warning("could not load attack-surface leaderboard", exc_info=True)

def _sec_initial_access(ctx: _SecCtx, sections: list) -> None:
    eng = ctx.eng
    # Initial-access target ranking (LLM red-team triage) — highest-priority first.
    try:
        from src.scoring.persist import load_ranking
        _ia = load_ranking(eng.get("id", ""))
        if _ia.get("targets"):
            note = ("<div class='dim' style='margin-bottom:6px'>Ranked by what a red-team operator "
                    "should hit first for initial access (screenshot + recon evidence).</div>")
            if _ia.get("analysis_mode") == "metadata_only" and _ia.get("warning"):
                note += f"<div class='dim' style='margin-bottom:6px'>⚠ {_esc(_ia['warning'])}</div>"
            rows = "".join(
                "<tr>"
                f"<td><b style='color:{_RATING_COLOR.get(t.get('tier'), '#7f8c8d')}'>{_esc(str(t.get('tier', '')).upper())}</b></td>"
                f"<td><b>{_esc(t.get('host', ''))}</b>{'' if t.get('is_web') else ' · non-web'}</td>"
                f"<td>{_esc(t.get('reason', '')) or '—'}</td>"
                f"<td class='pw'>{_esc(t.get('angle', '')) or '—'}</td>"
                "</tr>"
                for t in _ia["targets"][:25])
            sections.append(("Initial Access Targets", _ia.get("count", len(_ia["targets"])),
                             note + _table(["tier", "host", "why", "suggested angle"], rows), False))
    except Exception:
        log.warning("could not load initial-access ranking", exc_info=True)

def _sec_subdomains(ctx: _SecCtx, sections: list) -> None:
    a, subs = ctx.a, ctx.subs
    # Subdomains (with associated IPs, inferred category, source). Category = the
    # subdomain categorizer's inferred role + pentest priority, computed from the host
    # name; rows are ranked high-priority first so the juicy targets surface at the top.
    if subs:
        _PRANK = {"high": 0, "medium": 1, "low": 2}
        ordered = sorted(subs.items(), key=lambda kv: (_PRANK.get(infer_role(kv[0])[1], 1), kv[0]))
        srows = []
        for host, e in ordered:
            role, prio = infer_role(host)
            cat = (f"<span style='color:{_SEV_COLOR.get(prio, 'var(--muted)')}'>{_esc(prio)}</span>"
                   + (f" · {_esc(role)}" if role != "unknown" else ""))
            srows.append(
                f"<tr class='srow'><td>{_esc(host)}</td>"
                f"<td>{_esc(', '.join(sorted(e['ips'])) or '—')}</td>"
                f"<td>{cat}</td>"
                f"<td>{_esc(', '.join(sorted(e['sources'])))}</td></tr>")
        wc = f"<div class='dim' style='margin-bottom:6px'>wildcards: {_esc('   '.join(a['wildcards']))}</div>" if a["wildcards"] else ""
        sub_body = wc + _table(["subdomain", "ip(s)", "category", "source"], "".join(srows))
    else:
        sub_body = "<div class='empty'>No subdomains resolved to an IP.</div>"
    sections.append(("Subdomains", len(subs), sub_body, True))

def _sec_manual_targets(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Manually added targets — hosts/IPs the operator dropped in directly (not
    # discovered by a check). Shown verbatim so the report reflects the full scope.
    mt = a.get("manual_targets") or {}
    if mt.get("hosts") or mt.get("ips"):
        parts = ["<div class='dim' style='margin-bottom:8px'>Hosts &amp; IPs added to the "
                 "engagement by the operator (seeded into the Active funnel).</div>"]
        if mt.get("hosts"):
            parts.append(f"<div class='dim'>Hosts ({len(mt['hosts'])})</div>" + _chip_grid(mt["hosts"]))
        if mt.get("ips"):
            parts.append(f"<div class='dim' style='margin-top:8px'>IPs ({len(mt['ips'])})</div>"
                         + _chip_grid(mt["ips"]))
        sections.append(("Manually Added Targets", len(mt.get("hosts", [])) + len(mt.get("ips", [])),
                         "".join(parts), False))

def _sec_cohosted(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Co-hosted (reverse-IP) — share an IP with the target; often unrelated.
    if a["cohosted"]:
        caveat = ("<div class='dim' style='margin-bottom:8px'>⚠ These share an IP with the target via reverse-IP. "
                  "On a CDN or shared host they are usually unrelated co-tenants — confirm against the ASN / WHOIS "
                  "owner before treating any as related infrastructure.</div>")
        sections.append(("Co-hosted (reverse-IP)", len(a["cohosted"]), caveat + _chip_grid(a["cohosted"]), False))

def _sec_dns_records(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # DNS records — grouped by record type, TXT records annotated with service ID.
    if a["dns"]:
        dns_n, dns_html = _dns_records_html(a["dns"])
        sections.append(("DNS Records", dns_n, dns_html, False))

def _sec_dns_map(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # DNS Map — visual graph (domain → subdomains → IPs, + NS/MX) from collected data
    dns_map, dns_map_n = _dns_map_svg(a)
    if dns_map:
        legend = ("<div class='dim' style='margin-bottom:8px'>"
                  "Domain → records (DNS / MX / Host) → hosts (NS grey · MX blue · A green) → "
                  "IPs grouped by ASN/provider. Lines to a shared IP reveal co-hosting; "
                  "PTR names float on the host→IP links.</div>")
        sections.append(("DNS Map", dns_map_n, legend + dns_map, True))

def _sec_whois(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # WHOIS
    if a["whois"]:
        parts = []
        for tgt, p in a["whois"].items():
            rrows = "".join(f"<tr class='srow'><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in p.items())
            parts.append(f"<h3>{_esc(tgt)}</h3>" + _table(["field", "value"], rrows))
        sections.append(("WHOIS", len(a["whois"]), "".join(parts), False))

def _sec_asn(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # ASN / netblocks
    if a["asn"]:
        body = "".join(
            f"<div class='block srow'><div class='dim'>IP: {_esc(x['ip'])}</div>"
            f"<pre class='dim' style='white-space:pre-wrap;margin:4px 0 0'>{_esc(x['raw'])}</pre></div>"
            for x in a["asn"])
        sections.append(("ASN / Netblocks", len(a["asn"]), body, False))

def _sec_open_ports(ctx: _SecCtx, sections: list) -> None:
    ports = ctx.ports
    # Open Ports
    sections.append(("Open Ports", len(ports),
        _table(["host", "port", "banner"], "".join(
            f"<tr class='srow'><td>{_esc(p['target'])}</td><td>{_esc(p['port'])}</td><td>{_esc(p['banner'] or '—')}</td></tr>"
            for p in ports)) if ports else "<div class='empty'>No open ports recorded.</div>", True))

def _sec_web(ctx: _SecCtx, sections: list) -> None:
    web = ctx.web
    # Web Services — folded by fingerprint when REPORT_DEDUPE, else the classic flat table.
    if ctx.dedupe and web:
        web_body, web_count = _web_grouped_body(web)
    else:
        web_body = (_table(["url", "status", "title", "tech"], "".join(
            f"<tr class='srow'><td>{_esc(w['url'])}</td><td>{_esc(w['status'])}</td><td>{_esc(w['title'])}</td><td>{_esc(w['tech'])}</td></tr>"
            for w in web)) if web else "<div class='empty'>No web services probed.</div>")
        web_count = len(web)
    sections.append(("Web Services", web_count, web_body, True))

def _sec_screenshots(ctx: _SecCtx, sections: list) -> None:
    shots, eng_id = ctx.shots, ctx.eng_id
    # Screenshots (gowitness visual recon) — embed the captured PNGs as a grid.
    # Served same-origin from /api/osint/screenshot/<eng>/<file>; the section is open
    # by default so images are loaded before "Save as PDF" rasterises the page.
    if shots:
        cards = []
        for s in shots:
            fn = s.get("file", "")
            if not fn:
                continue
            src = f"/api/osint/screenshot/{_esc(eng_id)}/{_esc(fn)}"
            try:
                cap = screenshot_svc._url_from_name(fn) or fn
            except Exception:
                cap = fn
            cards.append(
                "<figure style='margin:0;border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--surface)'>"
                f"<a href='{src}' target='_blank' rel='noreferrer'>"
                f"<img src='{src}' alt='{_esc(cap)}' style='width:100%;height:auto;display:block;border-bottom:1px solid var(--border)'></a>"
                f"<figcaption class='dim' style='padding:6px 8px;word-break:break-all'>{_esc(cap)}</figcaption>"
                "</figure>"
            )
        if cards:
            grid = ("<div style='display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px'>"
                    + "".join(cards) + "</div>")
            sections.append(("Screenshots", len(cards), grid, True))

def _sec_nuclei(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Nuclei findings (vulnerabilities / misconfigurations) — severity-coloured
    if a["nuclei"]:
        sev_color = _SEV_COLOR
        sev_counts: dict[str, int] = {}
        for f in a["nuclei"]:
            sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1
        summary = " · ".join(f"{n} {s}" for s, n in sorted(sev_counts.items(), key=lambda kv: kv[0]))
        if ctx.dedupe:
            nuc_body, nuc_count = _nuclei_grouped_body(a["nuclei"], sev_color, summary)
        else:
            rows = "".join(
                f"<tr class='srow'>"
                f"<td><span style='color:{sev_color.get(f.get('severity'), 'var(--muted)')};font-weight:600;text-transform:uppercase'>{_esc(f.get('severity', ''))}</span></td>"
                f"<td>{_esc(f.get('name', ''))}</td>"
                f"<td style='word-break:break-all'>{_esc(f.get('matched_at', ''))}</td>"
                f"<td>{_esc(', '.join(f.get('tags') or []))}</td></tr>"
                for f in a["nuclei"])
            note = f"<div class='dim' style='margin-bottom:6px'>{summary}</div>"
            nuc_body = note + _table(["severity", "finding", "url", "tags"], rows)
            nuc_count = len(a["nuclei"])
        sections.append(("Vulnerability Findings (Nuclei)", nuc_count, nuc_body, True))

def _sec_cves(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # CVE correlation — real CVE lookups for fingerprinted product/version
    if a.get("cves"):
        note = ("<div class='dim' style='margin-bottom:6px'>Real CVE lookup for the "
                "fingerprinted product/version (NVD / Exploit-DB) — validate applicability.</div>")
        if ctx.dedupe:
            sev_color = _SEV_COLOR
            cve_body, cve_count = _cve_grouped_body(a["cves"], sev_color)
            body = note + cve_body
        else:
            rows = "".join(
                f"<tr class='srow'>"
                f"<td>{_esc(p.get('product', ''))} {_esc(str(p.get('version', '')))}</td>"
                f"<td>{_cve_id_link(c.get('cve_id') or '')}</td>"
                f"<td>{_esc(str(c.get('cvss')) if c.get('cvss') is not None else '')}"
                f"{' · KEV' if c.get('kev') else ''}</td>"
                f"<td style='word-break:break-word'>{_esc((c.get('summary') or '')[:160])}</td></tr>"
                for p in a["cves"] for c in (p.get("cves") or [])[:10])
            cve_count = sum(len(p.get("cves") or []) for p in a["cves"])
            body = note + _table(["product", "cve", "cvss", "summary"], rows)
        sections.append(("CVE Correlation", cve_count, body, True))

def _sec_surus(ctx: _SecCtx, sections: list) -> None:
    # Surus / Offensive Scan — the loud pass's own findings (nuclei vulns, CVEs, exposed
    # paths), sourced from the findings-bridge so both Surus paths render identically.
    # Findings are fetched by the orchestrator (report_full._surus_findings) and passed in
    # via ctx so the test monkeypatch seam stays on report_full.
    _surus_n, _surus_body = _surus_section_html(ctx.surus_findings)
    if _surus_n:
        sections.append(("Surus / Offensive Scan", _surus_n, _surus_body, True))

def _sec_common_paths(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Common Paths
    if a["paths"]:
        sections.append(("Common Paths", len(a["paths"]),
            _table(["host", "path", "status"], "".join(
                f"<tr class='srow'><td>{_esc(p['target'])}</td><td>{_esc(p['path'])}</td><td>{_esc(p['status'])}</td></tr>"
                for p in a["paths"])), False))

def _sec_rdap(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Domain Registration (RDAP) — registrant/owner, registrar, dates
    rd = a.get("rdap") or {}
    if rd.get("found"):
        reg = rd.get("registrant") or {}
        ev = rd.get("events") or {}
        rows = []
        def _row(k, v):
            return f"<tr class='srow'><td style='white-space:nowrap'>{_esc(k)}</td><td>{_esc(v)}</td></tr>" if v else ""
        rows.append(_row("Registrant", reg.get("name") or reg.get("org") or "(redacted)"))
        rows.append(_row("Organization", reg.get("org")))
        rows.append(_row("Registrant email", reg.get("email")))
        rows.append(_row("Registrar", rd.get("registrar")))
        rows.append(_row("Registered", ev.get("registration")))
        rows.append(_row("Updated", ev.get("last changed") or ev.get("last update of rdap database")))
        rows.append(_row("Expires", ev.get("expiration")))
        rows.append(_row("Nameservers", ", ".join(rd.get("nameservers") or [])))
        rows.append(_row("Status", ", ".join(rd.get("statuses") or [])))
        body = _table(["field", "value"], "".join(r for r in rows if r))
        if rd.get("emails"):
            body += "<div class='dim' style='margin-top:8px'>Contact emails (RDAP):</div>" + _chip_grid(rd["emails"])
        sections.append(("Domain Registration (RDAP)", 1, body, True))

def _sec_related_domains(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Reverse-WHOIS — other domains sharing the registrant (org footprint)
    if a.get("related_domains"):
        note = ("<div class='dim' style='margin-bottom:6px'>Domains sharing the target's "
                "registrant (email/org) per WhoisXML reverse-WHOIS — the organisation's wider "
                "domain footprint.</div>")
        sections.append(("Related Domains (Reverse-WHOIS)", len(a["related_domains"]),
                         note + _chip_grid(a["related_domains"]), False))

def _sec_people(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # People / Org Contacts (SEC + ARIN + LinkedIn/Bing + Hunter.io)
    if a.get("people"):
        sections.append(("People / Org Contacts", len(a["people"]),
                         _people_table_html(a["people"]), True))

def _sec_emails(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Emails
    sections.append(("Emails", len(a["emails"]),
        _chip_grid(a["emails"]) if a["emails"] else "<div class='empty'>No emails harvested.</div>", True))

def _sec_breached_creds(ctx: _SecCtx, sections: list) -> None:
    a, redact = ctx.a, ctx.redact
    # Breached credentials (opt-in: discovered emails checked against Dehashed/HIBP)
    if a.get("breach_creds"):
        b_n, b_html = _breach_table_html(a["breach_creds"], redact=redact)
        if b_n:
            sections.append(("Breached Credentials", b_n, b_html, True))

def _sec_social(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Social / contact links
    if a["social"]:
        sections.append(("Social / Contact Links", len(a["social"]), _chip_grid(a["social"]), False))

def _sec_generators(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Generators / tech
    if a["generators"]:
        sections.append(("Generators / Tech", len(a["generators"]), _chip_grid(a["generators"]), False))

def _sec_tech_stack(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # AI-Recon: tech stack
    if a.get("tech_stack"):
        sections.append(("Tech Stack (AI-Recon)", len(a["tech_stack"]), _chip_grid(a["tech_stack"]), False))

def _sec_ai_creds(ctx: _SecCtx, sections: list) -> None:
    a, redact = ctx.a, ctx.redact
    # AI-Recon: credential references
    if a.get("ai_recon_creds"):
        note = ("<div class='dim' style='margin-bottom:8px'>References to leaked credentials "
                "found via AI-driven web search. Verify before use.</div>")
        sections.append(("Credential References (AI-Recon)", len(a["ai_recon_creds"]),
                         note + _ai_recon_table(a["ai_recon_creds"], redact=redact), True))

def _sec_ai_infra(ctx: _SecCtx, sections: list) -> None:
    a, redact = ctx.a, ctx.redact
    # AI-Recon: infrastructure findings
    if a.get("ai_recon_infra"):
        note = ("<div class='dim' style='margin-bottom:8px'>Infrastructure discovered "
                "via AI-driven web search.</div>")
        sections.append(("Infrastructure (AI-Recon)", len(a["ai_recon_infra"]),
                         note + _ai_recon_table(a["ai_recon_infra"], redact=redact), False))

def _sec_wayback(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Wayback URLs
    if a["wayback"]["urls"]:
        parts = []
        if a["wayback"]["sensitive"]:
            parts.append("<div class='dim'>⚠ sensitive paths:</div>")
            parts.append("<div class='sdgrid' style='margin-bottom:8px'>" + "".join(
                f"<span class='srow sd' style='border-color:var(--red);color:var(--red)'>{_esc(u.get('url', ''))}</span>"
                for u in a["wayback"]["sensitive"][:300]) + "</div>")
        parts.append(_chip_grid(a["wayback"]["urls"][:600]))
        sections.append(("Historical URLs (Wayback + OTX)", len(a["wayback"]["urls"]), "".join(parts), False))

def _sec_mail(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Mail auth (SPF/DMARC/DKIM)
    if a["mail"]:
        parts = []
        for m in a["mail"]:
            iss = "".join(f"<div class='dim'>⚠ {_esc(i)}</div>" for i in (m.get("issues") or []))
            parts.append(
                "<div class='block srow'>"
                f"<h3 style='margin-top:0'>{_esc(m.get('domain', ''))}</h3>"
                f"<div class='dim'>SPF: {_esc(m.get('spf') or '(none)')}</div>"
                f"<div class='dim'>DMARC: {('p=' + _esc(m.get('dmarc_policy'))) if m.get('dmarc_policy') else '(none)'}</div>"
                f"<div class='dim'>DKIM selectors: {len(m.get('dkim') or [])}</div>"
                f"<div class='dim'>MX: {_esc(', '.join(m.get('mx') or [])) or '(none)'}</div>"
                f"<div class='dim'>Spoofable: {('YES — ' + _esc(m.get('spoof_reason') or '')) if m.get('spoofable') else 'no'}</div>"
                f"{iss}</div>")
        sections.append(("Mail Auth (SPF/DMARC/DKIM)", len(a["mail"]), "".join(parts), False))

def _sec_github_secrets(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Exposed secrets (GitHub) — high-signal leaked creds/keys, surfaced open
    if a.get("github_secrets"):
        rows = "".join(
            "<div class='dim'><span style='color:var(--red);font-weight:700'>[" + _esc(s.get("detector", "?"))
            + "]</span> " + (f"<a href='{_safe_href(s.get('link'))}' target='_blank' rel='noopener'>"
                             f"{_esc(str(s.get('repo','')) + ' ' + str(s.get('file','')))}</a>"
                             if s.get("link") else _esc(str(s.get('repo', '')) + ' ' + str(s.get('file', ''))))
            + "</div>"
            for s in a["github_secrets"][:100])
        sections.append(("Exposed Secrets (GitHub)", len(a["github_secrets"]),
                         f"<div class='block srow'>{rows}</div>", True))

def _sec_m365(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Microsoft 365 / Entra tenant
    msft = a.get("msft") or {}
    if msft.get("uses_m365"):
        rows = "".join(
            f"<div class='dim'>{_esc(k)}: {_esc(str(v))}</div>"
            for k, v in [("Federation", msft.get("federation") or msft.get("namespace_type")),
                         ("Tenant ID", msft.get("tenant_id")), ("Brand", msft.get("federation_brand")),
                         ("ADFS URL", msft.get("auth_url")), ("Cloud", msft.get("cloud"))] if v)
        sections.append(("Cloud Tenant (Microsoft 365)", 1,
                         f"<div class='block srow'>{rows}</div>", False))

def _sec_zone(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Zone transfer (AXFR) — surfaced prominently when vulnerable
    zone = a.get("zone") or {}
    if zone.get("nameservers"):
        if zone.get("vulnerable"):
            zparts = ["<div class='leaked' style='color:var(--red);font-weight:600;margin-bottom:8px'>"
                      "⚠ VULNERABLE — a nameserver allowed a full zone transfer (AXFR), dumping the zone.</div>"]
            for t in zone.get("transfers", []):
                if t.get("ok"):
                    hosts = ", ".join(t.get("hosts") or [])
                    zparts.append(f"<div class='block srow'><h3 style='margin-top:0'>{_esc(t.get('ns',''))} — "
                                  f"{_esc(t.get('records', 0))} records</h3>"
                                  f"<div class='dim' style='word-break:break-all'>{_esc(hosts)}</div></div>")
            zbody = "".join(zparts)
        else:
            rows = "".join(f"<tr class='srow'><td>{_esc(t.get('ns',''))}</td><td>refused</td></tr>"
                           for t in zone.get("transfers", []))
            zbody = ("<div class='dim' style='margin-bottom:6px'>All nameservers refused AXFR (correct).</div>"
                     + _table(["nameserver", "AXFR"], rows))
        sections.append(("Zone Transfer (AXFR)", len(zone.get("nameservers", [])), zbody, bool(zone.get("vulnerable"))))

def _sec_lookalikes(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Lookalike / typosquat domains (dnstwist) — with full DNS records
    if a["lookalikes"]:
        rows = "".join(
            f"<tr class='srow'><td>{_esc(r.get('domain',''))}</td><td>{_esc(r.get('fuzzer',''))}</td>"
            f"<td>{_esc(', '.join(r.get('ips') or []) or '—')}</td>"
            f"<td>{_esc(', '.join(r.get('ns') or []) or '—')}</td>"
            f"<td class='pw'>{_esc(', '.join(r.get('mx') or []) or '—')}</td></tr>"
            for r in sorted(a["lookalikes"], key=lambda r: (r.get("domain") or "").lower()))
        mx_n = sum(1 for r in a["lookalikes"] if r.get("mx"))
        note = (f"<div class='dim' style='margin-bottom:6px'>Registered lookalike domains with their DNS records. "
                f"<b style='color:var(--yellow)'>{mx_n} have MX records</b> — mail-capable, so phishing-ready.</div>")
        sections.append(("Lookalike Domains", len(a["lookalikes"]),
                         note + _table(["domain", "technique", "ip(s)", "ns", "mx"], rows), False))
    elif "dnstwist" in a.get("uninstalled", ()):
        # Tool missing — show the section with a notice instead of hiding it silently, so
        # an empty section reads as "tool not installed", not "no squatting domains found".
        sections.append(("Lookalike Domains", 0, _not_installed_notice(
            "dnstwist", "Enumerates registered lookalike / typosquat domains (phishing surface).",
            "pip install dnstwist"), False))

def _sec_shodan(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Shodan
    if a["shodan"]:
        body = "".join(
            "<div class='block srow'>"
            f"<h3 style='margin-top:0'>{_esc(s.get('ip', ''))} — {_esc(s.get('org', ''))}</h3>"
            f"<div class='dim'>ports: {_esc(', '.join(str(p) for p in (s.get('ports') or [])))}</div>"
            + (f"<div class='dim'>CVEs: {_esc(', '.join((s.get('vulns') or [])[:30]))}</div>" if s.get("vulns") else "")
            + (f"<div class='dim'>hostnames: {_esc(', '.join(s.get('hostnames') or []))}</div>" if s.get("hostnames") else "")
            + "</div>"
            for s in a["shodan"])
        sections.append(("Shodan", len(a["shodan"]), body, False))

def _sec_censys(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Censys
    if a["censys"]:
        def _censys_card(c: dict) -> str:
            asn = str(c.get("asn") or "")
            heading = _esc(c.get("ip", ""))
            if asn:
                heading += f" — AS{_esc(asn)} {_esc(c.get('as_name', ''))}".rstrip()
            parts = [f"<h3 style='margin-top:0'>{heading}</h3>"]
            if c.get("country"):
                parts.append(f"<div class='dim'>country: {_esc(c.get('country', ''))}</div>")
            svcs = [sv for sv in (c.get("services") or []) if sv]
            if svcs:
                # "443/https, 22/ssh" — port with service name where Censys gives one.
                labels = ", ".join(
                    (f"{sv.get('port', '')}/{sv.get('service')}" if sv.get("service")
                     else str(sv.get("port", ""))) for sv in svcs)
                parts.append(f"<div class='dim'>services: {_esc(labels)}</div>")
            return "<div class='block srow'>" + "".join(parts) + "</div>"
        body = "".join(_censys_card(c) for c in a["censys"])
        sections.append(("Censys", len(a["censys"]), body, False))

def _sec_abuseipdb(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # AbuseIPDB reputation
    if a["abuseipdb"]:
        def _ab_color(score: int) -> str:
            # Score-heat ramp (abuse 0-100), a separate scale from severity — use the
            # generic theme tokens (matches the app's scoreColor), not the --sev-* set.
            return "var(--red)" if score >= 50 else ("var(--orange)" if score >= 25 else "var(--muted)")
        body = "".join(
            "<div class='block srow'>"
            f"<h3 style='margin-top:0;color:{_ab_color(int(ab.get('abuse_score') or 0))}'>"
            f"{_esc(ab.get('ip', ''))} — abuse confidence {_esc(str(ab.get('abuse_score', 0)))}%</h3>"
            f"<div class='dim'>{_esc(str(ab.get('total_reports', 0)))} reports "
            f"from {_esc(str(ab.get('distinct_reporters', 0)))} sources</div>"
            + (f"<div class='dim'>usage: {_esc(ab.get('usage_type', ''))}</div>" if ab.get("usage_type") else "")
            + (f"<div class='dim'>ISP: {_esc(ab.get('isp', ''))} ({_esc(ab.get('country', ''))})</div>" if ab.get("isp") else "")
            + ("<div class='dim'>⚠ TOR exit node</div>" if ab.get("is_tor") else "")
            + (f"<div class='dim'>last reported: {_esc(ab.get('last_reported_at', ''))}</div>" if ab.get("last_reported_at") else "")
            + "</div>"
            for ab in a["abuseipdb"])
        sections.append(("AbuseIPDB Reputation", len(a["abuseipdb"]), body, False))

def _sec_s3(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Open cloud storage (S3Scanner) — candidate buckets that exist, with their ACL exposure.
    s3_buckets = [b for bundle in a["s3scanner"] for b in (bundle.get("buckets") or [])]
    if s3_buckets:
        def _perm_color(perms: list[str]) -> str:
            if "public-write" in perms or "full-control" in perms:
                return "var(--sev-critical, #cc1b28)"   # world-writable / full control → critical
            if "public-read" in perms:
                return "var(--sev-high, #b45000)"   # world-readable → high
            if "auth-read" in perms:
                return "var(--sev-medium, #8a7000)"   # any-AWS-account → medium
            return "#7f8c8d"       # exists but locked down
        open_n = sum(1 for b in s3_buckets if b.get("open"))
        note = (f"<div class='dim' style='margin-bottom:6px'>Candidate buckets that exist. "
                f"<b style='color:var(--red)'>{open_n} are publicly exposed</b> "
                f"(world-readable/writable). <code>public-write</code>/<code>full-control</code> = "
                f"anyone can alter contents; <code>auth-read</code> = any AWS account.</div>")
        rows = "".join(
            "<tr>"
            f"<td><b style='color:{_perm_color(b.get('permissions') or [])}'>{_esc(b.get('name',''))}</b></td>"
            f"<td>{_esc((b.get('provider') or 'aws'))}</td>"
            f"<td>{_esc(b.get('region','') or '—')}</td>"
            f"<td class='pw'>{_esc(', '.join(b.get('permissions') or []) or 'locked')}</td>"
            "</tr>"
            for b in sorted(s3_buckets, key=lambda b: (not b.get("open"), b.get("name", ""))))
        sections.append(("Open Cloud Storage (S3Scanner)", len(s3_buckets),
                         note + _table(["bucket", "provider", "region", "exposure"], rows), False))
    elif "s3scanner" in a.get("uninstalled", ()):
        sections.append(("Open Cloud Storage (S3Scanner)", 0, _not_installed_notice(
            "s3scanner", "Discovers public/exposed cloud storage buckets (S3 & compatible).",
            "go install github.com/sa7mon/s3scanner@latest"), False))

def _sec_cloud_enum(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Multi-cloud asset exposure (cloud-enum) — AWS/Azure/GCP storage, apps, vaults.
    ce_finds = [f for bundle in a["cloud_enum"] for f in (bundle.get("findings") or [])]
    if ce_finds:
        def _ce_color(f: dict) -> str:
            return "var(--sev-critical, #cc1b28)" if f.get("access") == "public" else "#7f8c8d"  # public→critical, else protected
        open_n = sum(1 for f in ce_finds if f.get("access") == "public")
        note = (f"<div class='dim' style='margin-bottom:6px'>Cloud assets found by name across "
                f"AWS, Azure &amp; GCP. <b style='color:var(--red)'>{open_n} are publicly accessible</b>. "
                f"<code>protected</code> = exists but access-controlled (still confirms ownership/footprint).</div>")
        rows = "".join(
            "<tr>"
            f"<td>{_esc((f.get('platform') or '').upper())}</td>"
            f"<td><b style='color:{_ce_color(f)}'>{_esc(f.get('access','') or '—')}</b></td>"
            f"<td>{_esc(f.get('type','') or '—')}</td>"
            f"<td class='pw'>{_esc(f.get('url',''))}</td>"
            "</tr>"
            for f in sorted(ce_finds, key=lambda f: (f.get("access") != "public", f.get("platform", ""))))
        sections.append(("Cloud Asset Exposure (cloud-enum)", len(ce_finds),
                         note + _table(["cloud", "access", "type", "resource"], rows), False))
    elif "cloud_enum" in a.get("uninstalled", ()):
        sections.append(("Cloud Asset Exposure (cloud-enum)", 0, _not_installed_notice(
            "cloud-enum", "Enumerates AWS, Azure & GCP assets (storage, apps, vaults) by name.",
            "apt install cloud-enum"), False))

def _sec_darkweb(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Dark-web mentions
    if a["darkweb"]:
        body = "".join(
            f"<div class='block srow'><div>{_esc(it.get('title', ''))}</div><div class='dim'>{_esc(it.get('url', ''))}</div></div>"
            for it in a["darkweb"])
        sections.append(("Dark-Web Mentions", len(a["darkweb"]), body, False))

def _sec_phone(ctx: _SecCtx, sections: list) -> None:
    a = ctx.a
    # Phone
    if a["phone"]:
        body = "".join(
            f"<div class='block srow'><div class='dim'>{_esc(p.get('number', ''))} · {_esc(p.get('country', ''))} · {_esc(p.get('carrier', ''))} · {_esc(p.get('line_type', ''))}</div></div>"
            for p in a["phone"])
        sections.append(("Phone", len(a["phone"]), body, False))

def _sec_breach_results(ctx: _SecCtx, sections: list) -> None:
    breach_findings, redact = ctx.breach_findings, ctx.redact
    # Breach Results
    if breach_findings:
        bparts: list[str] = []
        for f in breach_findings:
            try:
                data = json.loads(f.get("data_json") or "{}")
            except (ValueError, TypeError):
                data = {}
            bparts.append(f"<h3>{_esc(f.get('title', ''))}</h3>")
            dh_rows = data.get("dehashed_results") or []
            hibp_rows = data.get("hibp_results") or []
            if dh_rows:
                bparts.append(f"<div class='dim'>Dehashed — {len(dh_rows)} entries</div>{_dehashed_table_html(dh_rows, redact=redact)}")
            if hibp_rows:
                bparts.append(f"<div class='dim' style='margin-top:8px'>Have I Been Pwned — {len(hibp_rows)} breaches</div>{_hibp_html(hibp_rows)}")
            if not dh_rows and not hibp_rows:
                bparts.append(f"<div class='block dim srow'>Dehashed total: {_esc(data.get('dehashed_total', 0))} · HIBP breaches: {_esc(data.get('hibp_breaches', 0))}</div>")
        bbody = "".join(bparts)
    else:
        bbody = "<div class='empty'>No breach findings recorded.</div>"
    sections.append(("Breach Results", len(breach_findings), bbody, True))

def _sec_commands(ctx: _SecCtx, sections: list) -> None:
    scan_cmds, commands, tz, hour, redact = ctx.scan_cmds, ctx.commands, ctx.tz, ctx.hour, ctx.redact
    # Commands — automated scan operations (audit-log style) + operator-run commands
    cmd_entries = scan_cmds + list(commands)
    if cmd_entries:
        cbody = "".join(_cmd_row(c, tz, hour, redact=redact) for c in cmd_entries)
    else:
        cbody = "<div class='empty'>No commands run.</div>"
    sections.append(("Commands", len(cmd_entries), cbody, True))

def _sec_dork_verified(ctx: _SecCtx, sections: list) -> None:
    verified_findings = ctx.verified_findings
    # High-value dork findings verified by Claude Code (curated, to-verify list)
    if verified_findings:
        vbody, vcount = _dork_verified_body(verified_findings)
        sections.append(("High-Value Findings (Claude Code verified)", vcount, vbody, True))

def _sec_dork_manual(ctx: _SecCtx, sections: list) -> None:
    manual_dork_findings = ctx.manual_dork_findings
    # Operator-logged dork findings (manually entered)
    if manual_dork_findings:
        mdbody, mdcount = _manual_dork_body(manual_dork_findings)
        sections.append(("Manually-Logged Dork Findings", mdcount, mdbody, True))

def _sec_dork(ctx: _SecCtx, sections: list) -> None:
    dork_findings = ctx.dork_findings
    # Google Dork Findings (saved from the Dorks tab)
    if dork_findings:
        dbody, dconf = _dork_findings_body(dork_findings)
        sections.append(("Google Dork Findings", dconf, dbody, True))

def _sec_manual(ctx: _SecCtx, sections: list) -> None:
    manual_findings = ctx.manual_findings
    # Manual Findings
    if manual_findings:
        mparts: list[str] = []
        for f in manual_findings:
            try:
                data = json.loads(f.get("data_json") or "{}")
            except (ValueError, TypeError):
                data = {}
            inner = f"<pre class='dim' style='white-space:pre-wrap'>{_esc(json.dumps(data, indent=2))}</pre>" if data else ""
            mparts.append(
                "<div class='block srow'>"
                f"<h3 style='margin-top:0'>{_esc(f.get('title', ''))} ({_esc(f.get('finding_type', ''))})</h3>"
                f"<div class='dim'>Source: {_esc(f.get('source', ''))} · Recorded: {_esc(f.get('created_at', ''))}</div>{inner}</div>")
        mbody = "".join(mparts)
    else:
        mbody = "<div class='empty'>No manual findings recorded.</div>"
    sections.append(("Manual Findings", len(manual_findings), mbody, True))

def _sec_raw(ctx: _SecCtx, sections: list) -> None:
    runs, redact = ctx.runs, ctx.redact
    # Raw Findings (collapsed)
    rparts: list[str] = []
    for r in runs:
        rparts.append(f"<h3>{_esc(r.get('target', ''))} — {_esc(r.get('mode', ''))} ({_esc(r.get('status', ''))})</h3>")
        rparts.append(f"<div class='dim'>Started: {_esc(r.get('started_at', ''))} · Finished: {_esc(r.get('finished_at', '') or 'n/a')}</div>")
        try:
            rfs = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            rfs = []
        if rfs:
            rparts.append("<ul>")
            for rf in rfs:
                label = f"[{rf.get('source', '')}] {rf.get('check', '')}" if isinstance(rf, dict) else str(rf)
                if redact:
                    label = secrets_scan.redact_free_text(label)
                rparts.append(f"<li class='srow dim'>{_esc(label)}</li>")
            rparts.append("</ul>")
    sections.append(("Raw Findings", len(runs), "".join(rparts) if runs else "<div class='empty'>No scans recorded.</div>", False))


_SECTION_BUILDERS = [
    _sec_methodology,
    _sec_findings,
    _sec_active_recon,
    _sec_attack_surface,
    _sec_initial_access,
    _sec_subdomains,
    _sec_manual_targets,
    _sec_cohosted,
    _sec_dns_records,
    _sec_dns_map,
    _sec_whois,
    _sec_asn,
    _sec_open_ports,
    _sec_web,
    _sec_screenshots,
    _sec_nuclei,
    _sec_cves,
    _sec_surus,
    _sec_common_paths,
    _sec_rdap,
    _sec_related_domains,
    _sec_people,
    _sec_emails,
    _sec_breached_creds,
    _sec_social,
    _sec_generators,
    _sec_tech_stack,
    _sec_ai_creds,
    _sec_ai_infra,
    _sec_wayback,
    _sec_mail,
    _sec_github_secrets,
    _sec_m365,
    _sec_zone,
    _sec_lookalikes,
    _sec_shodan,
    _sec_censys,
    _sec_abuseipdb,
    _sec_s3,
    _sec_cloud_enum,
    _sec_darkweb,
    _sec_phone,
    _sec_breach_results,
    _sec_commands,
    _sec_dork_verified,
    _sec_dork_manual,
    _sec_dork,
    _sec_manual,
    _sec_raw,
]
