"""Executive OSINT report builder + AI Scribe rendering helpers.

Extracted from osint.py: the routes module keeps the endpoints and imports these. Shared
low-level helpers live in report_common; a few report-wide helpers also used by the full
report builder are imported lazily from osint inside _build_exec_report_html, to avoid a
circular import.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode

from src.api.routes.report_common import (_esc, _safe_href, _now, _BRAND, _norm_url, _xtbl_cap,
                                          flatten_breach_creds, report_head_open, REPORT_HTML_CLOSE)
from src.osint.dorks import (normalize_category, normalize_severity)
from src import secrets_scan


def _exec_sec_id(title: str) -> str:
    """Stable id for a Findings-Report section title (matches report_full._sec_id semantics
    minus the 'sec-' prefix), used by the section picker to include/exclude sections."""
    return re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")


# The Findings Report's own sections, in emit order — drives the picker checklist. Titles
# MUST match the sections.append(...) titles verbatim. Dynamic finding sections (dork
# categories) aren't listed and are fail-open (always kept when present).
_EXEC_SECTIONS: list[str] = [
    "Executive Summary", "Findings", "Active Reconnaissance", "Scope, Tools and Methodology",
    "Observed Credential Exposure", "Manually-Logged Dork Findings", "Observed Network Identity",
    "Attack Surface — Hosts and Services", "Vulnerability Signals (Nuclei)", "Surus / Offensive Scan",
    "People and Contacts",
    "Lookalike / Typosquat Domains", "Publicly-Archived Sensitive Paths", "Observed Emails",
    "Additional Findings",
]


def exec_report_section_catalogue() -> list[dict]:
    """The Findings-Report section picker's catalogue: ordered [{id, label}]."""
    return [{"id": _exec_sec_id(t), "label": t} for t in _EXEC_SECTIONS]


_EXEC_CSS = """
*{box-sizing:border-box}
html,body{background:var(--bg)}
body{font-family:var(--sans);color:var(--text);font-size:12px;line-height:1.45;margin:0;padding:40px 32px}
.xwrap{max-width:900px;margin:0 auto}
h1{font-size:24px;margin:0 0 4px;color:var(--bronze-bright)}
h2{font-size:16px;color:var(--bronze-bright);border-bottom:2px solid var(--bronze-bright);padding-bottom:3px;margin:0 0 10px;page-break-after:avoid}
h3{font-size:13.5px;color:var(--bronze-dim);margin:14px 0 5px;page-break-after:avoid}
h4{font-size:12.5px;color:var(--bronze-dim);margin:9px 0 3px;page-break-after:avoid}
p{margin:6px 0}
table{width:100%;border-collapse:collapse;margin:6px 0 10px;page-break-inside:auto}
th,td{border:1px solid var(--border);padding:4px 6px;vertical-align:top}
th{background:var(--bronze-bright);color:#fff;font-weight:600;font-size:11.5px;text-align:center}
td{text-align:left;font-size:11.3px;word-break:break-word}
code,.hash{font-family:var(--mono);font-size:10.6px;word-break:break-all}
code{color:var(--green)}
.hash{color:var(--muted)}
a{color:var(--blue);text-decoration:none;word-break:break-all}
.tool{font-family:var(--mono);font-size:10.6px;color:var(--yellow);background:var(--surface);border:1px solid var(--border);padding:1px 4px;border-radius:3px}
.box{background:var(--surface);border:1px solid var(--border);border-radius:5px;padding:8px 12px;margin:8px 0;font-size:11.5px}
.warn{background:color-mix(in srgb, var(--red) 8%, var(--surface));border:1px solid color-mix(in srgb, var(--red) 35%, transparent);border-radius:4px;padding:8px 12px;margin:9px 0;font-size:11.5px}
.ok{background:color-mix(in srgb, var(--green) 8%, var(--surface));border:1px solid color-mix(in srgb, var(--green) 35%, transparent);border-radius:4px;padding:8px 12px;margin:9px 0;font-size:11.5px}
.meta{font-size:11px;color:var(--muted);margin:3px 0}
ul{margin:4px 0 8px;padding-left:18px}
li{margin:2px 0;font-size:12px}
.pw,.pw code,code.pw{color:var(--red) !important;font-weight:700}
.em,.em code,code.em{color:var(--text) !important}
.hostlist{font-size:10.7px;line-height:1.7}
.hostlist a{display:inline-block;margin-right:6px}
tr.tcap th{background:var(--surface) !important;color:var(--bronze-dim) !important;text-align:left;font-size:12.5px;font-weight:700}
thead{display:table-header-group}
.xsec{page-break-before:always;break-before:page}
.frontmatter{page-break-before:avoid}
#toc{page-break-before:always;break-before:page}
#titlepage{min-height:248mm;display:flex;flex-direction:column;justify-content:center;text-align:center;padding:0 12mm}
#titlepage .tp-kicker{font-size:13px;letter-spacing:5px;color:var(--bronze-dim);font-weight:700;margin-bottom:44px}
#titlepage .tp-title{font-size:34px;color:var(--bronze-bright);margin:0 0 20px;border:0}
#titlepage .tp-sub{font-size:14px;color:var(--muted);margin-bottom:42px}
#titlepage .tp-rule{width:90px;height:3px;background:var(--bronze);margin:0 auto 46px}
#titlepage .tp-meta{font-size:13px;color:var(--text);line-height:2.5}
#titlepage .tp-class{margin-top:42px;font-size:14px;font-weight:700;color:var(--red);letter-spacing:2px}
table.toc{border:0}
table.toc td{border:0;padding:4px;font-size:13px}
table.toc td.tnum{width:42px;color:var(--bronze-bright);font-weight:700}
.xfoot{margin-top:32px;border-top:1px solid var(--border);padding-top:10px;font-size:10px;color:var(--muted)}
.xtoolbar{position:fixed;top:16px;right:20px}
.xscreenhead{position:fixed;top:18px;left:22px;font-family:var(--sans);font-size:11px;color:var(--bronze-dim);font-weight:600;z-index:40}
@media print{.xscreenhead{display:none}}
.xtoolbar button,.xtoolbar a.xdl{font-family:var(--mono);font-size:11px;cursor:pointer;padding:6px 12px;border-radius:5px;background:var(--surface);border:1px solid var(--bronze);color:var(--bronze-bright);text-decoration:none;display:inline-block}
.xtoolbar button:hover,.xtoolbar a.xdl:hover{background:var(--bronze);color:#fff}
.xtoolbar button:focus-visible,.xtoolbar a.xdl:focus-visible{outline:2px solid var(--bronze-bright);outline-offset:2px}
"""

_EXEC_PRINT_CSS = """
html,body{-webkit-print-color-adjust:exact !important;print-color-adjust:exact !important;color-adjust:exact !important}
@media print{
  body{padding:0}
  .xtoolbar{display:none !important}
  tr,.box,.warn,.ok{break-inside:avoid;page-break-inside:avoid}
  h2,h3{break-after:avoid}
}
"""


def _resolve_header_footer(eng_name: str, classification: str,
                           overrides: dict | None = None) -> tuple[str, str, str, bool]:
    """Resolve running-header/footer text from defaults + AI-Scribe overrides.

    Returns (header, footer_left, footer_center, page_numbers). The Scribe may set
    `header_text`, `footer_left`, `footer_center`, `page_numbers` (see report_overrides);
    each falls back to its default when unset/blank. One source of truth for all three
    surfaces: the PDF templates, the on-screen fixed bars, and the @page margin boxes.
    """
    ov = overrides or {}
    header = str(ov.get("header_text") or "").strip() or f"{_BRAND} – {eng_name} Report"
    footer_left = str(ov.get("footer_left") or "").strip() or f"© 2026 {_BRAND}"
    footer_center = str(ov.get("footer_center") or "").strip() or classification
    page_numbers = ov.get("page_numbers", True)
    if not isinstance(page_numbers, bool):
        page_numbers = True
    return header, footer_left, footer_center, page_numbers


def exec_pdf_templates(eng_name: str, classification: str,
                       overrides: dict | None = None) -> tuple[str, str]:
    """Chromium print header/footer templates for the SERVER-side PDF render
    (src/osint/pdf_export.py). The engine paints these into the page-margin band, so
    they sit at the paper edge — what browser 'Save as PDF' cannot do. Mirrors the
    proven cgi/render_fixed.js templates (`pageNumber`/`totalPages` are engine-filled).
    Header/footer text honours AI-Scribe overrides via `_resolve_header_footer`.
    """
    header, foot_left, foot_center, page_numbers = _resolve_header_footer(
        eng_name, classification, overrides)
    base = ("width:100%;font-size:8px;font-family:'Segoe UI',Arial,sans-serif;"
            "box-sizing:border-box;-webkit-print-color-adjust:exact;")
    head = (f"<div style=\"{base}color:#7a6a58;padding:5mm 11mm 0;\">"
            f"<div style=\"text-align:left;\">{_esc(header)}</div></div>")
    page_cell = ('Page <span class="pageNumber"></span> / <span class="totalPages"></span>'
                 if page_numbers else "")
    foot = (f"<div style=\"{base}color:#666666;padding:0 11mm 5mm;\">"
            "<table style=\"width:100%;border-collapse:collapse;table-layout:fixed;\"><tr>"
            f"<td style=\"text-align:left;border:0;padding:0;width:33.33%;\">{_esc(foot_left)}</td>"
            f"<td style=\"text-align:center;border:0;padding:0;width:33.33%;color:#b4232a;"
            f"font-weight:700;letter-spacing:1px;\">{_esc(foot_center)}</td>"
            f"<td style=\"text-align:right;border:0;padding:0;width:33.33%;\">{page_cell}</td>"
            "</tr></table></div>")
    return head, foot


def _exec_page_css(eng_name: str, classification: str, pdf_mode: bool = False,
                   overrides: dict | None = None) -> str:
    """Running header/footer + page numbers for the print/PDF output.

    `pdf_mode=True` (server-side Chromium render) returns nothing: the PDF engine paints
    the header/footer via templates (see `exec_pdf_templates`) and owns the page margins,
    so emitting these here would double them up.

    Two mechanisms, because the browsers disagree:
      • Firefox renders header/footer/page-number via native @page MARGIN BOXES
        (@top-left / @bottom-*), which live in the page margin band right at the
        paper edge. Firefox CLIPS position:fixed to the content box, so fixed bars
        can never reach the edge there — hence the margin-box approach is primary.
        Edge distance is governed by the @page `margin` (kept small on purpose).
      • Chromium IGNORES @page margin boxes, so it falls back to the position:fixed
        .exec-runhead / .exec-runfoot bars. Those are hidden in Firefox (via
        @-moz-document) so the two mechanisms never double up.
    Header: "<brand> – <engagement> Report". Footer: © left · classification centre ·
    page number right. Hidden in the on-screen scroll view; appear only when printing.
    """
    if pdf_mode:
        return ""
    box = "font-family:'Segoe UI',Arial,sans-serif;font-size:8.5pt"
    def _q(s: str) -> str:
        # Escape for a CSS content:"…" string literal. Also CSS-escape < and > so a
        # value can never emit the literal "</style>" that would terminate the <style>
        # element and inject markup/script into the report (audit H2). \3c / \3e render
        # as < / > visually but never appear as raw "</style>" bytes in the HTML.
        return (s.replace("\\", "\\\\").replace('"', '\\"')
                 .replace("<", "\\3c ").replace(">", "\\3e "))
    hdr, foot_left, foot_center, page_numbers = _resolve_header_footer(
        eng_name, classification, overrides)
    head = _q(hdr)
    fl = _q(foot_left)
    cls = _q(foot_center)
    bottom_right = (f"@bottom-right{{content:\"Page \" counter(page);{box};"
                    "color:#666666;vertical-align:bottom}" if page_numbers else "")
    # Keep the running header/footer off the cover/title page (matches the server PDF).
    first_reset = ("@page:first{@top-left{content:none}@bottom-left{content:none}"
                   "@bottom-center{content:none}@bottom-right{content:none}}")
    return (
        ".exec-runhead,.exec-runfoot{display:none}"           # hidden on screen
        "@media print{"
        # Small page margin ⇒ the margin boxes (and body) sit close to the paper edge.
        "@page{size:A4;margin:10mm 11mm 11mm;"
        f"@top-left{{content:\"{head}\";{box};color:#7a6a58;vertical-align:top}}"
        f"@bottom-left{{content:\"{fl}\";{box};color:#666666;vertical-align:bottom}}"
        f"@bottom-center{{content:\"{cls}\";{box};color:#b4232a;font-weight:700;letter-spacing:1px;vertical-align:bottom}}"
        f"{bottom_right}"
        "}"
        f"{first_reset}"
        # Chromium fallback only (Firefox hides these just below). Safe positive offsets.
        f".exec-runhead,.exec-runfoot{{display:flex;position:fixed;left:11mm;right:11mm;{box}}}"
        ".exec-runhead{top:6mm;color:#7a6a58}"
        ".exec-runfoot{bottom:6mm;color:#666666;align-items:center}"
        ".exec-runfoot .cls{font-weight:700;letter-spacing:1px;color:#b4232a;margin:0 auto}"
        "}"
        # Firefox honours the margin boxes above → suppress the duplicate fixed bars.
        "@-moz-document url-prefix(){@media print{.exec-runhead,.exec-runfoot{display:none!important}}}"
    )


def _exec_summary(a: dict, dom: str, breach_flat: list[dict],
                  dork_high: list[dict] | None = None,
                  login_portals: int = 0, has_surus: bool = False,
                  promoted_sev: dict | None = None) -> tuple[list[str], list[tuple], str]:
    """Synthesise the Executive Summary from the aggregated data: overview paragraphs,
    headline-finding bullets (priority-ordered), and a bottom-line recommendation.

    `dork_high` = high/critical document/other dork findings; `login_portals` = count of
    discovered login/admin portals. `has_surus` flips the overview to active+passive when an
    overt Surus scan ran; `promoted_sev` = severity counts of the promoted findings, so the
    summary's headline reflects real criticals (not just Nuclei) and never claims "no
    high-severity exposures" while the Findings section shows some."""
    dork_high = dork_high or []
    promoted_sev = promoted_sev or {}
    surface = []
    if a["subs"]:
        surface.append(f"{len(a['subs'])} host(s)")
    if a["ports"]:
        surface.append(f"{len(a['ports'])} open port(s)")
    if a["web"]:
        surface.append(f"{len(a['web'])} web service(s)")
    if a["emails"]:
        surface.append(f"{len(a['emails'])} email address(es)")
    if a["people"]:
        surface.append(f"{len(a['people'])} named individual(s)")
    if has_surus:
        overview = (f"This report maps the external attack surface of {dom}. Passive collection draws "
                    "on third-party sources — Certificate Transparency, public DNS, internet-wide scan "
                    "archives, the search-engine index, and public breach datasets — and the Surus / "
                    "Offensive Scan additionally performed overt, direct testing of in-scope targets. ")
    else:
        overview = (f"This report maps the externally observable attack surface of {dom} using only "
                    "passive, third-party sources — Certificate Transparency, public DNS, internet-wide "
                    "scan archives, the search-engine index, and public breach datasets. No target system "
                    "was connected to, authenticated to, scanned directly, or exploited. ")
    if surface:
        overview += "Across these sources, " + _BRAND + " observed " + ", ".join(surface) + "."
    paras = [overview,
             "Findings are ordered most-directly-actionable first. The items below are the headline "
             "exposures an external attacker would prioritise; full detail follows in the numbered sections."]

    bullets: list[tuple] = []
    # Promoted high/critical findings (funnel + Surus + OSINT) lead the headlines — they are
    # the confirmed, ranked exposures this report is built around. Counting them here is what
    # stops the summary claiming "no high-severity exposures" while the Findings section shows
    # criticals (e.g. a Surus-only engagement, where a["nuclei"] is empty).
    _pc, _ph = int(promoted_sev.get("critical", 0)), int(promoted_sev.get("high", 0))
    if _pc or _ph:
        _tag = ", ".join(x for x in (f"{_pc} critical" if _pc else "",
                                     f"{_ph} high" if _ph else "") if x)
        bullets.append((f"{_pc + _ph} high-severity finding(s) confirmed ({_tag}).",
                        "Directly-actionable exposures promoted into this report — see the Findings "
                        "section for the ranked list, with per-item detail in the full report."))
    # Verified high/critical dork findings lead the headlines — they are confirmed,
    # directly-actionable exposures (e.g. live secrets in an exposed file).
    if dork_high:
        crit_n = sum(1 for it in dork_high if str(it.get("severity", "")).lower() == "critical")
        sev_tag = f" ({crit_n} critical)" if crit_n else ""
        top = dork_high[0].get("what_it_is", "") or "a high-value exposure"
        bullets.append((
            f"{len(dork_high)} high/critical exposure(s) surfaced via Google dorking{sev_tag}.",
            f"Directly actionable exposures — e.g. \"{top}\". See the Documents / Other "
            "Exposures sections, grouped by severity."))
    if login_portals:
        bullets.append((
            f"{login_portals} login / admin portal(s) are publicly discoverable.",
            "Internet-facing authentication endpoints — a surface for password-spray, "
            "credential-stuffing, and default-credential checks. See the Login Portals section."))
    plain = sum(1 for r in breach_flat if r["pw"])
    if plain:
        bullets.append(("Plaintext credentials are publicly exposed.",
                        f"{plain} credential(s) tied to the organisation appear in public breach datasets "
                        "with a recovered plaintext password — directly usable for credential-stuffing or "
                        "password-spray against any single-factor portal."))
    elif breach_flat:
        bullets.append(("Breach credential records are exposed.",
                        f"{len(breach_flat)} record(s) tied to organisation identities are public — an "
                        "offline-cracking and password-spray starting point."))
    zone = a.get("zone") or {}
    if zone.get("vulnerable"):
        bullets.append(("A nameserver allows full DNS zone transfer (AXFR).",
                        "The entire DNS zone can be dumped by anyone, exposing internal hostnames and the "
                        "full network map."))
    mx_la = [r for r in a["lookalikes"] if r.get("mx")]
    if mx_la:
        bullets.append((f"{len(mx_la)} mail-capable lookalike domain(s) are registered.",
                        "Typosquat/lookalike domains with live MX records are phishing-ready — capable of "
                        "sending mail that appears to originate from the organisation."))
    crit = [f for f in a["nuclei"] if str(f.get("severity")).lower() in ("critical", "high")]
    if crit:
        bullets.append((f"{len(crit)} high/critical vulnerability signal(s) on exposed services.",
                        "Nuclei flagged high-severity issues on internet-facing hosts — see the Vulnerability "
                        "Signals section."))
    if a["emails"] and a.get("email_format"):
        _fmt = a["email_format"]
        _addr = _fmt if "@" in _fmt else f"{_fmt}@{dom}"
        bullets.append(("The corporate email naming convention is derivable.",
                        f"Address format resolves to {_addr} — combined with named staff this lets "
                        "an attacker generate valid targets for phishing or spray at scale."))
    elif a["people"]:
        bullets.append((f"{len(a['people'])} named individual(s) are publicly attributable to the organisation.",
                        "Executives, network POCs and staff drawn from public sources form a ready "
                        "social-engineering target list."))
    if a["wayback"]["sensitive"]:
        bullets.append((f"{len(a['wayback']['sensitive'])} sensitive path(s) are in the public web archive.",
                        "Historically indexed sensitive URLs remain retrievable from the Wayback Machine."))
    if not bullets:
        bullets.append(("No high-severity external exposures were identified in passive collection.",
                        "The observable footprint is limited to routine infrastructure metadata; see the "
                        "following sections for the full inventory."))

    actions = []
    if _pc or _ph:
        actions.append("remediate the confirmed high/critical findings first (see the Findings section)")
    if dork_high:
        actions.append("triage and remediate the high/critical exposures found via dorking "
                       "(rotate any exposed secrets, remove the exposed resources)")
    if login_portals:
        actions.append("harden the exposed login/admin portals (MFA, rate-limiting, no default creds)")
    if plain or breach_flat:
        actions.append("force-reset and enforce MFA on every account appearing in breach data")
    if zone.get("vulnerable"):
        actions.append("restrict AXFR to authorised secondaries only")
    if mx_la:
        actions.append("monitor and pursue takedown of the mail-capable lookalike domains")
    if crit:
        actions.append("remediate the high/critical service findings")
    if a["emails"]:
        actions.append("brief staff that the harvested addresses are active phishing targets")
    bottom = ("Priorities, in order: " + "; ".join(actions) + ".") if actions else \
        ("Maintain current external hygiene and re-run this collection periodically to catch new exposure "
         "as the footprint changes.")
    return paras, bullets, bottom


def _exec_tools_used(a: dict) -> list[tuple]:
    """Tools/Methodology rows derived from which collection buckets returned data."""
    rows: list[tuple] = []

    def add(cond, tool, provides, used):
        if cond:
            rows.append((tool, provides, used))

    add(a["subs"], "Certificate Transparency · subfinder · theHarvester",
        "Subdomains & hosts from public CT logs and passive DNS",
        "Built the external host inventory without querying target infrastructure directly")
    add(a["dns"] or a["mail"], "Public DNS / DoH",
        "A / MX / NS / TXT / SPF / DMARC records",
        "Mapped mail and name-server infrastructure and authentication posture")
    add(a["asn"] or a.get("rdap"), "BGP (Team Cymru) · RDAP",
        "ASN ownership, netblocks and domain registration",
        "Attributed IPs to owning organisations and captured registration data")
    add(a["ports"] or a["web"], "Passive scan archives · HTTP probe",
        "Exposed services, banners, page titles & technology",
        "Identified internet-facing services and their software")
    add(a["nuclei"], "Nuclei",
        "Templated vulnerability & misconfiguration signals",
        "Flagged high-severity issues on exposed hosts")
    add(a["people"], "SEC EDGAR · ARIN · LinkedIn (Bing) · Hunter.io",
        "Named executives, network POCs and staff",
        "Compiled the social-engineering target list and email naming convention")
    add(a["breach_creds"], "Dehashed · Have I Been Pwned",
        "Public breach credential records",
        "Correlated discovered identities against breach datasets")
    add(a["lookalikes"], "dnstwist",
        "Registered typosquat / lookalike domains + their DNS",
        "Assessed phishing-infrastructure risk (mail-capable lookalikes)")
    add(a["wayback"]["urls"], "Wayback Machine",
        "Historically indexed URLs",
        "Recovered archived sensitive paths")
    return rows


def _collect_dork_items(dork_findings: list[dict], verified_findings: list[dict],
                        edits: dict | None = None) -> list[dict]:
    """Merge raw dork hits + Claude-Code-verified findings into one classified set,
    deduped by URL (verified wins — it has severity/evidence). Each item:
    {link, title, category, severity, evidence, recommend, note}.

    `edits` (report-editor `finding_edits`, keyed by finding link) optionally hides a
    finding, overrides its severity, or rewords its title — applied at render only."""
    items: dict[str, dict] = {}
    # Raw run hits first (lower priority).
    for f in dork_findings:
        try:
            data = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            data = {}
        for d in (data.get("runs") or []):
            for r in (d.get("results") or []):
                link = r.get("link")
                if not link:
                    continue
                title = r.get("title", "") or link
                items[_norm_url(link)] = {
                    "link": link, "title": title,
                    "category": normalize_category(r.get("category"), title, link),
                    "severity": normalize_severity(r.get("severity")),
                    "evidence": "", "recommend": "", "note": r.get("reason", "") or "",
                }
    # Verified findings override (richer).
    for f in verified_findings:
        try:
            data = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            data = {}
        for it in (data.get("findings") or []):
            link = it.get("link")
            if not link:
                continue
            title = it.get("what_it_is", "") or it.get("title", "") or link
            items[_norm_url(link)] = {
                "link": link, "title": title,
                "category": normalize_category(it.get("category"), title, link),
                "severity": normalize_severity(it.get("severity")),
                "evidence": it.get("evidence", ""), "recommend": it.get("recommend", ""),
                "note": "",
            }
    # Apply analyst finding_edits (hide / re-severity / reword), keyed by link.
    if edits:
        norm_edits = {_norm_url(k): v for k, v in edits.items() if isinstance(v, dict)}
        for key in list(items.keys()):
            ed = norm_edits.get(key)
            if not ed:
                continue
            if ed.get("hidden"):
                items.pop(key)
                continue
            if ed.get("severity"):
                items[key]["severity"] = normalize_severity(ed["severity"])
            if ed.get("text"):
                items[key]["title"] = str(ed["text"])
    return list(items.values())


def _sev_grouped_tables(items: list[dict]) -> str:
    """Render items as one captioned table per severity level present (critical first)."""
    parts: list[str] = []
    for sev in ("critical", "high", "medium", "low", "info"):
        grp = [i for i in items if i["severity"] == sev]
        if not grp:
            continue
        rows = "".join(
            f"<tr><td>{_esc(i['title'])}</td>"
            f"<td><a href='{_safe_href(i['link'])}'>{_esc(i['link'])}</a></td>"
            f"<td>{_esc(i['evidence'] or i['note'] or '—')}</td>"
            f"<td>{_esc(i['recommend'] or '—')}</td></tr>"
            for i in grp)
        parts.append(_xtbl_cap(f"{sev.upper()} ({len(grp)})",
                               ["Finding", "URL", "Evidence / Notes", "Recommendation"], rows))
    return "".join(parts)


def _exec_categorized_sections(dork_findings: list[dict],
                               verified_findings: list[dict],
                               edits: dict | None = None) -> list[tuple[str, str]]:
    """Build the categorized exec sections: Login Portals (flat), Documents (by
    severity), Other Exposures (by severity). The specific dork query is omitted."""
    items = _collect_dork_items(dork_findings, verified_findings, edits)
    out: list[tuple[str, str]] = []
    logins = [i for i in items if i["category"] == "login_portal"]
    docs = [i for i in items if i["category"] == "document"]
    other = [i for i in items if i["category"] == "other"]
    if logins:
        rows = "".join(
            f"<tr><td>{_esc(i['title'])}</td><td><a href='{_safe_href(i['link'])}'>{_esc(i['link'])}</a></td></tr>"
            for i in sorted(logins, key=lambda i: (i["title"] or "").lower()))
        out.append(("Login Portals",
                    _xtbl_cap(f"Login / Admin Portals ({len(logins)})", ["Portal", "URL"], rows)))
    if docs:
        out.append(("Documents", _sev_grouped_tables(docs)))
    if other:
        out.append(("Other Exposures", _sev_grouped_tables(other)))
    return out


def _exec_manual_dork_section(manual_findings: list[dict]) -> str:
    """Exec-styled section for operator-logged dork findings (file/dork/link/severity)."""
    from src.api.routes.report_full import _manual_dork_entries  # shared with the full report builder
    entries = _manual_dork_entries(manual_findings)
    if not entries:
        return ""
    rows = "".join(
        f"<tr><td style='text-transform:uppercase'>{_esc(e['severity'] or '—')}</td>"
        f"<td>{_esc(e['file'] or '—')}</td>"
        f"<td><code>{_esc(e['dork'] or '—')}</code></td>"
        f"<td><a href='{_safe_href(e['link'])}'>{_esc(e['link'] or '—')}</a></td></tr>"
        for e in entries)
    note = ("<div class='box'><b>Operator-logged.</b> Files/resources found during manual dorking "
            "and recorded by the analyst, with the dork used and an assigned severity.</div>")
    return note + _xtbl_cap(f"Manually-Logged Dork Findings ({len(entries)})",
                            ["Severity", "File / Finding", "Dork Used", "Link"], rows)


def _manual_dork_high(manual_findings: list[dict]) -> list[dict]:
    """High/critical operator-logged entries, shaped like the dork-summary items."""
    from src.api.routes.report_full import _manual_dork_entries  # shared with the full report builder
    return [{"severity": e["severity"], "what_it_is": e["file"] or e["link"], "link": e["link"]}
            for e in _manual_dork_entries(manual_findings)
            if e["severity"] in ("critical", "high")]


def _section_note_html(note: str) -> str:
    """Render an analyst note (from `section_notes`) as a callout box appended to a
    section. Blank notes render nothing."""
    note = (note or "").strip()
    if not note:
        return ""
    paras = "".join(f"<p>{_esc(p.strip())}</p>" for p in note.split("\n\n") if p.strip())
    return f"<div class='box'><b>Analyst note.</b> {paras}</div>"


def _render_added_findings(items: list[dict]) -> str:
    """Render findings from `added_findings` as a normal report section — no
    analyst-added labelling, so the deliverable reads as one cohesive report.
    Returns '' if nothing renders."""
    rows = []
    for it in items:
        if not isinstance(it, dict):
            continue
        sev = _esc(str(it.get("severity") or "—"))
        cat = _esc(str(it.get("category") or "—"))
        what = _esc(str(it.get("what_it_is") or ""))
        link = str(it.get("link") or "")
        link_html = f"<a href='{_safe_href(link)}'>{_esc(link)}</a>" if link else "—"
        ev = _esc(str(it.get("evidence") or "—"))
        rec = _esc(str(it.get("recommend") or "—"))
        rows.append(
            f"<tr><td style='text-transform:uppercase'>{sev}</td><td>{cat}</td>"
            f"<td>{what}</td><td>{link_html}</td><td>{ev}</td><td>{rec}</td></tr>")
    if not rows:
        return ""
    return _xtbl_cap("Additional Findings",
                     ["Severity", "Category", "Finding", "Link", "Evidence", "Recommendation"],
                     "".join(rows))


def _apply_table_edits(headers: list[str], rows_html: str, te: dict) -> tuple[list[str], str]:
    """Apply structural `table_edits` to one caption table: remove/add columns and
    remove/add rows. `rows_html` is the joined <tr>…</tr> body; its cells are parsed by
    regex (the report has no nested <td>). Edited cells lose per-cell styling, which is
    an acceptable trade-off for analyst-restructured tables. Returns (headers, body)."""
    rows: list[list[str]] = []
    for tr in re.findall(r"<tr\b[^>]*>(.*?)</tr>", rows_html, re.DOTALL):
        rows.append(re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", tr, re.DOTALL))
    hdrs = list(headers)

    remove = [str(h) for h in (te.get("remove_columns") or [])]
    if remove:
        keep = [i for i, h in enumerate(hdrs) if h not in remove]
        hdrs = [hdrs[i] for i in keep]
        rows = [[c[i] for i in keep if i < len(c)] for c in rows]

    for col in (te.get("add_columns") or []):
        if not isinstance(col, dict) or not col.get("header"):
            continue
        hdrs.append(str(col["header"]))
        val = _esc(str(col.get("value", "")))
        for c in rows:
            c.append(val)

    drop = {int(i) for i in (te.get("remove_rows") or []) if str(i).lstrip("-").isdigit()}
    if drop:
        rows = [c for n, c in enumerate(rows, 1) if n not in drop]

    width = len(hdrs)
    for r in (te.get("add_rows") or []):
        if not isinstance(r, list):
            continue
        cells = [_esc(str(x)) for x in r][:width]
        cells += [""] * (width - len(cells))
        rows.append(cells)

    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>" for cells in rows)
    return hdrs, body


def _build_exec_report_html(eng: dict, runs: list[dict], findings: list[dict],
                            theme: dict | None = None, want_print: bool = False,
                            classification: str = "Confidential",
                            prepared_for: str = "", report_title: str = "",
                            overrides: dict | None = None, pdf_mode: bool = False,
                            include: set[str] | None = None, redact: bool = True) -> str:
    """Executive deliverable: paginated, client-facing OSINT report (bronze theme).

    `overrides` carries non-destructive, report-scoped edits from the AI report editor
    (see src/osint/report_overrides.py). They are applied at render time only and never
    touch the underlying findings data."""
    # Lazy import of report-wide helpers that live in osint.py (also used by the full
    # report builder) — deferred to call time to avoid a circular import.
    from src.api.routes.report_full import (_aggregate_findings, _report_root_css,
                                            _REPORT_THEME_CSS, _identify_hash, _surus_findings,
                                            _finding_cve_meta, _cve_rating_chip,
                                            _REDACT_BANNER_MARK)
    ov = overrides or {}
    # Table edits: route every caption-table through an override-aware wrapper so
    # `column_labels` (rename) and `table_edits` (add/remove columns & rows) apply
    # without touching `_xtbl_cap`.
    _col_labels = ov.get("column_labels") or {}
    _table_edits = ov.get("table_edits") or {}

    def xtbl(cap: str, headers: list[str], rows: str) -> str:
        headers = [(_col_labels.get(cap) or {}).get(h, h) for h in headers]
        te = _table_edits.get(cap)
        if te:
            headers, rows = _apply_table_edits(headers, rows, te)
        return _xtbl_cap(cap, headers, rows)

    def _cve_inline(f: dict) -> str:
        """CVE id + CVSS/severity rating badge for a promoted finding, shown beneath its name
        in the Findings rollup. '' when the finding isn't a CVE (graceful fallback)."""
        cid, cvss, band = _finding_cve_meta(f)
        if not cid:
            return ""
        chip = _cve_rating_chip(cvss, band)
        return (f"<div style='margin-top:3px;font-family:var(--mono);font-size:10px;color:var(--muted)'>"
                f"{_esc(cid)}{(' ' + chip) if chip else ''}</div>")

    a = _aggregate_findings(runs)
    # Whether an overt Surus (direct) scan ran — decided once, up front, so the scope note,
    # the Surus section, and the limitations appendix all tell the same story.
    _surus = _surus_findings(eng.get("id", ""))
    has_surus = bool(_surus)
    verified_findings = [f for f in findings if f.get("source") == "dork_verified"]
    dork_findings = [f for f in findings if f.get("source") in ("dork", "dorks")]
    manual_dork_findings = [f for f in findings if f.get("source") == "dork_manual"]
    # Merge opt-in breach_creds (from scans) with any persisted breach findings' emails.
    breach_flat, b_srcs, b_modes, b_seen = flatten_breach_creds(a.get("breach_creds") or [])

    try:
        sj = json.loads(eng.get("scope_json") or "{}")
    except (ValueError, TypeError):
        sj = {}
    domains = sj.get("domains") or []
    apex = (domains[0] if domains else (runs[0].get("target") if runs else "") or "target").strip()
    eng_name = eng.get("name", "Engagement")
    eng_type = (sj.get("engagement_type") or "passive osint").replace("_", " ")
    scope_txt = ", ".join(domains) or apex
    date = _now()[:10]
    report_title = (ov.get("title") or "").strip() or report_title or "Passive OSINT Report"
    prep_line = f"<div>Prepared for: {_esc(prepared_for)}</div>" if prepared_for else ""

    css = (_report_root_css(theme) + _REPORT_THEME_CSS + _EXEC_CSS + _EXEC_PRINT_CSS
           + _exec_page_css(eng_name, classification, pdf_mode, ov))
    h: list[str] = [report_head_open(f"{_BRAND} – {_esc(eng_name)} Report", css)]
    _run_hdr, _run_fl, _run_fc, _run_pgnum = _resolve_header_footer(eng_name, classification, ov)
    if not pdf_mode:
        # On-screen / browser-print chrome only. In pdf_mode the Chromium engine paints
        # the running header/footer from templates, so these would just double up.
        # Running header/footer — repeat on every printed page (Chrome + Firefox); print-only.
        h.append(f"<div class='exec-runhead'>{_esc(_run_hdr)}</div>")
        h.append(f"<div class='exec-runfoot'><span>{_esc(_run_fl)}</span>"
                 f"<span class='cls'>{_esc(_run_fc)}</span></div>")
        # "Download PDF" → a NATIVE download link (no JS, no popup) to this same report
        # with format=pdf (server-rendered via headless Chromium). Built server-side so a
        # real user click downloads it directly — works identically in a tab or the
        # editor's preview iframe. Carries the current theme/classification through.
        _pdf_params = {"style": "exec", "format": "pdf", "classification": classification}
        if prepared_for:
            _pdf_params["prepared_for"] = prepared_for
        if report_title:
            _pdf_params["title"] = report_title
        # Carry the section selection so the server-side PDF renders the SAME chosen subset the
        # on-screen report shows — without this the "Download PDF" link rebuilt the whole report.
        if include is not None:
            _pdf_params["sections"] = ",".join(sorted(include))
        if isinstance(theme, dict):
            _pdf_params.update({k: str(v) for k, v in theme.items() if v is not None})
        _pdf_href = f"/api/osint/report/{eng.get('id', '')}?{urlencode(_pdf_params)}"
        h.append(f"<div class='xtoolbar'><a class='xdl' href='{_esc(_pdf_href)}' "
                 "download><span aria-hidden='true'>⬇</span> Download PDF</a></div>")
        h.append(f"<div class='xscreenhead'>{_BRAND} – {_esc(eng_name)} Report</div>")
    h.append("<div class='xwrap'>")

    # ── Title page ──
    h.append(
        "<section id='titlepage' class='frontmatter'>"
        f"<div class='tp-kicker'>{_BRAND} — Offensive-Security Reconnaissance</div>"
        f"<h1 class='tp-title'>{_esc(report_title)}</h1>"
        "<div class='tp-sub'>Executive briefing · Observed data · External attack-surface reconnaissance</div>"
        "<div class='tp-rule'></div>"
        "<div class='tp-meta'>"
        f"<div>{_esc(date)}</div>"
        f"<div>Engagement: {_esc(eng_name)} — {_esc(eng_type)}</div>"
        f"{prep_line}"
        "</div>"
        f"<div class='tp-class'>{_esc(classification)}</div>"
        "</section>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final
    # secrets sweep at the end of the function, once the mask counts are known.
    h.append(_REDACT_BANNER_MARK)

    # ── Build numbered content sections (skip empty) ──
    sections: list[tuple[str, str]] = []  # (title, inner_html)

    # 1. Executive Summary
    _finding_edits = ov.get("finding_edits") or {}
    dork_items = _collect_dork_items(dork_findings, verified_findings, _finding_edits)
    dork_high = [{"severity": i["severity"], "what_it_is": i["title"], "link": i["link"]}
                 for i in dork_items
                 if i["category"] in ("document", "other") and i["severity"] in ("critical", "high")]
    dork_high += _manual_dork_high(manual_dork_findings)
    dork_high.sort(key=lambda it: 0 if str(it.get("severity", "")).lower() == "critical" else 1)
    login_n = sum(1 for i in dork_items if i["category"] == "login_portal")
    # Promoted-findings severity feeds the summary (so it reflects real criticals, not just
    # Nuclei) — loaded here, ahead of the summary; the rollup section below reuses it.
    try:
        from src import findings_store
        _promoted = findings_store.list_findings(eng.get("id", ""), promoted_only=True)
    except Exception:
        _promoted = []
    _promoted_sev = findings_store.severity_rollup(_promoted)["counts"] if _promoted else {}
    paras, bullets, bottom = _exec_summary(a, apex, breach_flat, dork_high, login_n,
                                           has_surus=has_surus, promoted_sev=_promoted_sev)
    _sum_replace = (ov.get("summary_replace") or "").strip()
    if _sum_replace:
        # Analyst-rewritten summary fully replaces the auto-generated prose + bullets.
        es = "".join(f"<p>{_esc(p.strip())}</p>" for p in _sum_replace.split("\n\n") if p.strip())
    else:
        es = "".join(f"<p>{_esc(p)}</p>" for p in paras)
        es += "<ul>" + "".join(f"<li><b>{_esc(t)}</b> {_esc(d)}</li>" for t, d in bullets) + "</ul>"
        es += f"<p><b>Bottom line.</b> {_esc(bottom)}</p>"
    _sum_extra = (ov.get("summary_extra") or "").strip()
    if _sum_extra:
        es += "".join(f"<p>{_esc(p.strip())}</p>" for p in _sum_extra.split("\n\n") if p.strip())
    sections.append(("Executive Summary", es))

    # 1b. Findings rollup (the findings-bridge) — operator-PROMOTED findings from every source
    # (active-funnel nuclei/CVE/exposure/attack-surface + OSINT), exec view: a severity
    # distribution + posture band + the top items. Per-finding detail lives in the Full report.
    # (_promoted was already loaded above to feed the Executive Summary.)
    if _promoted:
        _sevc = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)",
                 "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)"}
        roll = findings_store.severity_rollup(_promoted)
        c = roll["counts"]
        strip = "<div style='display:flex;gap:10px;margin:6px 0 12px'>" + "".join(
            "<div style='flex:1;text-align:center;padding:8px;border:1px solid var(--border);border-radius:6px'>"
            f"<div style='font-size:22px;font-weight:700;color:{_sevc[b]}'>{c[b]}</div>"
            f"<div style='font-size:10px;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-muted)'>{b}</div></div>"
            for b in ("critical", "high", "medium", "low")) + "</div>"
        band = (roll["worst"] or "info").title()
        posture = (f"<p><b>Overall posture: {_esc(band)}.</b> {len(_promoted)} finding(s) promoted "
                   "to this report, drawn from the active reconnaissance and OSINT below.</p>")
        rows = "".join(
            f"<tr><td style='width:12%;color:{_sevc.get((f.get('severity') or '').lower(), 'inherit')}'>"
            f"{_esc((f.get('severity') or '').title())}</td>"
            f"<td>{_esc(f.get('title', ''))}{_cve_inline(f)}</td>"
            f"<td style='width:26%'>{_esc(f.get('asset', ''))}</td></tr>"
            for f in _promoted[:25])
        tbl = xtbl("Promoted Findings", ["Severity", "Finding", "Asset"], rows)
        sections.append(("Findings", posture + strip + tbl))

    # 1c. Active Reconnaissance — a compact summary of the staged active-recon funnel: coverage
    # stats, active-finding severity, and the top-priority hosts. The full host inventory (ports,
    # screenshots, fingerprint chips) lives in the Full report, not here.
    try:
        from src.osint.active_funnel.store import load_funnel as _load_funnel
        from src.osint.active_funnel.model import Stage as _Stage, STAGE_ORDER as _ORDER
        _funnel = _load_funnel(eng.get("id", ""))
    except Exception:
        _funnel = None
    if _funnel is not None and _funnel.nodes:
        _fnodes = list(_funnel.nodes.values())
        _surface = len(_fnodes)
        _liv = _ORDER.index(_Stage.LIVENESS)
        _alive = sum(1 for n in _fnodes if _ORDER.index(n.stage) >= _liv)   # ever passed liveness
        _selected = _funnel.counts().get("select", 0)

        def _fcount(n) -> int:
            nu = n.data.get("nuclei") or {}
            return int(nu.get("count") or 0) + len(n.data.get("paths") or []) + len(n.data.get("fuzz") or [])
        _findings = sum(_fcount(n) for n in _funnel.alive_nodes())

        astrip = "<div style='display:flex;gap:10px;margin:6px 0 12px'>" + "".join(
            "<div style='flex:1;text-align:center;padding:8px;border:1px solid var(--border);border-radius:6px'>"
            f"<div style='font-size:22px;font-weight:700'>{v}</div>"
            f"<div style='font-size:10px;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-muted)'>{lab}</div></div>"
            for v, lab in ((_surface, "Surface"), (_alive, "Alive"),
                           (_selected, "Selected"), (_findings, "Findings"))) + "</div>"
        method = ("<p>Active reconnaissance ran a staged funnel over the discovered surface "
                  "(passive seed → liveness → fingerprint → ports → deep), narrowing hosts "
                  "at each stage so the loud stages only engaged selected, high-value targets.</p>")
        abody = astrip + method

        _active_prom = [f for f in _promoted if (f.get("source") or "").startswith("funnel")]
        if _active_prom:
            from src import findings_store as _fs
            _sc = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)",
                   "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)"}
            _ac = _fs.severity_rollup(_active_prom)["counts"]
            abody += "<div style='display:flex;gap:10px;margin:4px 0 12px'>" + "".join(
                "<div style='flex:1;text-align:center;padding:8px;border:1px solid var(--border);border-radius:6px'>"
                f"<div style='font-size:22px;font-weight:700;color:{_sc[b]}'>{_ac[b]}</div>"
                f"<div style='font-size:10px;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-muted)'>{b}</div></div>"
                for b in ("critical", "high", "medium", "low")) + "</div>"

        def _label(n) -> str:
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

        _ranked = sorted(
            _funnel.alive_nodes(),
            key=lambda n: n.data.get("score") if isinstance(n.data.get("score"), (int, float)) else -1,
            reverse=True)[:5]
        if _ranked:
            hrows = "".join(
                f"<tr><td>{_esc(n.value)}</td>"
                f"<td>{int(n.data['score']) if isinstance(n.data.get('score'), (int, float)) else '—'}</td>"
                f"<td>{_esc(_label(n) or '—')}</td></tr>"
                for n in _ranked)
            abody += xtbl("Top-Priority Hosts", ["Host", "Priority", "Label"], hrows)
        sections.append(("Active Reconnaissance", abody))

    # 2. Scope, Tools & Methodology
    _eng_type_note = (eng_type if has_surus
                      else f"{eng_type} (no direct connection to target infrastructure)")
    scope_rows = [("Classification", classification),
                  ("Engagement type", _eng_type_note),
                  ("Primary scope", scope_txt),
                  ("Date", date)]
    inner = xtbl("Scope", ["Field", "Detail"],
                      "".join(f"<tr><td style='width:24%'>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in scope_rows))
    if has_surus:
        inner += ("<div class='ok'><b>Evidence standard.</b> OSINT data is drawn from named "
                  "third-party sources; the Surus / Offensive Scan section additionally reflects "
                  "overt, direct scanning of in-scope targets. No target system was authenticated "
                  "to or exploited. Sensitive items (e.g. breach records) are included only because "
                  "they are already public; listing them here does not increase exposure.</div>")
    else:
        inner += ("<div class='ok'><b>Evidence standard.</b> All data is drawn from named third-party "
                  "sources. No target system was connected to, logged into, scanned directly, or exploited. "
                  "Sensitive items (e.g. breach records) are included only because they are already public; "
                  "listing them here does not increase exposure.</div>")
    tools = _exec_tools_used(a)
    if tools:
        inner += xtbl("Tools and Sources", ["Tool / Source", "What it Provides", "How It Was Used"],
                           "".join(f"<tr><td><b>{_esc(t)}</b></td><td>{_esc(p)}</td><td>{_esc(u)}</td></tr>"
                                   for t, p, u in sorted(tools)))
    sections.append(("Scope, Tools and Methodology", inner))

    # 3. Observed Credential Exposure
    if breach_flat:
        note = ("<div class='warn'><b>Sensitive.</b> These records exist in public breach datasets; "
                "no password was tested against any live system. Treat every listed account as compromised "
                "until reset.</div>")
        def _m(v: str) -> str:
            # Mask the RAW plaintext password / hash before escaping — arbitrary strings no
            # pattern can catch. _identify_hash still keys off the raw hash for its type.
            return secrets_scan.mask_value(v) if (redact and v) else v
        rows = "".join(
            f"<tr><td><span class='em'>{_esc(r['email'])}</span></td>"
            f"<td class='pw'>{_esc(_m(r['pw'])) or '—'}</td>"
            f"<td><span class='hash'>{_esc(_m(r['hash'])) or '—'}</span></td>"
            f"<td>{_esc(_identify_hash(r['hash'])) if r['hash'] else '—'}</td>"
            f"<td>{_esc(r['src']) or '—'}</td><td>{_esc(r['year']) or '—'}</td></tr>"
            for r in sorted(breach_flat, key=lambda r: (r.get("email") or "").lower()))
        plain = sum(1 for r in breach_flat if r["pw"])
        cap = (f"Public Breach Records — {len(b_seen)} identit(y/ies) checked via "
               f"{', '.join(b_srcs) or 'breach lookup'} ({'/'.join(b_modes) or 'exact'} match)")
        body = note + xtbl(cap, ["Account", "Password", "Hash", "Type", "Source / Breach", "Year"], rows)
        body += (f"<p class='meta'>{len(breach_flat)} record(s); {plain} with a recovered plaintext password.</p>")
        sections.append(("Observed Credential Exposure", body))

    # Categorized dork findings — Login Portals (flat), Documents & Other (by severity).
    # Merges raw run hits + Claude-Code-verified findings; the dork query is omitted.
    for _t, _inner in _exec_categorized_sections(dork_findings, verified_findings, _finding_edits):
        sections.append((_t, _inner))

    # Operator-logged dork findings — also high priority (analyst-confirmed)
    _msec = _exec_manual_dork_section(manual_dork_findings)
    if _msec:
        sections.append(("Manually-Logged Dork Findings", _msec))

    # 4. Observed Network Identity — full DNS records categorized by type
    # Two-pass: word bank first, then LLM for any unknowns.
    from src.api.routes.report_common import annotate_txt, annotate_txt_llm
    net_parts = []
    if a["dns"]:
        _TYPE_ORDER = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV"]
        _TYPE_LABELS = {"A": "A (IPv4)", "AAAA": "AAAA (IPv6)", "CNAME": "CNAME (Alias)",
                        "MX": "MX (Mail)", "NS": "NS (Nameservers)", "SOA": "SOA (Authority)",
                        "TXT": "TXT (Text)", "CAA": "CAA (Certificate Authority)", "SRV": "SRV (Service)"}

        # Pass 1: word-bank annotations + collect unknowns for LLM.
        all_txt: dict[str, str] = {}
        for _tgt, recs in a["dns"].items():
            for v in (recs.get("TXT") or []):
                val = str(v).split("  ·")[0].strip()
                if val not in all_txt:
                    all_txt[val] = annotate_txt(val)
        unknowns = [v for v, ann in all_txt.items() if not ann]
        if unknowns:
            all_txt.update(annotate_txt_llm(unknowns))

        # Pass 2: render grouped by type.
        for tgt, recs in a["dns"].items():
            sorted_types = sorted(recs.keys(), key=lambda t: (_TYPE_ORDER.index(t) if t in _TYPE_ORDER else 99, t))
            for rt in sorted_types:
                vals = recs.get(rt) or []
                if not vals:
                    continue
                label = _TYPE_LABELS.get(rt, rt)
                is_txt = (rt == "TXT")
                if is_txt:
                    # TXT records read better as a plain labelled list than a two-column table
                    # (the annotation column looked sparse/random). Value + inline annotation.
                    lines = ""
                    for v in vals:
                        value = str(v).split("  ·")[0].strip()
                        ann = all_txt.get(value, "")
                        ann_html = (f" <span style='color:var(--yellow)'>— {_esc(ann)}</span>"
                                    if ann else "")
                        lines += f"<div style='margin:3px 0'><code>{_esc(value)}</code>{ann_html}</div>"
                    net_parts.append(f"<h4>{_esc(label)} — {_esc(tgt)}</h4>{lines}")
                else:
                    coded = " ".join(f"<code>{_esc(str(v).split('  ·')[0].strip())}</code>" for v in vals)
                    net_parts.append(f"<h4>{_esc(label)} — {_esc(tgt)}</h4>{coded}")
    for m in (a["mail"] or []):
        if m.get("spf"):
            net_parts.append(f"<h4>SPF — {_esc(m.get('domain', ''))}</h4><code>{_esc(m['spf'])}</code>")
        if m.get("dmarc_policy"):
            net_parts.append(f"<h4>DMARC — {_esc(m.get('domain', ''))}</h4><code>p={_esc(m['dmarc_policy'])}</code>")
    if a["asn"]:
        arows = "".join(f"<tr><td>{_esc(x.get('ip', ''))}</td><td>{_esc(str(x.get('raw', ''))[:200])}</td></tr>"
                        for x in sorted(a["asn"], key=lambda x: (x.get("ip") or "")))
        net_parts.append(xtbl("Observed ASNs / Netblocks (BGP)", ["IP", "Network / Owner"], arows))
    if a["emails"] and a.get("email_format"):
        _fmt = a["email_format"]
        _addr = _fmt if "@" in _fmt else f"{_fmt}@{apex}"
        net_parts.append(xtbl("Email Naming Convention", ["Format", "Description"],
                                   f"<tr><td><code class='em'>{_esc(_addr)}</code></td>"
                                   "<td>Inferred corporate address format — basis for target/spray list generation</td></tr>"))
    if net_parts:
        sections.append(("Observed Network Identity", "".join(net_parts)))

    # 5. Attack Surface — Hosts & Services
    surf_parts = []
    if a["subs"]:
        srows = "".join(
            f"<tr><td>{_esc(host)}</td><td>{_esc(', '.join(sorted(e['ips'])) or '—')}</td>"
            f"<td>{_esc(', '.join(sorted(e['sources'])))}</td></tr>"
            for host, e in sorted(a["subs"].items()))
        surf_parts.append(xtbl(f"Hosts ({len(a['subs'])})", ["Host", "IP(s)", "Source"], srows))
    if a["ports"]:
        prows = "".join(f"<tr><td>{_esc(p['target'])}</td><td>{_esc(p['port'])}</td><td>{_esc(p['banner'] or '—')}</td></tr>"
                        for p in sorted(a["ports"], key=lambda p: ((p.get("target") or ""), p.get("port") or 0)))
        surf_parts.append(xtbl("Open Ports", ["Host", "Port", "Banner"], prows))
    if a["web"]:
        wrows = "".join(f"<tr><td>{_esc(w['url'])}</td><td>{_esc(w['status'])}</td><td>{_esc(w['title'])}</td>"
                        f"<td>{_esc(w['tech'])}</td></tr>" for w in sorted(a["web"], key=lambda w: (w.get("url") or "").lower()))
        surf_parts.append(xtbl("Web Services", ["URL", "Status", "Title", "Technology"], wrows))
    if surf_parts:
        sections.append(("Attack Surface — Hosts and Services", "".join(surf_parts)))

    # 6. Vulnerability Signals (Nuclei)
    if a["nuclei"]:
        nrows = "".join(
            f"<tr><td style='text-transform:uppercase'>{_esc(f.get('severity', ''))}</td>"
            f"<td>{_esc(f.get('name', ''))}</td><td>{_esc(f.get('matched_at', ''))}</td></tr>"
            for f in sorted(a["nuclei"], key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3,
                                                        "info": 4}.get(str(x.get("severity")).lower(), 5)))
        sections.append(("Vulnerability Signals (Nuclei)",
                         xtbl("Templated Findings on Exposed Services", ["Severity", "Finding", "URL"], nrows)))

    # 6b. Surus / Offensive Scan — the loud pass's findings (nuclei/CVE/exposed paths),
    # sourced from the findings-bridge so both Surus paths render identically.
    if _surus:
        _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        _snuc = [f for f in _surus if f.get("source") == "surus-nuclei"]
        _scve = [f for f in _surus if f.get("source") == "surus-cve"]
        _spath = [f for f in _surus if f.get("source") == "surus-path"]
        _sparts: list[str] = []
        if _snuc:
            srows = "".join(
                f"<tr><td style='text-transform:uppercase'>{_esc(f.get('severity', ''))}</td>"
                f"<td>{_esc(f.get('title', ''))}</td><td>{_esc(f.get('endpoint', '') or f.get('asset', ''))}</td></tr>"
                for f in sorted(_snuc, key=lambda x: _sev_rank.get(str(x.get('severity')).lower(), 5)))
            _sparts.append(xtbl("Surus — Web Vulnerabilities", ["Severity", "Finding", "URL"], srows))
        if _scve:
            crows = "".join(
                f"<tr><td>{_esc((f.get('cve_ids') or [f.get('unique_id_from_tool', '')])[0])}</td>"
                f"<td style='text-transform:uppercase'>{_esc(f.get('severity', ''))}</td>"
                f"<td>{_esc(str(f.get('cvss')) if f.get('cvss') is not None else '—')}</td>"
                f"<td>{_esc(f.get('asset', ''))}</td></tr>"
                for f in sorted(_scve, key=lambda x: _sev_rank.get(str(x.get('severity')).lower(), 5)))
            _sparts.append(xtbl("Surus — Correlated CVEs", ["CVE", "Severity", "CVSS", "Host"], crows))
        if _spath:
            prows = "".join(
                f"<tr><td>{_esc(f.get('title', '').replace('Exposed path ', '') or '/')}</td>"
                f"<td>{_esc(f.get('endpoint', '') or f.get('asset', ''))}</td></tr>"
                for f in _spath)
            _sparts.append(xtbl("Surus — Exposed Paths", ["Path", "URL"], prows))
        if _sparts:
            sections.append(("Surus / Offensive Scan", "".join(_sparts)))

    # 7. People & Contacts
    if a["people"]:
        def _pe(p):
            ems = ", ".join(p.get("emails") or [])
            if not ems:
                return "—"
            st = p.get("email_status")
            tag = " (candidate)" if st == "candidate" else (" (verified)" if st == "verified" else "")
            return f"<span class='em'>{_esc(ems)}</span>{_esc(tag)}"
        prows = "".join(
            f"<tr><td>{_esc(p.get('name', ''))}</td><td>{_esc(p.get('title', '') or '—')}</td>"
            f"<td>{_pe(p)}</td><td>{_esc(p.get('source', ''))}</td></tr>"
            for p in sorted(a["people"], key=lambda p: (p.get("name") or "").lower()))
        cand = sum(1 for p in a["people"] if p.get("email_status") == "candidate")
        veri = sum(1 for p in a["people"] if p.get("email_status") == "verified")
        body = xtbl("Named Individuals (Social-Engineering Surface)",
                         ["Name", "Title / Role", "Email", "Source"], prows)
        if cand:
            body += (f"<p class='meta'>{cand} email(s) are <b>candidates</b> permuted from the org's naming "
                     "convention — verify before use.</p>")
        if veri:
            body += (f"<p class='meta'>{veri} email(s) are <b>verified</b> — the domain has MX records "
                     "(candidate addresses whose mail domain accepts mail).</p>")
        sections.append(("People and Contacts", body))

    # 8. Lookalike / Typosquat Domains
    if a["lookalikes"]:
        lrows = "".join(
            f"<tr><td>{_esc(r.get('domain', ''))}</td><td>{_esc(r.get('fuzzer', ''))}</td>"
            f"<td>{_esc(', '.join(r.get('ips') or []) or '—')}</td>"
            f"<td>{_esc(', '.join(r.get('ns') or []) or '—')}</td>"
            f"<td class='pw'>{_esc(', '.join(r.get('mx') or []) or '—')}</td></tr>"
            for r in a["lookalikes"])
        mx_n = sum(1 for r in a["lookalikes"] if r.get("mx"))
        body = xtbl("Registered Lookalike Domains", ["Domain", "Technique", "IP(s)", "NS", "MX"], lrows)
        body += (f"<p class='meta'><b>{mx_n}</b> have MX records (mail-capable / phishing-ready).</p>")
        sections.append(("Lookalike / Typosquat Domains", body))

    # 9. Publicly-Archived Sensitive Paths
    if a["wayback"]["sensitive"]:
        wrows = "".join(f"<tr><td><a href='{_safe_href(u.get('url', ''))}'>{_esc(u.get('url', ''))}</a></td></tr>"
                        for u in sorted(a["wayback"]["sensitive"][:200], key=lambda u: (u.get("url") or "").lower()))
        sections.append(("Publicly-Archived Sensitive Paths",
                         xtbl("Sensitive URLs in the Web Archive (Wayback)", ["URL"], wrows)))

    # 10. Observed Emails & Contacts
    if a["emails"]:
        erows = "".join(f"<tr><td><code class='em'>{_esc(e)}</code></td></tr>"
                        for e in sorted(a["emails"], key=lambda e: (e or "").lower()))
        sections.append(("Observed Emails", xtbl(f"Harvested Addresses ({len(a['emails'])})", ["Email / Alias"], erows)))

    # ── Apply report-scoped overrides (analyst edits from the AI report editor) ──
    # Done after the section list is assembled but before the TOC/render loop so both
    # reflect the edits. All keys reference the section TITLE; unknown titles are ignored.
    _added = ov.get("added_findings") or []
    if isinstance(_added, list):
        _af = _render_added_findings(_added)
        if _af:
            sections.append(("Additional Findings", _af))
    _notes = ov.get("section_notes") or {}
    if isinstance(_notes, dict) and _notes:
        sections = [(t, inner + _section_note_html(_notes[t])) if t in _notes else (t, inner)
                    for (t, inner) in sections]
    _hidden = ov.get("hidden_sections") or []
    if isinstance(_hidden, list) and _hidden:
        _hide = set(_hidden)
        sections = [(t, inner) for (t, inner) in sections if t not in _hide]

    # Section picker: when `include` is given (a set of _exec_sec_id ids), keep only the
    # selected sections. Sections NOT in the catalogue (dynamic dork categories) are
    # fail-open — always kept — so finding sections never vanish from a picked report.
    if include is not None:
        _known = {_exec_sec_id(t) for t in _EXEC_SECTIONS}
        sections = [(t, inner) for (t, inner) in sections
                    if _exec_sec_id(t) not in _known or _exec_sec_id(t) in include]

    # ── TOC (built from the section list; appendices appended after) ──
    appendix_titles = []
    if a["subs"]:
        appendix_titles.append("Appendix A — Full Host and URL Inventory")
    appendix_titles.append("Appendix B — Notes and Limitations")
    toc_rows = "".join(f"<tr><td class='tnum'>{i + 1}.</td><td><a href='#xs{i}'>{_esc(t)}</a></td></tr>"
                       for i, (t, _) in enumerate(sections))
    toc_rows += "".join(f"<tr><td class='tnum'>{len(sections) + j + 1}.</td><td><a href='#xa{j}'>{_esc(t)}</a></td></tr>"
                        for j, t in enumerate(appendix_titles))
    h.append("<section id='toc' class='frontmatter'><h2>Table of Contents</h2>"
             f"<table class='toc'><tbody>{toc_rows}</tbody></table></section>")

    # ── Emit numbered sections ──
    for i, (title, inner) in enumerate(sections):
        h.append(f"<section class='xsec' id='xs{i}'><h2>{i + 1}. {_esc(title)}</h2>{inner}</section>")

    # ── Appendices ──
    ai = 0
    if a["subs"]:
        all_hosts = sorted(a["subs"].keys())
        host_links = " · ".join(f"<a href='https://{_esc(hh)}'>{_esc(hh)}</a>" for hh in all_hosts)
        h.append(
            f"<section class='xsec' id='xa{ai}'><h2>Appendix A — Full Host and URL Inventory</h2>"
            "<div class='box'><b>Provenance.</b> Hostnames observed in public DNS / Certificate "
            "Transparency / passive DNS. Presence is indicated; a running service is not independently "
            "verified beyond the Attack Surface section.</div>"
            f"<p class='hostlist'>{host_links}</p></section>")
        ai += 1
    # The "passive only" caveat is false once a Surus (overt, direct) scan has run — reflect
    # what actually happened so the appendix never contradicts the Surus / Offensive Scan section.
    if _surus:
        scope_note = ("<li><b>Active + passive.</b> Reconnaissance was passive; the "
                      "Surus / Offensive Scan section reflects overt, <b>direct</b> scanning of "
                      "in-scope targets (content discovery + vulnerability templates). No target "
                      "system was authenticated to or exploited.</li>")
    else:
        scope_note = ("<li><b>Passive only.</b> No target system was connected to, authenticated "
                      "to, scanned directly, or exploited.</li>")
    h.append(
        f"<section class='xsec' id='xa{ai}'><h2>Appendix B — Notes and Limitations</h2><ul>"
        f"{scope_note}"
        "<li><b>Exploitation was not attempted.</b> Findings indicate exposure, not confirmed compromise.</li>"
        "<li><b>Breach passwords were not validated</b> against any live system; candidate emails are permuted, not confirmed.</li>"
        "<li>All observations are point-in-time. Live state may differ from what public sources recorded.</li>"
        "</ul></section>")

    h.append(f"<div class='xfoot'>Authorized engagement use only · Crafted by {_BRAND} · {_esc(_now())}</div>")
    h.append("</div>")  # .xwrap
    if want_print:
        h.append("<script>window.addEventListener('load',function(){setTimeout(function(){window.print();},350);});</script>")
    h.append(REPORT_HTML_CLOSE)
    page = "".join(h)
    # Final secrets sweep — catches distinctive-shape keys/tokens embedded anywhere in the
    # assembled deliverable, on top of the cell-level password/hash masking above — then
    # splice the honest redaction banner at its header placeholder (masked_fields counts the
    # breach password/hash cells masked in the Observed Credential Exposure section).
    if redact:
        page, summ = secrets_scan.redact_html(page)
        masked_fields = sum(1 for r in breach_flat if r["pw"]) + sum(1 for r in breach_flat if r["hash"])
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, masked_fields), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page
