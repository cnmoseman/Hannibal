"""Shared HTML building blocks for the OSINT report — extracted verbatim from
report_full.py (stage 4 of its decomposition).

The low-level primitives every report surface composes from: stable section ids
(_sec_id), the collapsible section wrapper (_sec), the table/chip-grid helpers
(_table/_chip_grid), the safe methodology-prose renderer (_md_lite), and the
section catalogue the picker UI reads (_REPORT_SECTION_GROUPS /
report_section_catalogue). Depend only on _esc (report_common) and re; no state,
no I/O. Lifting them here lets the per-cluster renderers (dork/people/surus/...)
import the primitives directly instead of back through report_full, so those
future splits don't form an import cycle.

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _sec` / `report_section_catalogue` (parser, osint
report route, command-post) keep working unchanged.
"""
from __future__ import annotations

import re

from src.api.routes.report_common import _esc

# Canonical severity ordering for every report surface (lower = more severe). The ""
# key maps unknown/empty bands to the same slot as the `.get(band, 5)` default, so it is
# safe to sort or iterate over directly. Single source of truth: report_full (dork sort)
# and report_findings_body (nuclei/CVE grouping) both import this.
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}

# Canonical severity → CSS-var colour for severity labels/badges across report
# surfaces (critical…info). Call sites supply their own fallback (var(--muted) /
# var(--text-muted)) for unknown/empty bands. Imported by report_full and report_dork.
_SEV_COLOR = {"critical": "var(--sev-critical)", "high": "var(--sev-high)",
              "medium": "var(--sev-medium)", "low": "var(--sev-low)",
              "info": "var(--sev-info)"}


def _sec_id(title: str) -> str:
    """Stable #anchor id for a section title, so summary tiles and the TOC rail
    can deep-link to it (native <details> auto-opens on fragment navigation)."""
    return "sec-" + re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")


# Catalogue of every section the Technical (full) report can emit, grouped for the UI's
# section picker. The id is _sec_id(label) — the SAME id the emit-loop derives from each
# section's title, so a picked-subset filter (see `include` in _build_report_html) matches
# reliably. Labels here MUST match the sections.append(...) titles verbatim. A section that
# isn't listed here is treated as fail-open (always kept) so a newly-added section never
# silently disappears when the user selects a subset. Groups are display-only.
_REPORT_SECTION_GROUPS: list[tuple[str, list[str]]] = [
    ("Summary & Findings", [
        "Methodology", "Findings", "Manual Findings",
        "High-Value Findings (Claude Code verified)", "Breach Results", "Commands", "Raw Findings"]),
    ("Attack Surface", [
        "Active Recon", "Attack Surface Leaderboard", "Initial Access Targets", "Subdomains",
        "Manually Added Targets", "Co-hosted (reverse-IP)", "Open Ports", "Web Services",
        "Screenshots", "Common Paths"]),
    ("Vulnerabilities", [
        "Vulnerability Findings (Nuclei)", "CVE Correlation", "Surus / Offensive Scan"]),
    ("DNS & Domain", [
        "DNS Records", "DNS Map", "WHOIS", "ASN / Netblocks", "Domain Registration (RDAP)",
        "Related Domains (Reverse-WHOIS)", "Mail Auth (SPF/DMARC/DKIM)", "Zone Transfer (AXFR)",
        "Lookalike Domains"]),
    ("People & Credentials", [
        "People / Org Contacts", "Emails", "Breached Credentials", "Social / Contact Links", "Phone"]),
    ("Tech & Recon", [
        "Generators / Tech", "Tech Stack (AI-Recon)", "Credential References (AI-Recon)",
        "Infrastructure (AI-Recon)", "Historical URLs (Wayback + OTX)", "Exposed Secrets (GitHub)",
        "Cloud Tenant (Microsoft 365)"]),
    ("External Intel", [
        "Shodan", "Censys", "AbuseIPDB Reputation", "Open Cloud Storage (S3Scanner)",
        "Cloud Asset Exposure (cloud-enum)", "Dark-Web Mentions"]),
    ("Dork Findings", [
        "Manually-Logged Dork Findings", "Google Dork Findings"]),
]


def report_section_catalogue() -> list[dict]:
    """The section picker's catalogue: [{group, sections:[{id,label}]}] for the frontend."""
    return [{"group": grp,
             "sections": [{"id": _sec_id(lbl), "label": lbl} for lbl in labels]}
            for grp, labels in _REPORT_SECTION_GROUPS]



def _sec(title: str, count: int, body: str, open_: bool = True) -> str:
    """A collapsible report section (native <details> dropdown) with a live count.
    Carries a stable id so it is deep-linkable; the id is inert in classic mode."""
    op = " open" if open_ else ""
    return (
        f"<details class='sec'{op} id='{_sec_id(title)}' data-sec='{_esc(title)}'>"
        f"<summary><span>{_esc(title)}</span><span class='sec-c'>{count}</span></summary>"
        f"<div class='sec-body'>{body}</div></details>"
    )


def _table(headers: list[str], rows: str) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>"


def _chip_grid(items) -> str:
    return "<div class='sdgrid'>" + "".join(f"<span class='srow sd'>{_esc(x)}</span>" for x in items) + "</div>"


def _md_lite(text: str) -> str:
    """Minimal, safe Markdown→HTML for methodology prose (headings, lists, paragraphs).

    Every line is escaped first, so no raw HTML from the model can render in the report."""
    out: list[str] = []
    in_ul = in_ol = False

    def _fmt(s: str) -> str:
        """Escape, then render inline **bold** so emphasis markers never show as literal
        asterisks in the report."""
        return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", _esc(s.strip()))

    def _close():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>"); in_ul = False
        if in_ol:
            out.append("</ol>"); in_ol = False

    for ln in (text or "").replace("\r\n", "\n").split("\n"):
        s = ln.rstrip()
        if not s.strip():
            _close(); continue
        h = re.match(r"^(#{1,6})\s+(.*)$", s)
        if h:
            _close()
            level = min(len(h.group(1)) + 2, 6)   # '#' → <h3> so it nests under the section's <h2>
            out.append(f"<h{level}>{_fmt(h.group(2))}</h{level}>"); continue
        ul = re.match(r"^\s*[-*]\s+(.*)$", s)
        if ul:
            if not in_ul:
                _close(); out.append("<ul>"); in_ul = True
            out.append(f"<li>{_fmt(ul.group(1))}</li>"); continue
        ol = re.match(r"^\s*\d+[.)]\s+(.*)$", s)
        if ol:
            if not in_ol:
                _close(); out.append("<ol>"); in_ol = True
            out.append(f"<li>{_fmt(ol.group(1))}</li>"); continue
        _close()
        out.append(f"<p>{_fmt(s)}</p>")
    _close()
    return "\n".join(out)


# ── Report v2 navigation layer (additive, revertible) ────────────────────────
# Flip to False to render the classic report (no clickable summary tiles, no
# severity roll-up, no sticky table-of-contents rail). Everything the flag gates
# is purely additive chrome — the 35 data sections render identically either way,
# so turning this off is a complete, safe revert with no data-path changes.
REPORT_V2 = True

# Fold repeated findings so the report shrinks instead of just scrolling further.
# When on, a Nuclei template that fired on N hosts renders as ONE collapsible group
# ("<template> — N hosts") instead of N near-identical rows. This changes what the
# section *shows*, so it is a separate, independently-revertible flag from REPORT_V2:
# no data is dropped (every host stays in the DOM, searchable, and force-expanded in
# print), only folded behind a disclosure. Flip to False for the classic flat table.
REPORT_DEDUPE = True

# Omit sections that have no content (count 0) — including "tool not installed" notices —
# so the report shows only sections with real data. Flip to False for the full, always-
# every-section layout.
REPORT_HIDE_EMPTY = True
