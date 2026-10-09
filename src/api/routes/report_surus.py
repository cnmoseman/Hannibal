"""Surus (loud offensive scan) report section — extracted verbatim from
report_full.py (stage 5 of its decomposition).

Reads the findings-bridge store for an engagement's Surus findings
(_surus_findings), reconstructs their commands (_surus_commands), and renders the
report section (_surus_section_html). Depends on _esc (report_common), _table
(report_blocks), _cve_id_link (report_findings_body), and does its own findings_store
/ get_conn reads (imported lazily inside the functions, as before).

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _surus_findings` (exec_report) keeps working.
"""
from __future__ import annotations

import logging

from src.api.routes.report_blocks import _table
from src.api.routes.report_common import _esc
from src.api.routes.report_findings_body import _cve_id_link

log = logging.getLogger(__name__)


# ── Surus (loud offensive scan) section — shared by every report + the standalone ──
# Driven by the findings-bridge, not raw osint_findings blobs: the store already
# normalizes both Surus paths (deterministic /run and AI-driven /run/start) into
# surus-nuclei / surus-cve / surus-path findings, so this reads one consistent shape.
_SURUS_SOURCES = ("surus-nuclei", "surus-cve", "surus-path")


def _surus_findings(engagement_id: str) -> list[dict]:
    """Every active Surus-derived finding for the engagement (nuclei vulns, correlated CVEs,
    exposed paths), most-severe first. Empty on any load error so callers drop the section."""
    if not engagement_id:
        return []
    try:
        from src import findings_store
        items = findings_store.list_findings(engagement_id)
    except Exception:
        log.warning("could not load Surus findings", exc_info=True)
        return []
    return [f for f in items if (f.get("source") or "") in _SURUS_SOURCES]


def _surus_commands(engagement_id: str) -> list[dict]:
    """Every tool command the Surus pass recorded to the audit trail for this engagement, in
    execution order. Surus scopes its subprocess auditing under agent_name 'surus' (see
    src/api/routes/surus.py → audit_context), so we select exactly those 'executed' rows.
    Returns [{command, target, timestamp}]. Empty on any error, so the caller drops the
    section."""
    if not engagement_id:
        return []
    try:
        from src.database import get_conn
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT command, target, timestamp FROM audit_log "
                "WHERE engagement_id=? AND event_type='executed' AND agent_name LIKE 'surus%' "
                "ORDER BY timestamp ASC, id ASC",
                (engagement_id,)).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        log.warning("could not load Surus commands", exc_info=True)
        return []


def _surus_section_html(items: list[dict]) -> tuple[int, str]:
    """(count, html) for the Surus / Offensive Scan section: a severity roll-up strip, then
    Nuclei vulnerabilities, correlated CVEs, and exposed paths as separate tables. Returns
    (0, '') when Surus produced nothing, so the caller can drop the section.

    Takes the findings directly (caller fetches via _surus_findings) rather than looking them
    up here — that keeps the single fetch in report_full's namespace, so the long-standing
    report_full._surus_findings patch seam still intercepts both report paths after the split."""
    if not items:
        return 0, ""
    sev_color = {"critical": "var(--sev-critical)", "high": "var(--sev-high)", "medium": "var(--sev-medium)",
                 "low": "var(--sev-low)", "info": "var(--sev-info)"}
    nuclei = [f for f in items if f.get("source") == "surus-nuclei"]
    cves = [f for f in items if f.get("source") == "surus-cve"]
    paths = [f for f in items if f.get("source") == "surus-path"]

    # Severity roll-up across all Surus findings.
    counts: dict[str, int] = {}
    for f in items:
        s = (f.get("severity") or "info").lower()
        counts[s] = counts.get(s, 0) + 1
    strip = " · ".join(f"<span style='color:{sev_color.get(s, 'var(--muted)')};font-weight:600'>"
                       f"{counts[s]} {_esc(s)}</span>"
                       for s in ("critical", "high", "medium", "low", "info") if counts.get(s))
    parts = [f"<div class='dim' style='margin-bottom:8px'>{len(items)} finding(s) from the loud "
             f"offensive pass · {strip}</div>"]

    def _sev_cell(f) -> str:
        s = (f.get("severity") or "info").lower()
        return (f"<span style='color:{sev_color.get(s, 'var(--muted)')};font-weight:600;"
                f"text-transform:uppercase'>{_esc(s)}</span>")

    if nuclei:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_sev_cell(f)}</td>"
            f"<td>{_esc(f.get('title', ''))}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td>"
            f"<td style='word-break:break-all'>{_esc(f.get('endpoint', ''))}</td></tr>"
            for f in nuclei)
        parts.append("<h3>Vulnerabilities (Nuclei)</h3>")
        parts.append(_table(["severity", "finding", "host", "endpoint"], rows))
    if cves:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_cve_id_link((f.get('cve_ids') or [f.get('unique_id_from_tool', '')])[0])}</td>"
            f"<td>{_sev_cell(f)}</td>"
            f"<td>{_esc(str(f.get('cvss')) if f.get('cvss') is not None else '')}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td></tr>"
            for f in cves)
        parts.append("<h3>Correlated CVEs</h3>")
        parts.append(_table(["cve", "severity", "cvss", "host"], rows))
    if paths:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_esc(f.get('title', '').replace('Exposed path ', '')) or '/'}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td>"
            f"<td style='word-break:break-all'>{_esc(f.get('endpoint', ''))}</td></tr>"
            for f in paths)
        parts.append("<h3>Exposed Paths</h3>")
        parts.append(_table(["path", "host", "endpoint"], rows))
    return len(items), "".join(parts)
