"""Dedicated Autonomous Pentest Report (ADR 0005).

A standalone report rendered from one L3 autopilot run's receipts-grounded findings —
deliberately separate from the OSINT / Executive / posture reports and their Scribe
override pipeline. Reuses the shared report CSS + leaf-utils for visual consistency only.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse

from src.api.routes.report_common import _BRAND, _esc, _now
from src.api.routes.report_full import (
    _REDACT_BANNER_MARK,
    _REPORT_PRINT_CSS,
    _REPORT_RULES,
    _REPORT_THEME_CSS,
    _report_root_css,
)
from src.autopilot.findings import get_engagement_runs, get_run, get_run_findings
from src.database import get_conn
from src import secrets_scan

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/autopilot", tags=["autopilot"])

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _engagement_name(engagement_id: str) -> str:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT name FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    return row["name"] if row else engagement_id


def autopilot_report_html(eng_name: str, run: dict, findings: list[dict],
                          theme: dict | None = None, redact: bool = True) -> str:
    """Pure builder: render one run's findings into a standalone HTML report.

    ``redact`` (default on) runs the assembled page through the shared secrets sweep so an
    L3 run's receipts-grounded evidence/description can't leak a live key/token off-box, and
    splices the honest redaction banner. Pass ``redact=False`` for the raw operator view."""
    css = _report_root_css(theme) + _REPORT_RULES + _REPORT_THEME_CSS + _REPORT_PRINT_CSS
    h: list[str] = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"]
    h.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    h.append(f"<title>Autonomous Pentest Report — {_esc(eng_name)}</title>")
    h.append(f"<style>{css}</style></head><body>")

    h.append(f"<header class='report-head'><div class='brand'>{_BRAND}</div>")
    h.append("<h1>Autonomous Pentest Report</h1>")
    h.append(f"<div class='sub'>{_esc(eng_name)}</div></header>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final sweep.
    h.append(_REDACT_BANNER_MARK)

    # Run metadata
    h.append("<section><h2>Run</h2><table><tbody>")
    for label, val in (
        ("Target", run.get("target")),
        ("Engagement type", run.get("engagement_type")),
        ("Status", run.get("status")),
        ("Started", run.get("started_at")),
        ("Finished", run.get("finished_at") or "—"),
        ("Step cap", run.get("step_cap")),
        ("Time cap (s)", run.get("time_cap_secs")),
    ):
        h.append(f"<tr><th>{_esc(label)}</th><td>{_esc(val)}</td></tr>")
    h.append("</tbody></table></section>")

    # Findings
    h.append(f"<section><h2>Findings ({len(findings)})</h2>")
    if not findings:
        h.append("<p class='empty'>No findings were recorded for this run.</p>")
    else:
        ordered = sorted(findings, key=lambda f: _SEV_ORDER.get(
            (f.get("severity") or "info").lower(), 5))
        h.append("<table><thead><tr><th>Severity</th><th>Title</th><th>Target</th>"
                 "<th>Evidence</th><th>Description</th></tr></thead><tbody>")
        for f in ordered:
            sev = (f.get("severity") or "info").lower()
            h.append(
                f"<tr><td class='sev sev-{_esc(sev)}'>{_esc(sev.upper())}</td>"
                f"<td>{_esc(f.get('title'))}</td>"
                f"<td>{_esc(f.get('target'))}</td>"
                f"<td><code>{_esc(f.get('evidence'))}</code></td>"
                f"<td>{_esc(f.get('description'))}</td></tr>"
            )
        h.append("</tbody></table>")
    h.append("</section>")

    h.append(f"<footer class='report-foot'>Generated {_esc(_now())} · {_BRAND} autonomous engine</footer>")
    h.append("</body></html>")
    page = "".join(h)

    # Final secrets sweep over the assembled page, then splice the honest banner at its
    # placeholder (there are no known credential cells here, so masked_fields=0).
    if redact:
        page, summ = secrets_scan.redact_html(page)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, 0), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


@router.get("/runs/{engagement_id}")
def list_runs(engagement_id: str):
    """List an engagement's offensive autopilot runs (newest first), with finding counts.

    Kind-scoped to 'autopilot' so recon runs — which now share the autopilot_runs table
    (ADR R7) — never leak into the offensive report's run list; recon has its own view."""
    runs = get_engagement_runs(engagement_id, kind="autopilot")
    for r in runs:
        r["finding_count"] = len(get_run_findings(r["id"]))
    return {"runs": runs}


@router.get("/report/{run_id}", response_class=HTMLResponse)
def run_report(run_id: str, engagement_id: str = Query(...), redact: str = "1") -> HTMLResponse:
    """Render the dedicated Autonomous Pentest Report for one run.

    Scoped to engagement_id so a run_id from another engagement can't be read
    (mirrors the osint report-run guard). Secrets redaction is default-ON;
    ``?redact=0`` (or false/no) opts out to raw values.
    """
    run = get_run(run_id)
    # Kind-scoped to 'autopilot' (ADR R7): recon runs share autopilot_runs but must not render
    # through the offensive report route — treat a recon run_id as not found here, mirroring
    # list_runs. The 404 (not 403) also avoids leaking that the id exists under another kind.
    if run is None or run.get("engagement_id") != engagement_id or run.get("kind") != "autopilot":
        raise HTTPException(status_code=404, detail="run not found")
    findings = get_run_findings(run_id)
    do_redact = redact not in ("0", "false", "no")
    html = autopilot_report_html(
        _engagement_name(run["engagement_id"]), run, findings, redact=do_redact)
    return HTMLResponse(content=html)
