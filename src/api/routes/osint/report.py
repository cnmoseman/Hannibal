"""OSINT API — report rendering (technical + executive HTML, PDF, zip bundle)."""
from __future__ import annotations

import re

from fastapi import HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.osint.report_overrides import load_overrides
from src.api.routes.exec_report import (_build_exec_report_html, exec_pdf_templates,
                                        exec_report_section_catalogue)
from src.api.routes.report_full import (_build_report_html, build_report_bundle,
                                        report_section_catalogue)
from ._router import router


@router.get("/report/sections")
def osint_report_sections():
    """Section catalogues for the report pickers. `findings` = the Findings-Report (client)
    section list; `groups` = the grouped Technical-report catalogue. Both static (data-
    independent) — the UI shows all sections; ones with no data simply don't render.
    Declared before /report/{engagement_id} so the literal path wins over the path param."""
    return {"findings": exec_report_section_catalogue(), "groups": report_section_catalogue()}


@router.get("/report/{engagement_id}")
async def osint_report(engagement_id: str, request: Request):
    """Build and render a styled HTML OSINT report for the engagement.

    Query params carry the live UI theme colors (bg, panel, bronze, ...) so the
    report matches the system color at generation time. `print=1` auto-opens the
    browser print dialog for Save-as-PDF.
    """
    params = dict(request.query_params)
    want_print = params.pop("print", "") in ("1", "true", "yes")
    fmt = params.pop("format", "")  # "pdf" → server-side Chromium render (exec only)
    style = params.pop("style", "")  # "exec"/"executive" → leadership deliverable
    classification = params.pop("classification", "Confidential")
    prepared_for = params.pop("prepared_for", "")
    report_title = params.pop("title", "")
    tz = params.pop("tz", "UTC")       # operator's timezone (IANA name or UTC) for timestamps
    hour = params.pop("hour", "24")    # "12" | "24" — hour format for timestamps
    # Technical-report section picker: csv of _sec_id ids. Empty/absent = all sections.
    sections_param = params.pop("sections", "")
    include = {s for s in (x.strip() for x in sections_param.split(",")) if s} if sections_param else None
    # Redact secrets before export (default ON). Popped BEFORE `theme = params` so it is
    # never mistaken for a theme color key. Only "0"/"false"/"no" opts out to raw values.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    params.pop("_bust", None)  # iframe cache-buster (AI report editor live preview); ignore
    theme = params  # remaining keys are theme color overrides
    with get_conn() as conn:
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            # Exclude recon-only modes (attribution): the OSINT report covers scans the operator ran,
            # not the recon engine's phase rows, which carry non-scan-shaped findings_json.
            f"SELECT * FROM osint_runs WHERE engagement_id=?{EXCLUDE_RECON_REPORT_MODES_SQL} "
            "ORDER BY started_at DESC",
            (engagement_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        # Commands actually executed for this engagement (Recon-tab inline runs and
        # any other operator-run commands land here via the audit trail).
        commands = conn.execute(
            """SELECT command, output, exit_code, timestamp FROM audit_log
               WHERE engagement_id=? AND event_type='executed'
               ORDER BY timestamp ASC""",
            (engagement_id,),
        ).fetchall()

    if style in ("exec", "executive"):
        if fmt == "pdf":
            # Server-side render: edge-anchored running header/footer + page numbers that
            # a browser print dialog can't deliver. Build the HTML in pdf_mode (drops the
            # on-screen chrome + in-HTML header/footer) and let Chromium paint the rest.
            from src.osint.pdf_export import html_to_pdf, PdfRenderError
            from starlette.concurrency import run_in_threadpool
            eng_d = dict(eng)
            ov = load_overrides(engagement_id)
            page = _build_exec_report_html(
                eng_d, [dict(r) for r in runs], [dict(f) for f in findings],
                theme=theme, want_print=False, classification=classification,
                prepared_for=prepared_for, report_title=report_title,
                overrides=ov, pdf_mode=True, include=include, redact=redact,
            )
            header_html, footer_html = exec_pdf_templates(
                eng_d.get("name", "Engagement"), classification, ov)
            try:
                pdf_bytes = await run_in_threadpool(
                    html_to_pdf, page, header_html=header_html, footer_html=footer_html)
            except PdfRenderError as exc:
                raise HTTPException(status_code=503, detail=str(exc))
            return Response(
                content=pdf_bytes, media_type="application/pdf",
                headers={"Content-Disposition":
                         f'attachment; filename="osint_exec_report_{engagement_id[:8]}.pdf"'},
            )
        page = _build_exec_report_html(
            dict(eng), [dict(r) for r in runs], [dict(f) for f in findings],
            theme=theme, want_print=want_print, classification=classification,
            prepared_for=prepared_for, report_title=report_title,
            overrides=load_overrides(engagement_id), include=include, redact=redact,
        )
        filename = f"osint_exec_report_{engagement_id[:8]}.html"
    else:
        page = _build_report_html(
            dict(eng), [dict(r) for r in runs], [dict(f) for f in findings],
            commands=[dict(c) for c in commands], theme=theme, want_print=want_print,
            tz=tz, hour=hour, include=include, redact=redact,
        )
        filename = f"osint_report_{engagement_id[:8]}.html"

    def _stream():
        yield page

    return StreamingResponse(
        _stream(),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{filename}"'},
    )


@router.get("/report/bundle/{engagement_id}")
async def osint_report_bundle(engagement_id: str, request: Request):
    """Download a self-contained .zip of the full OSINT report (HTML + screenshots).

    Unzip and open index.html — the full, interactive report renders offline with no
    server, so it can be handed to anyone. Theme colors are carried via query params to
    match the live system color at download time.
    """
    params = dict(request.query_params)
    # Redact secrets before export (default ON) — popped before `theme = params` so it is
    # never mistaken for a theme color key. This zip is explicitly built to be handed off-box.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    params.pop("_bust", None)
    theme = params  # remaining keys are theme color overrides
    with get_conn() as conn:
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            # Exclude recon-only modes (attribution): the OSINT report covers scans the operator ran,
            # not the recon engine's phase rows, which carry non-scan-shaped findings_json.
            f"SELECT * FROM osint_runs WHERE engagement_id=?{EXCLUDE_RECON_REPORT_MODES_SQL} "
            "ORDER BY started_at DESC",
            (engagement_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        commands = conn.execute(
            """SELECT command, output, exit_code, timestamp FROM audit_log
               WHERE engagement_id=? AND event_type='executed' ORDER BY timestamp ASC""",
            (engagement_id,),
        ).fetchall()

    eng_d = dict(eng)
    data = build_report_bundle(
        eng_d, [dict(r) for r in runs], [dict(f) for f in findings],
        commands=[dict(c) for c in commands], theme=theme, redact=redact,
    )
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", (eng_d.get("name") or engagement_id))[:40] or "report"
    return Response(
        content=data, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="hannibal_report_{safe}.zip"'},
    )


@router.get("/report/run/{run_id}")
async def osint_run_report(run_id: int, request: Request, engagement_id: str = Query(...)):
    """Render a styled HTML OSINT report for a SINGLE scan run — only that scan's
    findings (the per-scan history entries open via this). Scoped to the owning
    engagement so a wrong/guessed run_id can't surface another engagement's scan
    (mirrors the delete-run / delete-finding guard)."""
    params = dict(request.query_params)
    params.pop("engagement_id", None)   # scope param, not a theme value
    want_print = params.pop("print", "") in ("1", "true", "yes")
    # Redact secrets before export (default ON) — popped before `theme = params`.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    theme = params
    with get_conn() as conn:
        run = conn.execute(
            "SELECT * FROM osint_runs WHERE id=? AND engagement_id=?",
            (run_id, engagement_id),
        ).fetchone()
        if not run:
            raise HTTPException(status_code=404, detail="Scan not found")
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")

    # Scope strictly to this scan: just the one run, no engagement-level manual
    # findings or commands.
    page = _build_report_html(
        dict(eng), [dict(run)], [], commands=[], theme=theme, want_print=want_print,
        redact=redact,
    )

    def _stream():
        yield page

    return StreamingResponse(
        _stream(),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="osint_scan_{run_id}.html"'},
    )
