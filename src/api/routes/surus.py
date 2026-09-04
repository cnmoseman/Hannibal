"""Surus — the overtly-loud offensive scan section (the counterpart to the stealth
funnel). An AI-driven pass against an in-scope target in one of two modes:

  - webapp : content/path discovery + web vuln templates — a web-app test.
  - vuln   : broad vulnerability scan (exposure/misconfig/default-login/cve).

The loud pass is driven by the L3 autonomous engine with an adaptive step-selector grounded
on the Surus methodology skill (it adapts each step to what it finds rather than running a
fixed chain). Surus is loud by design (noise is expected here), so there's no stealth
governor. It is still gated twice before it runs: a scope check keeps it inside the
engagement's authorization, and the operator must type the "Hannibal ad portas" oath as a
deliberate intent signal (scope is the authority for "which target"; the oath confirms "I
mean to"). Findings flow to osint_findings / the findings-bridge and on to the report + intel.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from src.autopilot.gate import AUTHORIZATION_PHRASE
from src.database import get_conn
from src.osint.active_funnel.scope import ScopeGate


def _phrase_ok(typed: str) -> bool:
    """Match the typed oath against the authorization phrase, tolerant of case/whitespace."""
    norm = lambda s: " ".join((s or "").strip().split()).lower()
    return norm(typed) == norm(AUTHORIZATION_PHRASE)

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/surus", tags=["surus"])

_MODES = ("webapp", "vuln")


class SurusRequest(BaseModel):
    engagement_id: str
    target: str
    mode: str = "webapp"   # webapp | vuln
    authorization_phrase: str = ""   # operator must type the "Hannibal ad portas" oath


class SurusStartResponse(BaseModel):
    run_id: str
    status: str
    target: str
    mode: str


@router.post("/run/start", response_model=SurusStartResponse)
def surus_run_start(body: SurusRequest) -> SurusStartResponse:
    """Start an AI-driven Surus run. Gated twice — a scope check keeps it inside the
    engagement's authorization and the operator must type the "Hannibal ad portas" oath — then
    the loud pass is driven by the L3 autonomous engine with an adaptive step-selector grounded
    on the Surus methodology skill. The driving loop + Tier-2 confirms attach over the autopilot
    WebSocket (the operator UI forwards start/confirm/halt). Findings land in osint_findings →
    the findings-bridge → the reports; the run's commands are audited under agent_name 'surus'."""
    if body.mode not in _MODES:
        raise HTTPException(status_code=400, detail=f"mode must be one of {_MODES}")
    if not body.target.strip():
        raise HTTPException(status_code=400, detail="target required")
    if not _phrase_ok(body.authorization_phrase):
        raise HTTPException(status_code=403,
                            detail=f"authorization oath required — type '{AUTHORIZATION_PHRASE}' to launch")
    with get_conn() as conn:
        eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (body.engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
    gate = ScopeGate.from_engagement(eng["scope_json"], body.target)
    if not gate.allows(body.target):
        raise HTTPException(status_code=403, detail=f"target '{body.target}' is out of scope")

    from src.autopilot.manager import start_surus_run
    run_id, run = start_surus_run(body.engagement_id, body.target.strip(), body.mode)
    log.info("AI-driven Surus run %s started for %s (target=%s, mode=%s)",
             run_id, body.engagement_id, body.target, body.mode)
    return SurusStartResponse(run_id=run_id, status=run.status.value,
                              target=body.target.strip(), mode=body.mode)


@router.get("/status/{engagement_id}")
def surus_status(engagement_id: str) -> dict:
    """Whether a Surus pass has ever run for this engagement — drives the Surus-report gating
    in the UI (the report is only meaningful once Surus produced something). True if a Surus
    finding was persisted (osint_findings source 'surus', or the findings-bridge surus-*
    sources) or a Surus tool command was audited (agent_name 'surus')."""
    with get_conn() as conn:
        hit = conn.execute(
            "SELECT 1 FROM osint_findings WHERE engagement_id=? AND source='surus' LIMIT 1",
            (engagement_id,)).fetchone()
        if not hit:
            hit = conn.execute(
                "SELECT 1 FROM audit_log WHERE engagement_id=? AND event_type='executed' "
                "AND agent_name LIKE 'surus%' LIMIT 1", (engagement_id,)).fetchone()
        if not hit:
            hit = conn.execute(
                "SELECT 1 FROM findings WHERE engagement_id=? "
                "AND source IN ('surus-nuclei','surus-cve','surus-path') LIMIT 1",
                (engagement_id,)).fetchone()
    return {"has_run": bool(hit)}


@router.get("/report/{engagement_id}")
async def surus_report(engagement_id: str, request: Request):
    """Render a standalone Surus report — only the loud offensive pass's findings (Nuclei
    vulns, correlated CVEs, exposed paths). Refreshes the findings store first so the latest
    run is reflected, then delegates to the shared bronze report chrome. `fmt=pdf` returns a
    server-rendered PDF (edge-anchored page footer) to match the other deliverables."""
    params = dict(request.query_params)
    want_print = params.pop("print", "") in ("1", "true", "yes")
    fmt = params.pop("fmt", "html").lower()
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    theme = params
    with get_conn() as conn:
        eng = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
    # Reconcile all sources into the findings store so freshly-run Surus findings appear.
    try:
        from src import findings_store
        findings_store.collect(engagement_id)
    except Exception:
        log.warning("findings collect before Surus report failed", exc_info=True)

    from src.api.routes.report_full import _build_surus_report_html
    eng_d = dict(eng)

    if fmt == "pdf":
        from src.osint.pdf_export import html_to_pdf, PdfRenderError
        from starlette.concurrency import run_in_threadpool
        page = _build_surus_report_html(eng_d, theme=theme, want_print=False, redact=redact)
        name = _esc_pdf(eng_d.get("name", "Engagement"))
        footer = (
            "<div style='font-family:sans-serif;font-size:8px;color:#7a6f5d;width:100%;"
            "padding:0 12mm;display:flex;justify-content:space-between'>"
            f"<span>Surus Report — {name}</span>"
            "<span>Page <span class='pageNumber'></span> / <span class='totalPages'></span></span>"
            "</div>")
        try:
            pdf_bytes = await run_in_threadpool(
                html_to_pdf, page, footer_html=footer,
                margin={"top": "10mm", "bottom": "14mm", "left": "0", "right": "0"})
        except PdfRenderError as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        return Response(
            content=pdf_bytes, media_type="application/pdf",
            headers={"Content-Disposition":
                     f'attachment; filename="surus_report_{engagement_id[:8]}.pdf"'})

    page = _build_surus_report_html(eng_d, theme=theme, want_print=want_print, redact=redact)

    def _stream():
        yield page

    return StreamingResponse(
        _stream(), media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="surus_report_{engagement_id[:8]}.html"'},
    )


def _esc_pdf(s: str) -> str:
    """Minimal escape for text placed into the PDF footer template."""
    return (str(s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
