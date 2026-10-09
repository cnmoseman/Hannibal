"""File-parser endpoints.

Upload recon files (BloodHound / AzureHound for now) and get back a ranked list
of the most attackable nodes/accounts. Parsing is in-memory; the result goes
straight back to the caller. Use /api/parser/link to persist the intelligence
summary to an engagement so the chat agent can use it.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

from src import findings_store, secrets_scan
from src.api.routes.posture_report import posture_html as _posture_html
from src.api.routes.report_common import _BRAND, _esc, _mitre_url, _now
from src.api.routes.report_full import (
    _REDACT_BANNER_MARK,
    _REPORT_PRINT_CSS,
    _REPORT_RULES,
    _REPORT_SCRIPT,
    _REPORT_THEME_CSS,
    _chip_grid,
    _report_root_css,
    _sec,
    _table,
)
from src.database import get_conn
from src.integrations.pentesttools import (
    parse_export,
    severity_counts,
    store_osint_findings,
    store_subdomains_as_passive,
)
from src.parsers import analyze_uploads, classify_upload, discover
from src.parsers.ai_extract import ALLOWED_DATA_FIELDS, OVERRIDE_FIELDS
from src.safeguards.redact import clean_error

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/parser", tags=["parser"])

MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB — RoadRecon .db dumps run large (100s of MB+)
MAX_FILES = 50

# Severity → theme color var + which severities lead the report (open by default).
_SEV_VAR = {"critical": "--sev-critical", "high": "--sev-high", "medium": "--sev-medium",
            "low": "--sev-low", "info": "--sev-info"}
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_OPEN = {"critical", "high"}
# Tags worth highlighting in red on the report (high-signal indicators). Any tag
# prefixed "ADCS-" (ESC1…ESC16) is also highlighted (see _target_row).
_HOT_TAGS = {
    "privileged-role", "pwd-5y+", "owned", "tier-0", "high-value-group",
    "graph-app-permission", "sp-owner", "app-owner", "group-owner", "hidden-admin",
    "federated-cred", "guest-privileged", "cleartext-cred", "reversible-encryption",
    "sid-history", "managed-identity", "machineaccountquota", "webdav",
    "unconstrained-delegation", "breach-plaintext", "breach-exposed",
}


class ParseResult(BaseModel):
    sources: list[str]
    stats: dict[str, int]
    severity_counts: dict[str, int]
    target_count: int
    targets: list[dict]
    warnings: list[str]
    breach: dict | None = None
    posture: dict | None = None


class ReportRequest(BaseModel):
    result: ParseResult
    title: str | None = None
    theme: dict[str, str] | None = None
    print: bool = False
    redact: bool = True   # mask live secrets before the report leaves the box (opt-out)


@router.post("/analyze", response_model=ParseResult)
async def analyze(
    files: list[UploadFile] = File(...),
    check_breaches: bool = Form(False),
) -> ParseResult:
    """Parse uploaded BloodHound/AzureHound files into a ranked target list.

    `check_breaches` (opt-in) correlates the parsed accounts against Dehashed breach
    data when a Dehashed API key is configured — flagging identities whose credentials
    are already leaked.
    """
    if not files:
        raise HTTPException(status_code=400, detail="no files uploaded")
    if len(files) > MAX_FILES:
        raise HTTPException(status_code=413, detail=f"too many files (max {MAX_FILES})")

    payload: list[tuple[str, bytes]] = []
    total = 0
    for f in files:
        # Reject before f.read() buffers the whole part into RAM when the size is known
        # up front (Starlette spools each part to disk, so f.size is the full size here),
        # so a single oversized file can't OOM the box before the running total is checked.
        fsize = getattr(f, "size", None)
        if fsize is not None and total + fsize > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        data = await f.read()
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        payload.append((f.filename or "upload.json", data))

    result = analyze_uploads(payload)
    if check_breaches:
        from src.parsers.breach_match import correlate_breaches
        try:
            result["breach"] = await correlate_breaches(result)
        except Exception as exc:           # never let an API hiccup fail the whole parse
            log.warning("Breach correlation failed: %s", exc)
            result["breach"] = {"checked": False, "available": True, "error": clean_error(exc)}
    log.info("Parser analyzed %d file(s): %d targets, sources=%s, breach=%s",
             len(payload), result["target_count"], result["sources"], bool(check_breaches))
    return ParseResult(**result)


# ── Unified auto-router: one drop box, content-sniffed to the right handler ─────
MAX_IMPORT_BYTES = 64 * 1024 * 1024  # 64 MB — plenty for an exported findings report


class PentestToolsImportResult(BaseModel):
    parsed: int
    stored: int
    severity_counts: dict[str, int]


class OsintPeopleImportResult(BaseModel):
    emails: int                              # unique emails seen across the uploaded lists
    stored: int                              # NEW osint_findings rows written (dupes skipped)


class AutoParseResult(BaseModel):
    detected: dict[str, int]                 # bucket → file count (parser/pentest_tools/gowitness/osint_people/unknown)
    parse: ParseResult | None = None         # BloodHound / AzureHound / RoadRecon result
    pentest_tools: PentestToolsImportResult | None = None
    osint_people: OsintPeopleImportResult | None = None   # Discover emails → OSINT store
    gowitness_files: list[str] = []          # detected capture zips — frontend runs the streamed ranking
    warnings: list[str] = []


@router.post("/auto", response_model=AutoParseResult)
async def auto_parse(
    files: list[UploadFile] = File(...),
    engagement_id: str = Form(""),
    check_breaches: bool = Form(False),
) -> AutoParseResult:
    """One drop box: content-sniff each file and route it to the right parser.

    Fast formats (BloodHound / AzureHound / RoadRecon / Pentest-Tools) are processed here
    and returned inline. A gowitness capture .zip is only *detected* — it's returned in
    `gowitness_files` so the caller runs the existing streamed initial-access ranking
    (which keeps its live progress). Engagement id is required only for pentest_tools/gowitness.
    """
    if not files:
        raise HTTPException(status_code=400, detail="no files uploaded")
    if len(files) > MAX_FILES:
        raise HTTPException(status_code=413, detail=f"too many files (max {MAX_FILES})")

    detected: dict[str, int] = {}
    warnings: list[str] = []
    ad_files: list[tuple[str, bytes]] = []
    pt_files: list[tuple[str, bytes]] = []
    osint_files: list[tuple[str, bytes]] = []
    gw_names: list[str] = []
    total = 0
    for f in files:
        # Reject before f.read() buffers the whole part into RAM when the size is known
        # up front (Starlette spools each part to disk, so f.size is the full size here),
        # so a single oversized file can't OOM the box before the running total is checked.
        fsize = getattr(f, "size", None)
        if fsize is not None and total + fsize > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        data = await f.read()
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        name = f.filename or "upload"
        kind = classify_upload(name, data)
        detected[kind] = detected.get(kind, 0) + 1
        if kind == "parser":
            ad_files.append((name, data))
        elif kind == "pentest_tools":
            pt_files.append((name, data))
        elif kind == "osint_people":
            osint_files.append((name, data))
        elif kind == "gowitness":
            gw_names.append(name)
        else:
            warnings.append(f"{name}: unrecognized format (not BloodHound/AzureHound/RoadRecon/Pentest-Tools/gowitness/Discover)")

    out = AutoParseResult(detected=detected, gowitness_files=gw_names, warnings=warnings)

    if ad_files:
        result = analyze_uploads(ad_files)
        if check_breaches:
            from src.parsers.breach_match import correlate_breaches
            try:
                result["breach"] = await correlate_breaches(result)
            except Exception as exc:
                log.warning("Breach correlation failed: %s", exc)
                result["breach"] = {"checked": False, "available": True, "error": clean_error(exc)}
        out.parse = ParseResult(**result)

    if pt_files:
        if not engagement_id.strip():
            out.warnings.append("Pentest-Tools export needs an engagement selected; skipped.")
        else:
            with get_conn() as conn:
                eng = conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone()
            if not eng:
                raise HTTPException(status_code=404, detail="Engagement not found")
            parsed_n = stored_n = 0
            sev_tot: dict[str, int] = {}
            for _name, data in pt_files:
                try:
                    findings = parse_export(data, fmt="auto")
                except Exception as exc:
                    out.warnings.append(f"{_name}: could not parse export: {exc}")
                    continue
                subs = [x for x in findings if x.finding_type == "subdomain"]
                others = [x for x in findings if x.finding_type != "subdomain"]
                stored_n += (store_subdomains_as_passive(engagement_id, subs)
                             + (store_osint_findings(engagement_id, others) if others else 0))
                parsed_n += len(findings)
                for k, v in severity_counts(findings).items():
                    sev_tot[k] = sev_tot.get(k, 0) + v
            out.pentest_tools = PentestToolsImportResult(parsed=parsed_n, stored=stored_n, severity_counts=sev_tot)

    if osint_files:
        if not engagement_id.strip():
            out.warnings.append("Discover email list needs an engagement selected; skipped.")
        else:
            with get_conn() as conn:
                if not conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone():
                    raise HTTPException(status_code=404, detail="Engagement not found")
            emails: list[str] = []
            for _name, data in osint_files:
                emails.extend(discover.parse_emails(data))
            stored = discover.store_discover_emails(engagement_id, emails)
            out.osint_people = OsintPeopleImportResult(emails=len(set(emails)), stored=stored)

    if gw_names and not engagement_id.strip():
        out.warnings.append("gowitness capture needs an engagement selected to rank.")

    log.info("Auto-parse: %s → parse=%s pt=%s gw=%d", detected,
             bool(out.parse), bool(out.pentest_tools), len(gw_names))
    return out


# ── AI parser: LLM extraction over ARBITRARY files → review candidates (read-only, SSE) ──
# The per-file AI cap (AI_MAX_FILES) is enforced inside files_to_text (src.parsers.ai_extract_text);
# the route only enforces the shared MAX_FILES/MAX_TOTAL_BYTES upload guards.


class AiExtractDone(BaseModel):
    """Shape of the terminal `done` SSE event's payload (documentation; the route streams JSON)."""
    result: ParseResult          # targets: ParseTarget dicts (+ optional data/findings), enabled=True
    model_ok: bool = True         # False if any file's LLM call failed (batch still returns)
    truncations: list[str] = []   # per-file truncation notes for the review UI
    meta: dict = {}


@router.post("/ai-extract")
async def ai_extract(
    files: list[UploadFile] = File(...),
    engagement_id: str = Form(...),
) -> StreamingResponse:
    """Run the LLM over arbitrary uploaded files and STREAM back review-ready candidates.

    Read-only: nothing is written to the engagement. The operator reviews/edits the streamed
    candidates in the panel, then commits the approved subset via /import-to-engagement. Uploads
    are attacker-influenced, so file content is treated as untrusted data (see src.parsers.ai_extract)
    and every candidate is sanitized against a fixed field allowlist before it reaches the UI."""
    if not files:
        raise HTTPException(status_code=400, detail="no files uploaded")
    if len(files) > MAX_FILES:
        raise HTTPException(status_code=413, detail=f"too many files (max {MAX_FILES})")

    with get_conn() as conn:
        row = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    scope_json = row["scope_json"]

    payload: list[tuple[str, bytes]] = []
    total = 0
    for f in files:
        fsize = getattr(f, "size", None)
        if fsize is not None and total + fsize > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        data = await f.read()
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="upload too large (max 2 GB total)")
        payload.append((f.filename or "upload", data))

    from src.parsers.ai_extract import extract

    async def _sse():
        try:
            async for ev in extract(payload, scope_json):
                yield f"data: {json.dumps(ev)}\n\n"
        except Exception as exc:                        # whole-request abort only
            log.warning("ai-extract stream failed for %s: %s", engagement_id, exc)
            yield f"data: {json.dumps({'type': 'error', 'error': clean_error(exc)})}\n\n"

    log.info("AI parser extract: %d file(s) for engagement %s", len(payload), engagement_id)
    return StreamingResponse(_sse(), media_type="text/event-stream")


# ── Pentest-Tools.com report import (kept for the CLI / direct API) ─────────────
@router.post("/import/pentest-tools", response_model=PentestToolsImportResult)
async def import_pentest_tools(
    file: UploadFile = File(...),
    engagement_id: str = Form(...),
) -> PentestToolsImportResult:
    """Import a Pentest-Tools.com export (JSON/CSV) into the engagement's OSINT findings.

    Findings are normalized and stored in osint_findings tagged source='pentest-tools', so
    they surface in the OSINT info / OSINT report alongside other findings.
    """
    with get_conn() as conn:
        if not conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Engagement not found")

    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > MAX_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="file too large (max 64 MB)")

    try:
        findings = parse_export(data, fmt="auto")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"could not parse export: {exc}")

    # Subdomains are treated as passively-discovered subdomains (report's Subdomains
    # section, deduped by host); other findings go to the OSINT findings store.
    subs = [f for f in findings if f.finding_type == "subdomain"]
    others = [f for f in findings if f.finding_type != "subdomain"]
    stored = (store_subdomains_as_passive(engagement_id, subs)
              + (store_osint_findings(engagement_id, others) if others else 0))
    log.info("Pentest-Tools import for %s: parsed %d, stored %d (%d subdomains)",
             engagement_id, len(findings), stored, len(subs))
    return PentestToolsImportResult(
        parsed=len(findings), stored=stored, severity_counts=severity_counts(findings))


# ── Report ────────────────────────────────────────────────────────────────────

_PARSER_EXTRA_CSS = """
.sevdot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px;vertical-align:middle}
.tgname{color:var(--text);font-weight:600}.tgname.off{color:var(--muted);text-decoration:line-through;font-weight:400}
.rsn{margin:4px 0;font-size:11px;line-height:1.55;font-family:var(--sans);color:var(--text)}
.rsev{text-transform:uppercase;font-size:9px;letter-spacing:.06em;margin-right:8px;font-weight:700;font-family:var(--mono)}
.tg{display:inline-block;font-family:var(--mono);font-size:9px;padding:1px 5px;border:1px solid var(--border);
   border-radius:3px;color:var(--muted);margin:0 3px 3px 0;text-transform:uppercase;letter-spacing:.02em;
   line-height:1.4;white-space:nowrap}
.tg.hot{color:var(--red);border-color:var(--red)}
.tg.win{color:var(--green);border-color:var(--green)}
.lead{font-size:13px;color:var(--text);line-height:1.7}
.lead .dim{font-size:11px}
.posture-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin:10px 0}
.posture-card{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:12px 16px;break-inside:avoid;page-break-inside:avoid}
.posture-card h4{margin:0 0 8px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--bronze-bright);font-weight:700;
  border-bottom:1px solid var(--border);padding-bottom:5px}
.posture-card .pc-row{font-size:11px;line-height:1.65;font-family:var(--mono);color:var(--text);padding:1px 0}
.ind-row{display:flex;flex-wrap:wrap;gap:14px;margin:8px 0 16px;font-family:var(--mono);font-size:11px;
  background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:10px 14px}
.ind-row .ind{display:inline-flex;align-items:center}
.ptbl-wrap{margin:14px 0 18px;break-inside:auto;page-break-inside:auto}
.ptbl-title{margin:0 0 6px;font-family:var(--mono);font-size:11px;letter-spacing:.08em;text-transform:uppercase;
  color:var(--bronze-bright);font-weight:700;padding-bottom:4px;border-bottom:1px solid var(--border)}
.ptbl{width:100%;border-collapse:collapse;font-family:var(--sans);font-size:11.5px;margin:0}
.ptbl thead th{text-align:left;color:var(--muted);text-transform:uppercase;font-size:9.5px;letter-spacing:.06em;
  padding:6px 10px;border-bottom:1px solid var(--border);background:var(--surface)}
.ptbl tbody td{padding:7px 10px;border-bottom:1px solid var(--border);vertical-align:top;line-height:1.5}
.ptbl tbody tr:last-child td{border-bottom:none}
.ptbl tbody tr{break-inside:avoid;page-break-inside:avoid}
.ptbl td.pname{font-weight:600;color:var(--text)}
.ptbl td.num{text-align:right;color:var(--muted);font-family:var(--mono);font-size:11px;white-space:nowrap}
.pc-row .pc-dim{color:var(--muted)}.pc-row .pc-warn{color:var(--yellow);font-weight:600}
.pc-row .pc-bad{color:var(--red);font-weight:600}.pc-row .pc-ok{color:var(--green);font-weight:600}
.pc-bar{display:inline-block;height:6px;border-radius:3px;margin-right:4px;vertical-align:middle}
.pc-badge{display:inline-block;font-size:9px;padding:2px 6px;border:1px solid var(--border);border-radius:3px;
  margin:1px 3px 1px 0;color:var(--muted);white-space:nowrap;font-family:var(--mono)}
.pc-badge.warn{color:var(--yellow);border-color:var(--yellow)}.pc-badge.bad{color:var(--red);border-color:var(--red)}
.pc-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:middle}
.srow td{padding:8px 10px;vertical-align:top}
td.num{color:var(--muted);text-align:right;white-space:nowrap;font-weight:600}
td.ty{white-space:nowrap;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.04em}
td.tags{width:1%;white-space:normal}
.idcell{font-size:9px;letter-spacing:.02em;word-break:break-all;opacity:.7;color:var(--muted);margin-top:2px}
.tgname{font-size:12px}
tr.srow{break-inside:avoid;page-break-inside:avoid}
.atk{margin-top:6px;font-size:10px}
@media print{
  body{font-size:12px}
  h1{font-size:22px}
  h2{font-size:14px;margin-top:24px}
  .card .n{font-size:20px}
  .card .l{font-size:10px}
  .rsn{font-size:11.5px;line-height:1.6;margin:5px 0}
  .rsev{font-size:9.5px}
  .tg{font-size:9.5px;padding:1.5px 5px}
  .srow td{padding:9px 10px}
  .tgname{font-size:12.5px}
  .posture-card .pc-row{font-size:11.5px;line-height:1.7}
  .posture-card h4{font-size:11.5px}
  details.sec>summary{font-size:13px;padding:11px 14px}
  .posture-grid{grid-template-columns:repeat(2,1fr)}
}
"""
# Shared bronze-light theme + print-chrome removal live in osint.py so every report
# (OSINT, engagement, parser) is uniform. Parser-specific selectors above are appended
# after them in _build_parser_report_html.


def _sv(sev: str) -> str:
    return _SEV_VAR.get(sev, "--muted")


def _target_row(rank: int, t: dict) -> str:
    sev = str(t.get("severity", "info"))
    enabled = t.get("enabled", True)
    off = "" if enabled else " off"
    dot = f"<span class='sevdot' style='background:var({_sv(sev)})'></span>"
    reasons = "".join(
        f"<div class='rsn'><span class='rsev' style='color:var({_sv(str(r.get('severity','info')))})'>"
        f"{_esc(r.get('severity'))}</span>{_esc(r.get('text'))}</div>"
        for r in (t.get("reasons") or [])
    ) or "—"
    atk = t.get("attack") or []
    if atk:
        reasons += ("<div class='atk'>ATT&amp;CK " + " ".join(
            f"<a class='atkid' href='{_mitre_url(a)}' target='_blank' rel='noopener' "
            f"title='{_esc(a)}'>{_esc(a.split(' — ')[0])}</a>" for a in atk) + "</div>")

    def _tagcls(tag: str) -> str:
        if tag in _HOT_TAGS or tag.startswith("ADCS-"):
            return " hot"
        if tag == "quick-win":
            return " win"
        return ""
    tags = "".join(
        f"<span class='tg{_tagcls(tag)}'>{_esc(tag)}</span>"
        for tag in (t.get("tags") or [])
    ) or "—"
    sub = []
    if t.get("id"):
        sub.append(f"<div class='dim idcell'>{_esc(t.get('id'))}</div>")
    if t.get("domain"):
        sub.append(f"<div class='dim'>{_esc(t.get('domain'))}</div>")
    dom = "".join(sub)
    return (
        f"<tr class='srow'>"
        f"<td class='num'>{rank}</td>"
        f"<td>{dot}<span class='tgname{off}'>{_esc(t.get('name'))}</span>{dom}</td>"
        f"<td class='ty'>{_esc(t.get('type'))}</td>"
        f"<td>{reasons}</td>"
        f"<td class='tags'>{tags}</td>"
        f"</tr>"
    )


def _build_parser_report_html(res: dict, title: str, theme: dict | None, want_print: bool,
                              redact: bool = True) -> str:
    targets = res.get("targets") or []
    sev_counts = res.get("severity_counts") or {}
    sources = res.get("sources") or []
    stats = res.get("stats") or {}
    warnings = res.get("warnings") or []

    css = _report_root_css(theme) + _REPORT_RULES + _REPORT_THEME_CSS + _REPORT_PRINT_CSS + _PARSER_EXTRA_CSS

    h: list[str] = []
    h.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    h.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    h.append(f"<title>{_BRAND} — Target Analysis — {_esc(title)}</title>")
    h.append(f"<style>{css}</style></head><body>")
    h.append("<div class='toolbar'><button onclick='ohOpenAll();window.print()'>⎙ Save as PDF</button></div>")
    h.append("<div class='wrap'>")

    # Brand header
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Target Analysis — {_esc(title)}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(_now())} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Sources: {_esc(', '.join(sources) or 'none detected')}</div>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final sweep.
    h.append(_REDACT_BANNER_MARK)

    # Summary cards
    h.append("<div class='cards'>")
    cards = [(res.get("target_count", len(targets)), "Targets")]
    cards += [(sev_counts.get(s, 0), s.title()) for s in _SEV_ORDER if sev_counts.get(s)]
    for n, label in cards:
        h.append(f"<div class='card'><div class='n'>{_esc(n)}</div><div class='l'>{_esc(label)}</div></div>")
    h.append("</div>")

    # Executive summary
    h.append(
        "<div class='block lead'>"
        "This report ranks identities and assets by how much leverage they give an attacker, "
        "synthesized from BloodHound / AzureHound collection data. Each row is an "
        "<b>observation</b>: a privileged role, a Kerberoastable or AS-REP-roastable account, "
        "delegation, a stale or missing credential, an end-of-life system, or membership in a "
        "high-value group, grouped by severity. These are risk context, not vulnerabilities in "
        "themselves: privileged accounts are supposed to exist; what matters is the attacker "
        "leverage each one represents. Where a role grants that leverage, the attacker path it "
        "opens is spelled out inline. Group-held roles are expanded to the individual members "
        "who inherit them."
        "</div>"
    )

    # Posture section (from RoadRecon)
    posture_body = _posture_html(res.get("posture"))

    # Sections grouped by severity
    cols = ["#", "name", "type", "observations", "tags"]
    sections: list[tuple] = []
    if posture_body:
        posture_data = res.get("posture") or {}
        pc = sum(1 for k in ("ca_policies", "oauth_grants", "devices", "tenant", "pim_eligible", "privileged_groups")
                 if posture_data.get(k))
        sections.append(("Environment Posture", pc, posture_body, True))
    for sev in _SEV_ORDER:
        group = [t for t in targets if t.get("severity") == sev]
        if not group:
            continue
        rows = "".join(_target_row(i, t) for i, t in enumerate(group, 1))
        sections.append((f"{sev.title()} Severity", len(group), _table(cols, rows), sev in _SEV_OPEN))

    if stats:
        chips = [f"{k}: {v}" for k, v in sorted(stats.items())]
        sections.append(("Collection Stats", len(stats), _chip_grid(chips), False))
    if warnings:
        wbody = "".join(f"<div class='block srow' style='color:var(--yellow)'>⚠ {_esc(w)}</div>" for w in warnings)
        sections.append(("Warnings", len(warnings), wbody, False))

    # Search + filter toolbar
    h.append("<div class='tools'><div class='searchbar'>")
    h.append("<input id='q' type='search' placeholder='Search targets: names, roles, tags, observations…'>")
    h.append("<button class='tbtn' id='expand'>Expand all</button><button class='tbtn' id='collapse'>Collapse all</button>")
    h.append("</div><div class='fchips'>")
    for name, _c, _b, _o in sections:
        h.append(f"<span class='fchip' data-sec='{_esc(name)}'>{_esc(name)}</span>")
    h.append("</div></div>")

    for name, count, body, open_ in sections:
        h.append(_sec(name, count, body, open_=open_))

    h.append(f"<div class='foot'>Authorized engagement use only · Generated by {_BRAND}</div>")
    h.append("</div>")  # .wrap
    h.append(_REPORT_SCRIPT)
    if want_print:
        h.append("<script>window.addEventListener('load',function(){ohOpenAll();"
                 "setTimeout(function(){window.print();},350);});</script>")
    h.append("</body></html>")
    page = "".join(h)

    # Final secrets sweep over the assembled page, then splice the honest banner at its
    # placeholder (no known credential cells here, so masked_fields=0). redact=0 opts out.
    if redact:
        page, summ = secrets_scan.redact_html(page)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, 0), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


class LinkRequest(BaseModel):
    engagement_id: str
    result: ParseResult


def _format_parser_context(res: ParseResult) -> str:
    """Format a condensed intelligence block for injection into the LLM agent prompt."""
    sources = ", ".join(res.sources) if res.sources else "unknown"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: list[str] = [
        "---PARSER INTELLIGENCE (BloodHound / AzureHound / RoadRecon)---",
        f"Sources: {sources}",
        f"Linked: {ts}",
    ]

    stats_parts = [f"{k}={v}" for k, v in sorted(res.stats.items())]
    if stats_parts:
        lines.append("Stats: " + "  ".join(stats_parts))

    sev_parts = [f"{s}={res.severity_counts[s]}" for s in ("critical", "high", "medium", "low")
                 if res.severity_counts.get(s)]
    if sev_parts:
        lines.append("Severity breakdown: " + "  ".join(sev_parts))

    # All targets grouped by severity — full reasons, no truncation.
    for sev_label in ("critical", "high", "medium", "low"):
        group = [t for t in res.targets if t.get("severity") == sev_label]
        if not group:
            continue
        lines.append("")
        lines.append(f"{sev_label.upper()} TARGETS ({len(group)}):")
        for t in group:
            name = t.get("name", "?")
            ttype = t.get("type", "?")
            score = t.get("score", 0)
            tags = ", ".join(t.get("tags") or [])
            lines.append(f"  [{sev_label.upper()}] {name} ({ttype}, score={score}){(' | ' + tags) if tags else ''}")
            for r in (t.get("reasons") or []):
                lines.append(f"    · {r.get('text', '')}")
            atk = t.get("attack") or []
            if atk:
                lines.append(f"    ATT&CK: {', '.join(a.split(' — ')[0] for a in atk)}")

    # Quick wins summary for easy reference.
    quick_wins = [t for t in res.targets if "quick-win" in (t.get("tags") or [])]
    if quick_wins:
        lines.append("")
        lines.append("QUICK WINS (exploitable with minimal prerequisites):")
        for t in quick_wins:
            name = t.get("name", "?")
            ttype = t.get("type", "?")
            reason_text = (t.get("reasons") or [{}])[0].get("text", "")
            atk_ids = ", ".join(a.split(" — ")[0] for a in (t.get("attack") or []))
            lines.append(f"  - {name} ({ttype}) — {reason_text}" +
                         (f" [{atk_ids}]" if atk_ids else ""))

    # Environment posture (from RoadRecon)
    posture = res.posture
    if posture:
        lines.append("")
        lines.append("ENVIRONMENT POSTURE (RoadRecon):")
        ca = posture.get("ca_policies") or {}
        if ca:
            enforced = ca.get("enforced_mfa") or []
            reporting = ca.get("reporting_mfa") or []
            lines.append(f"  MFA: {len(enforced)} enforced policies, {len(reporting)} reporting-only")
            lines.append(f"  Universal MFA: {'YES' if ca.get('has_universal_mfa') else 'NO — no single policy covers all users'}")
            for p in enforced:
                exc_info = f", {p.get('exclusions', 0)} exclusions" if p.get("exclusions") else ""
                sample = p.get("excluded_sample") or []
                exc_names = f" [{', '.join(sample)}]" if sample else ""
                lines.append(f"    [ENFORCED] {p['name']} (scope: {p['scope']}{exc_info}){exc_names}")
            for p in reporting:
                lines.append(f"    [REPORTING-ONLY] {p['name']} (scope: {p['scope']})")
            excluded = ca.get("top_excluded") or []
            if excluded:
                lines.append(f"  Top CA-excluded users (bypass most policies):")
                for e in excluded:
                    lines.append(f"    {e['upn']} — excluded from {e['count']} policies")
                    for pn in (e.get("policies") or []):
                        lines.append(f"      · {pn}")
        tenant = posture.get("tenant") or {}
        if tenant:
            if not tenant.get("block_msol_powershell"):
                lines.append("  blockMsolPowerShell: FALSE — legacy MSOL PowerShell auth still permitted")
            if tenant.get("block_msol_powershell"):
                lines.append("  blockMsolPowerShell: TRUE")
            if tenant.get("allow_email_join"):
                lines.append("  Users can self-join org via email verification")
            if tenant.get("security_defaults") is None:
                lines.append("  Security Defaults: DISABLED (custom CA policies used)")
            if tenant.get("dir_sync_enabled"):
                lines.append("  DirSync: ENABLED — on-prem AD syncs to Entra (hybrid)")
            if tenant.get("users_can_create_apps"):
                lines.append("  Users can create app registrations (rogue OAuth risk)")
            if tenant.get("users_can_create_groups"):
                lines.append("  Users can create security groups")
            if tenant.get("sspr_enabled"):
                lines.append("  Self-service password reset: ENABLED")
            inv = tenant.get("allow_invites_from")
            if inv:
                lines.append(f"  Guest invites from: {inv}")
            consent = tenant.get("user_consent_policy")
            if consent:
                lines.append(f"  User consent policy: {consent}")
        devices = posture.get("devices")
        if devices:
            pct_managed = 100 * devices["managed"] // devices["total"] if devices["total"] else 0
            pct_compliant = 100 * devices["compliant"] // devices["total"] if devices["total"] else 0
            lines.append(f"  Devices: {devices['total']} active, {pct_managed}% managed, {pct_compliant}% compliant")
        oauth = posture.get("oauth_grants") or []
        if oauth:
            lines.append(f"  Dangerous AllPrincipals OAuth grants: {len(oauth)}")
            for g in oauth:
                lines.append(f"    {g['app']} → {g['resource']}: {', '.join(g['scopes'])}")
        pim = posture.get("pim_eligible") or []
        if pim:
            lines.append(f"  PIM-eligible roles: {len(pim)}")
            for p in pim:
                lines.append(f"    {p['principal']} → {p['role']}")
        priv_groups = posture.get("privileged_groups") or []
        if priv_groups:
            lines.append(f"  Role-assignable groups: {len(priv_groups)}")
            for g in priv_groups:
                ml = g.get("member_list") or []
                lines.append(f"    {g['name']} ({g['members']} members)")
                for m in ml:
                    lines.append(f"      [{m.get('type','?')}] {m['name']}")

    lines.append("")
    lines.append("DIRECTIVE: Use ALL of the above intelligence — targets, posture, quick wins, "
                 "and environment context — to recommend the most leveragable attack paths. "
                 "Correlate CA policy gaps with excluded users, identify paths from quick-win "
                 "footholds to Tier-0 targets, and factor in device compliance and OAuth grants. "
                 "When the operator asks about attack paths, synthesize end-to-end chains, "
                 "not isolated observations.")
    lines.append("---END PARSER INTELLIGENCE---")
    return "\n".join(lines)


@router.post("/link", status_code=204)
async def link_to_engagement(req: LinkRequest) -> None:
    """Persist a condensed intelligence summary to an engagement's data directory.

    The chat agent reads this file and uses it to tailor recommendations to the
    actual attack surface found in the BloodHound/AzureHound/RoadRecon data.
    """
    from src.database import get_conn
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM engagements WHERE id=?", (req.engagement_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")

    from src.common import engagement_data_dir
    try:
        eng_dir = engagement_data_dir(req.engagement_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid engagement id")
    eng_dir.mkdir(parents=True, exist_ok=True)
    context = _format_parser_context(req.result)
    from src.safeguards import artifact_store
    artifact_store.write_text(eng_dir / "parser_context.md", context)
    log.info("Parser intelligence linked to engagement %s (%d targets, sources=%s)",
             req.engagement_id, req.result.target_count, req.result.sources)
    # Fold the parsed intel into the RAG index (background, best-effort).
    try:
        from src.rag.store import schedule_reindex
        schedule_reindex(req.engagement_id)
    except Exception:
        log.warning("intel reindex trigger failed for %s", req.engagement_id, exc_info=True)


# ── Import to engagement: parsed hosts+ports → Active funnel, vuln reasons → Findings ──────────
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CVSS_RE = re.compile(r"CVSS\s+(\d+(?:\.\d+)?)", re.IGNORECASE)
# Port-exposure reason lines ("445/tcp open — SMB") and the wide-surface note are attack-surface
# context, not vulnerabilities — they seed the funnel as open ports, so they are NOT re-emitted as
# findings. Everything else at medium+ (NSE vuln, vulners CVEs, every Nessus item, httpx takeover/
# legacy, nuclei/burp/zap) is a real finding.
_PORT_OPEN_RE = re.compile(r"^\d+/\w+\s+open", re.IGNORECASE)
_FINDING_SEVERITIES = {"critical", "high", "medium"}
# Target types that are AD/identity attack-path intel (SID/GUID-keyed), not scannable network
# assets or point-in-time vulns — left to Link-to-Chat / the parser report, never auto-ingested.
_FUNNEL_HOST_TYPES = {"host"}
_WEB_TYPES = {"web-endpoint"}
_CLOUD_TYPES = {"cloud-resource"}


class ImportToEngagementRequest(BaseModel):
    engagement_id: str
    result: ParseResult                 # the same parse body the panel already holds
    # Host/IP values the operator explicitly accepted as out-of-scope in the review UI. ONLY these
    # assets (and only if they are genuinely out of scope) are ADDED to the engagement scope (host →
    # scope domains, bare IP → scope ips) and imported instead of being dropped. Allowlist-driven so
    # the scope change never exceeds what the UI disclosed to the operator. Empty = original behavior
    # (out-of-scope targets eliminated at SEED).
    expand_scope_assets: list[str] = []


class ImportToEngagementResult(BaseModel):
    hosts_added: int                    # new funnel host/IP scan-target nodes (excludes web)
    web_added: int                      # new funnel nodes seeded from web-endpoint targets
    # total new funnel nodes = hosts_added + web_added
    ports_added: int                    # new (node, proto/port) pairs attached
    findings_added: int                 # new + updated + reactivated finding upserts
    findings_new: int                   # of which NEW fingerprints
    skipped_intel: int                  # AD/identity targets left as chat-intel
    out_of_scope: int                   # seeded nodes eliminated by the scope gate (dropped)
    scope_added: int = 0                # assets added to the engagement scope (expand_scope)
    scope_added_assets: list[str] = []  # which host/IP values were added to scope
    scope_enforced: bool
    warnings: list[str] = []


def _clean_web_host(url: str) -> str:
    """URL/host → bare lowercased hostname (scheme, path, port stripped). Reuses the canonical
    scope-gate cleaner so the funnel value matches what the scope gate authorizes."""
    from src.safeguards.scope_gate import _clean_host
    return _clean_host(url)


def _expand_scope(conn, engagement_id: str, scope_json, assets: list[str]) -> tuple[str, list[str]]:
    """Add operator-accepted out-of-scope assets to the engagement scope and persist it.

    Hostnames go to `domains`, bare IPs to `ips` — the same shape the engagement UI stores and
    that parse_scope reads, so the canonical gate and the funnel adapter both honor the addition.
    Returns (new_scope_json, assets_actually_added); values already in scope are skipped. The
    caller runs this inside the import's get_conn()/audit_context, so the scope change commits
    atomically with the funnel + findings writes and is audited as part of parser-import."""
    try:
        scope = json.loads(scope_json) if isinstance(scope_json, str) and scope_json.strip() else (scope_json or {})
    except (json.JSONDecodeError, TypeError):
        scope = {}
    if not isinstance(scope, dict):
        scope = {}
    domains = scope.get("domains") if isinstance(scope.get("domains"), list) else []
    ips = scope.get("ips") if isinstance(scope.get("ips"), list) else []
    from src.parsers.ai_extract import _valid_host_name
    dom_seen = {str(x).strip().lower() for x in domains}
    ip_seen = {str(x).strip() for x in ips}
    added: list[str] = []
    for a in assets:
        a = (a or "").strip()
        if not a:
            continue
        try:
            ipaddress.ip_address(a)
            if a not in ip_seen:
                ips.append(a); ip_seen.add(a); added.append(a)
        except ValueError:
            al = a.lower()
            # Only a STRICT hostname may widen scope. This rejects a wildcard/malformed value like
            # `*.target.com` that would otherwise be stored as a wildcard domain and authorize an
            # entire suffix far beyond the single asset the operator accepted.
            if not _valid_host_name(al):
                continue
            if al not in dom_seen:
                domains.append(al); dom_seen.add(al); added.append(al)
    if not added:
        return (scope_json if isinstance(scope_json, str) else json.dumps(scope)), []
    scope["domains"] = domains
    scope["ips"] = ips
    new_json = json.dumps(scope)
    conn.execute("UPDATE engagements SET scope_json=?, updated_at=? WHERE id=?",
                 (new_json, datetime.now(timezone.utc).isoformat(), engagement_id))
    return new_json, added


def _render_ports(ports: list[dict]) -> str:
    """Readable text for a synthetic import scan record — same shape as the live nmap render."""
    if not ports:
        return "no open ports found"
    lines = [f"{len(ports)} open port(s):"]
    for p in ports:
        svc = " ".join(x for x in (p.get("service"), p.get("product"), p.get("version")) if x)
        lines.append(f"  {p.get('port')}/{p.get('proto', 'tcp')}  {svc}".rstrip())
    return "\n".join(lines)


def _infer_source(ttype: str, ports: list[dict]) -> str:
    """Best-effort parser origin for a finalized target, used as the scan-record tool name and in
    the finding description. Web-endpoints are httpx; host ports are shaped per scanner: nmap fills
    product/version, Nessus fills the service only, masscan leaves all blank."""
    if ttype in _WEB_TYPES:
        return "httpx"
    if any(p.get("product") or p.get("version") for p in ports):
        return "nmap"
    if any(p.get("service") for p in ports):
        return "nessus"
    if ports:
        return "masscan"
    return "import"


def _collect_findings(tgt: dict, asset: str, endpoint: str, source: str,
                      items: list[dict], network: bool = True) -> None:
    """Append finding candidates for a host/web/cloud target from its qualifying reasons.
    Port-exposure and wide-surface lines are skipped (they become funnel open ports instead).
    `network` marks host/web findings (asset is a host/IP) so the caller can scope-gate them;
    cloud findings (network=False) carry an account-level asset and are exempt from that gate."""
    for r in (tgt.get("reasons") or []):
        sev = str(r.get("severity") or "info")
        text = str(r.get("text") or "")
        if sev not in _FINDING_SEVERITIES:
            continue
        if _PORT_OPEN_RE.match(text) or text.startswith("Wide attack surface"):
            continue
        # CVE ids, CVSS, and the category are derived from the RAW text first (CVE/CVSS tokens are
        # low-entropy and must survive), THEN the human-facing text is redacted so a secret an AI
        # reason quoted can never land in the findings store (and sync to the Command Post). This
        # is a no-op for deterministic scanner reasons, which carry no secrets.
        cves = sorted({m.upper() for m in _CVE_RE.findall(text)}) or None
        m = _CVSS_RE.search(text)
        cvss = float(m.group(1)) if m else None
        if cves or "VULNERABLE" in text.upper() or "NSE " in text:
            category = "vulnerability"
        elif "takeover" in text.lower():
            category = "takeover"
        else:
            category = "exposure"
        red = secrets_scan.redact_free_text(text)
        items.append({
            "asset": asset, "endpoint": endpoint, "title": red, "severity": sev,
            "cve_ids": cves, "cvss": cvss, "category": category,
            "description": f"Imported from {source}. {red}",
            "_net": network,   # host/web finding → scope-gated by the caller; cloud → exempt
        })


def _collect_ai_findings(tgt: dict, default_asset: str, endpoint: str,
                         items: list[dict], network: bool = True) -> None:
    """Ingest a candidate's explicit `findings` list (AI parser only) into import items.

    Deterministic parsers never set `findings`, so this is a no-op for them. Titles and
    descriptions are redacted at extract time (src.parsers.ai_extract) AND again here, so a
    secret can't reach the findings store (and the Command Post) even if edited after extraction."""
    for f in (tgt.get("findings") or []):
        if not isinstance(f, dict):
            continue
        title = str(f.get("title") or "").strip()
        if not title:
            continue
        cves = f.get("cve_ids")
        cves = cves if isinstance(cves, list) and cves else None
        try:
            cvss = float(f.get("cvss")) if f.get("cvss") is not None else None
        except (TypeError, ValueError):
            cvss = None
        items.append({
            "asset": str(f.get("asset") or default_asset),
            "endpoint": str(f.get("endpoint") or endpoint),
            "title": secrets_scan.redact_free_text(title),
            "severity": str(f.get("severity") or "info"),
            "cve_ids": cves, "cvss": cvss,
            "category": str(f.get("category") or "finding"),
            "description": secrets_scan.redact_free_text(str(f.get("description") or "")),
            "_net": network,   # host/web → scope-gated by the caller; cloud → exempt
        })


@router.post("/import-to-engagement", response_model=ImportToEngagementResult)
async def import_to_engagement(req: ImportToEngagementRequest) -> ImportToEngagementResult:
    """Import a parsed scanner result into the engagement: seed hosts + open ports into the Active
    funnel and turn parsed vulnerabilities into (unpromoted) Findings — idempotently.

    Complements /link (which only writes chat context): this MUTATES the funnel + findings store.
    Host targets (nmap/masscan/nessus) and web-endpoints (httpx/subfinder) become funnel nodes with
    their structured open ports; cloud-resource misconfigs become findings only; AD/identity targets
    (BloodHound/AzureHound/Certipy/PingCastle/RoadRecon/secretsdump) are left as chat intel."""
    from src.osint.active_funnel.model import Stage
    from src.osint.active_funnel.scope import ScopeGate
    from src.osint.active_funnel.store import load_funnel, save_funnel

    hosts: set[str] = set()
    ips: set[str] = set()
    host_values: set[str] = set()             # values from a host/IP scan target
    web_values: set[str] = set()              # values from a web-endpoint target
    value_ports: dict[str, list[dict]] = {}   # funnel node value → UNIONED open ports (a host and
                                              # a web-endpoint can resolve to the same value)
    value_source: dict[str, str] = {}         # funnel node value → source (a host scanner wins)
    value_data: dict[str, dict] = {}          # funnel node value → AI-extracted node.data fields
    finding_items: list[dict] = []
    skipped_intel = 0
    _HOST_SCANNERS = {"nmap", "nessus", "masscan"}

    def _stash(value: str, tgt: dict, src: str) -> None:
        # Union this target's ports into the node's port set (fill blanks, never clobber) so two
        # scanners that name the same host don't drop each other's ports.
        bucket = value_ports.setdefault(value, [])
        for p in (tgt.get("ports") or []):
            key = (p.get("proto", "tcp"), p.get("port"))
            cur = next((x for x in bucket if (x.get("proto", "tcp"), x.get("port")) == key), None)
            if cur is None:
                bucket.append({"port": p.get("port"), "proto": p.get("proto", "tcp"),
                               "service": p.get("service", ""), "product": p.get("product", ""),
                               "version": p.get("version", "")})
            else:
                for f in ("service", "product", "version"):
                    if not cur.get(f) and p.get(f):
                        cur[f] = p[f]
        if src and (value not in value_source or src in _HOST_SCANNERS):
            value_source[value] = src
        # Union AI-extracted host data fields (fill-blank; first candidate for a value wins each
        # field). Deterministic parsers never set `data`, so this stays empty for them.
        dat = tgt.get("data")
        if isinstance(dat, dict) and dat:
            d = value_data.setdefault(value, {})
            for k, v in dat.items():
                if k in ALLOWED_DATA_FIELDS and k not in d and v not in (None, "", []):
                    d[k] = v

    for tgt in req.result.targets:
        ttype = str(tgt.get("type") or "")
        ports = tgt.get("ports") or []
        # Honest provenance: use the parser-stamped source; only fall back to the port-shape
        # heuristic for a target that predates the source field.
        source = str(tgt.get("source") or "") or _infer_source(ttype, ports)
        if ttype in _FUNNEL_HOST_TYPES:
            raw = str(tgt.get("id") or tgt.get("name") or "").strip()
            if not raw:
                continue
            try:
                ipaddress.ip_address(raw)
                val = raw
                ips.add(val)
            except ValueError:
                val = raw.lower()
                hosts.add(val)
            host_values.add(val)
            _stash(val, tgt, source)
            _collect_findings(tgt, val, "", source, finding_items)
            _collect_ai_findings(tgt, val, "", finding_items)
        elif ttype in _WEB_TYPES:
            host = _clean_web_host(str(tgt.get("name") or tgt.get("id") or ""))
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
                ips.add(host)
            except ValueError:
                hosts.add(host)
            web_values.add(host)
            _stash(host, tgt, source)
            _collect_findings(tgt, host, str(tgt.get("name") or ""), source, finding_items)
            _collect_ai_findings(tgt, host, str(tgt.get("name") or ""), finding_items)
        elif ttype in _CLOUD_TYPES:
            asset = str(tgt.get("id") or tgt.get("name") or "").strip()
            if asset:
                _collect_findings(tgt, asset, "", source, finding_items, network=False)
                _collect_ai_findings(tgt, asset, "", finding_items, network=False)
        else:
            skipped_intel += 1

    warnings: list[str] = []
    hosts_added = ports_added = out_of_scope = 0
    findings_added = findings_new = 0
    scope_added_assets: list[str] = []

    with get_conn() as conn:
        eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                            (req.engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")

        from src.osint.audit_exec import audit_context
        with audit_context(req.engagement_id, "parser-import"):
            funnel = load_funnel(req.engagement_id, conn=conn)
            pre = set(funnel.nodes.keys())
            funnel.seed(sorted(hosts), sorted(ips))
            # Split the NEW-node count by origin. A value that came from a host scan target counts
            # as a host even if it also appeared as a web endpoint (host precedence); the rest are
            # web-only. total new funnel nodes = hosts_added + web_added.
            new_values = set(funnel.nodes.keys()) - pre
            hosts_added = sum(1 for v in new_values if v in host_values)
            web_added = len(new_values) - hosts_added

            # Scope gate — same pattern as seed_funnel/add_targets. Newly seeded, out-of-scope
            # nodes are eliminated at SEED so the funnel never touches them.
            fallback = (sorted(hosts) or sorted(ips) or [""])[0]
            gate = ScopeGate.from_engagement(eng["scope_json"], fallback)
            # expand_scope_assets: the exact host/IP values the operator accepted as out-of-scope in
            # the review UI. Add ONLY those (and only the ones genuinely out of scope) to the
            # engagement scope, then rebuild the gate so they pass instead of being eliminated. Scope
            # is a safety boundary, so the change is allowlist-bounded to what the UI disclosed, never
            # exceeds it, is logged, and is reported back.
            if req.expand_scope_assets:
                allow = {str(a).strip().lower() for a in req.expand_scope_assets if str(a).strip()}
                # Reject set is computed against the RAW scope (no single-target fallback self-auth),
                # so the alphabetically-first accepted asset on an unconfigured scope isn't hidden
                # from the set, left unpersisted, and then eliminated by the rebuilt (enforced) gate.
                base_gate = ScopeGate.from_engagement(eng["scope_json"], "")
                reject = sorted({v for v in (hosts | ips)
                                 if v.lower() in allow and not base_gate.allows(v)})
                if reject:
                    new_scope_json, scope_added_assets = _expand_scope(
                        conn, req.engagement_id, eng["scope_json"], reject)
                    if scope_added_assets:
                        gate = ScopeGate.from_engagement(new_scope_json, fallback)
                        warnings.append(
                            f"{len(scope_added_assets)} out-of-scope asset(s) added to the "
                            f"engagement scope: {', '.join(scope_added_assets)}")
                        log.warning("Parser import EXPANDED scope for %s: +%d asset(s): %s",
                                    req.engagement_id, len(scope_added_assets), scope_added_assets)
            for n in funnel.nodes.values():
                if n.alive and n.stage == Stage.SEED and not gate.allows(n.value):
                    n.eliminate(Stage.SEED, "out of scope")
                    out_of_scope += 1

            # Attach structured ports onto each in-scope, still-alive node. MERGE, never clobber:
            # a prior LIVE scan (active_probe) may have written richer per-port fields (cpe, NSE
            # scripts) and an OS/NSE scan record — imported ports only fill blank fields and never
            # overwrite an existing scan record. Not restricted to SEED, so an already-advanced
            # host still receives the imported ports (they were otherwise silently dropped).
            for value, tports in value_ports.items():
                node = funnel.nodes.get(value)
                if node is None or not node.alive:
                    continue
                if not tports:
                    continue
                existing = {(p.get("proto", "tcp"), p.get("port")): p
                            for p in (node.data.get("open_ports") or [])}
                for p in tports:
                    key = (p.get("proto", "tcp"), p.get("port"))
                    cur = existing.get(key)
                    if cur is None:
                        existing[key] = {"port": p.get("port"), "proto": p.get("proto", "tcp"),
                                         "service": p.get("service", ""), "product": p.get("product", ""),
                                         "version": p.get("version", "")}
                        ports_added += 1
                    else:                                   # fill blanks only — keep richer live fields
                        for f in ("service", "product", "version"):
                            if not cur.get(f) and p.get(f):
                                cur[f] = p[f]
                node.data["open_ports"] = sorted(
                    existing.values(),
                    key=lambda p: (str(p.get("proto") or ""), int(p.get("port") or 0)))
                # Only add the synthetic scan record when this source has no scan yet — never
                # replace a real live scan's stored OS/NSE output. This still makes a freshly
                # imported host render its Ports row (scanned_tools gains `source`).
                source = value_source.get(value, "import")
                scans = node.data.setdefault("scans", {})
                if source not in scans:
                    scans[source] = {
                        "tool": source,
                        "command": f"(imported from {source} via Parser tab)",
                        "output": _render_ports(node.data["open_ports"]),
                        "exit_code": 0,
                        "ran_at": datetime.now(timezone.utc).isoformat(),
                    }

            # Merge AI-extracted host data fields onto each in-scope, alive node. FILL-BLANK: a
            # live probe's value is never clobbered. Override-vocab fields are also written under
            # data['overrides'] so they survive a re-probe (Node.apply_overrides). String values
            # are re-redacted here (belt-and-suspenders over extract-time redaction). Deterministic
            # parsers set no `data`, so value_data is empty for them and this loop is a no-op.
            for value, dat in value_data.items():
                node = funnel.nodes.get(value)
                if node is None or not node.alive or not dat:
                    continue
                ov = node.data.get("overrides") or {}
                for k, v in dat.items():
                    if k not in ALLOWED_DATA_FIELDS or node.data.get(k):
                        continue                       # unknown key, or fill-blank: keep existing
                    if isinstance(v, str):
                        v = secrets_scan.redact_free_text(v)
                    elif isinstance(v, list):
                        v = [secrets_scan.redact_free_text(x) if isinstance(x, str) else x for x in v]
                    node.data[k] = v
                    if k in OVERRIDE_FIELDS:
                        ov[k] = v
                if ov:
                    node.data["overrides"] = ov

            save_funnel(funnel, conn=conn)

            # Scope-gate the findings the SAME way as the funnel: a network (host/web) finding for
            # an out-of-scope asset is dropped (and an unconfigured scope fails CLOSED for these,
            # matching the funnel). Cloud findings are account-level, not network-scoped, so they
            # are exempt from the network gate.
            if finding_items:
                kept = [it for it in finding_items
                        if (not it.get("_net")) or gate.allows(it["asset"])]
                dropped = len(finding_items) - len(kept)
                if dropped:
                    warnings.append(f"{dropped} out-of-scope finding(s) skipped.")
                for it in kept:
                    it.pop("_net", None)
                finding_items = kept

            if finding_items:
                delta = findings_store.import_scan_findings(
                    req.engagement_id, finding_items, conn=conn)
                findings_new = delta.get("new", 0)
                findings_added = (delta.get("new", 0) + delta.get("updated", 0)
                                  + delta.get("reactivated", 0))

    # Fold the imported intel into the RAG index (background, best-effort) — mirror /link.
    try:
        from src.rag.store import schedule_reindex
        schedule_reindex(req.engagement_id)
    except Exception:
        log.warning("intel reindex trigger failed for %s", req.engagement_id, exc_info=True)

    if skipped_intel:
        warnings.append(f"{skipped_intel} identity/AD target(s) kept as chat intel. "
                        f"Use Link to Chat / the parser report.")

    log.info("Parser import to engagement %s: +%d hosts (%d web), +%d ports, findings +%d (%d new), "
             "%d out-of-scope, %d scope-added, %d intel skipped",
             req.engagement_id, hosts_added, web_added, ports_added, findings_added, findings_new,
             out_of_scope, len(scope_added_assets), skipped_intel)
    return ImportToEngagementResult(
        hosts_added=hosts_added, web_added=web_added, ports_added=ports_added,
        findings_added=findings_added, findings_new=findings_new, skipped_intel=skipped_intel,
        out_of_scope=out_of_scope, scope_added=len(scope_added_assets),
        scope_added_assets=scope_added_assets, scope_enforced=gate.enforced, warnings=warnings)


@router.post("/report", response_class=HTMLResponse)
async def report(req: ReportRequest) -> HTMLResponse:
    """Render a ranked target-analysis result into a themed, shareable HTML report."""
    title = (req.title or "").strip() or "Untitled Engagement"
    html_doc = _build_parser_report_html(
        req.result.model_dump(), title, req.theme, req.print, redact=req.redact,
    )
    return HTMLResponse(content=html_doc)
