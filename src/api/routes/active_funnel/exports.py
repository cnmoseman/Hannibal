"""Active-funnel exports — CSV / XLSX / HTML deliverables of the host cohort."""
from __future__ import annotations

import asyncio
import csv
import io

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from src.database import get_conn
from src.osint.active_funnel.store import load_funnel
from src.osint.active_funnel.xlsx_export import (
    EXPORT_SCOPES, build_workbook, escape_formula, filter_nodes,
)
from src.osint.active_funnel.html_export import build_html

from ._router import router
from ._common import _node_dict, _require_engagement

# Column order for the CSV export — stable and deliverable-friendly. Kept flat (one row
# per host) so it opens cleanly in Excel and Google Sheets with no post-processing.
_CSV_COLUMNS = [
    ("value", "host"), ("ntype", "type"), ("stage", "stage_reached"),
    ("alive", "alive"), ("selected", "selected"),
    ("ip", "ip"), ("hosting", "hosting"), ("net_org", "network_owner"), ("net_asn", "asn"),
    ("cdn_name", "cdn"),
    ("scheme", "scheme"), ("http_status", "http_status"), ("web_ports", "web_ports"),
    ("title", "title"), ("server", "server"), ("technologies", "technologies"),
    ("score", "score"), ("score_breakdown", "score_breakdown"), ("findings", "findings"),
    ("screenshot", "screenshot"),
    ("eliminated_stage", "eliminated_stage"), ("eliminated_reason", "eliminated_reason"),
]


def _web_ports_str(ports) -> str:
    """All responding web ports as 'scheme:port→status' text, when a host answers on more than one
    (the scheme/http_status columns carry only the primary). Empty for single-port hosts — mirrors
    the Excel/HTML exports so the CSV shows a host's other ports too (e.g. 404 on :443 but 200 on :80)."""
    if not isinstance(ports, list) or len(ports) <= 1:
        return ""
    parts = []
    for p in ports:
        if isinstance(p, dict) and p.get("port"):
            st = p.get("http_status")
            parts.append(f"{p.get('scheme') or 'https'}:{p['port']}→{st if st is not None else '—'}")
    return ", ".join(parts)


def _csv_cell(value) -> str:
    """Flatten the richer node fields (lists, dicts, bools) into spreadsheet-friendly text.
    Every cell is passed through escape_formula so a target-derived value beginning with
    `= + - @` (or a tab/CR) can't execute as a formula when the CSV is opened in Excel/Sheets."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "yes" if value else "no"
    elif isinstance(value, list):
        text = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        # e.g. score_breakdown {"tls": 10, "waf": -5} -> "tls=10; waf=-5"
        text = "; ".join(f"{k}={v}" for k, v in value.items())
    else:
        text = str(value)
    return escape_formula(text)


@router.get("/{engagement_id}/export.csv")
async def export_funnel_csv(engagement_id: str, scope: str = "all"):
    """Funnel hosts in the chosen scope as a CSV the operator can open in Excel or import into
    Google Sheets. `scope` (shared with the Excel/HTML exports): selected | live | eliminated |
    all (default keeps every host, including eliminated ones with their drop stage/reason)."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([header for _, header in _CSV_COLUMNS])
    # filter_nodes already orders alive/selected first, then the rest — actionable rows lead.
    for node in filter_nodes(funnel, scope):
        d = _node_dict(node)
        d["web_ports"] = _web_ports_str(node.data.get("ports"))
        writer.writerow([_csv_cell(d.get(key)) for key, _ in _CSV_COLUMNS])

    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="active_hosts_{scope}_{safe}.csv"'},
    )


@router.get("/{engagement_id}/export.xlsx")
async def export_funnel_xlsx(engagement_id: str, scope: str = "all", shots_only: bool = False):
    """Funnel hosts in the chosen scope as an .xlsx with each gowitness screenshot
    embedded in its row — a self-contained, emailable deliverable (the image bytes live
    inside the file, so a recipient sees them offline). `scope` selects which hosts go in:
    selected | live | eliminated | all."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    # Building the workbook does image decode/resize + zip writes — offload off the loop.
    data = await asyncio.to_thread(build_workbook, funnel, engagement_id,
                                   scope=scope, shots_only=shots_only)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([data]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":
                 f'attachment; filename="active_hosts_{scope}_{safe}.xlsx"'},
    )


@router.get("/{engagement_id}/export.html")
async def export_funnel_html(engagement_id: str, scope: str = "all", shots_only: bool = False,
                             accent: str | None = None):
    """Funnel hosts in the chosen scope as a single self-contained interactive HTML file:
    mirrors the live Active tab's columns/format, Hannibal-branded, with data embedded
    inline and screenshots as base64 data-URIs, so it sorts/filters/expands and shows
    screenshots offline with no dependency on a running Hannibal. `scope`:
    selected | live | eliminated | all. `accent` = the operator's theme hex (validated)."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        row = conn.execute("SELECT name FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    title = (row["name"] if row and row["name"] else engagement_id)

    # Base64-embedding screenshots is CPU/IO — offload off the event loop.
    doc = await asyncio.to_thread(build_html, funnel, engagement_id, scope=scope,
                                  shots_only=shots_only, title=title, accent=accent)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([doc.encode("utf-8")]),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="active_hosts_{scope}_{safe}.html"'},
    )


