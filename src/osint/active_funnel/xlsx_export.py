"""Excel (.xlsx) export of the active-recon funnel — one row per host, with the
host's gowitness screenshot embedded directly in its row.

Unlike the CSV export, the screenshot image bytes are written INTO the workbook
(an .xlsx is a zip; openpyxl stores the images inside it), so the file is fully
self-contained: save it, email it, and the recipient sees every screenshot
offline with no link back to this host and no network access. Screenshots are
downscaled to a thumbnail first so a many-host workbook stays small enough to
email.

Scope filters — which hosts go in — mirror the funnel's own host states:
  selected    only hand-picked / promoted hosts (node.selected)
  live        hosts that answered during Liveness (node.alive)
  eliminated  hosts dropped along the way (node.eliminated_stage set)
  all         every node in the funnel
"""
from __future__ import annotations

import io
import logging
import re
from pathlib import Path

from src.osint.screenshots import SHOT_ROOT   # data/screenshots/<engagement_id>/<file>

log = logging.getLogger(__name__)

EXPORT_SCOPES = ("selected", "live", "eliminated", "all")

# (row key, column header). Flat, one row per host, deliverable-friendly — mirrors the
# CSV export's columns. The screenshot is appended separately as an embedded image.
_COLUMNS: list[tuple[str, str]] = [
    ("value", "Host"), ("ntype", "Type"), ("stage", "Stage reached"),
    ("alive", "Alive"), ("selected", "Selected"),
    ("ip", "IP"), ("hosting", "Hosting"), ("net_org", "Network owner"), ("net_asn", "ASN"),
    ("cdn_name", "CDN"),
    ("scheme", "Scheme"), ("http_status", "HTTP status"), ("web_ports", "Web ports"),
    ("title", "Title"), ("server", "Server"), ("technologies", "Technologies"),
    ("fingerprints", "Products"),
    ("score", "Score"), ("score_breakdown", "Score breakdown"), ("findings", "Findings"),
    ("eliminated_stage", "Eliminated stage"), ("eliminated_reason", "Eliminated reason"),
]
_SHOT_HEADER = "Screenshot"

# Embedded-thumbnail bounding box (px). Downscaled from the full gowitness PNG so the
# workbook stays a few MB (emailable), not tens.
_THUMB_W = 480
_THUMB_H = 360


# CSV/spreadsheet formula-injection guard. A cell whose text begins with one of these lead
# chars is executed as a formula when opened in Excel/Sheets; prefix a single quote to
# neutralize it (the standard mitigation). Applied to every user/target-derived export cell.
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
# A plain number (incl. a negative like -5 or a thousands-grouped 1,234.5) is NOT a formula, so
# a leading + / - on a bare number must not be escaped — that would mangle legitimate values.
_PLAIN_NUMBER_RE = re.compile(r"^[+-]?\d[\d,]*(?:\.\d+)?$")


def escape_formula(text: str) -> str:
    """Neutralize a spreadsheet formula-injection payload by prefixing a single quote when the
    cell text starts with a dangerous lead char AND isn't just a plain number. Ordinary
    text/numbers are returned unchanged."""
    if text and text[0] in _FORMULA_TRIGGERS and not _PLAIN_NUMBER_RE.match(text):
        return "'" + text
    return text


def _flatten(value) -> str:
    """Render a node field as spreadsheet text (lists, dicts, bools flattened)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return "; ".join(f"{k}={v}" for k, v in value.items())
    return str(value)


def _row(n) -> dict:
    """The exportable fields for one funnel node (kept in this layer so the export
    doesn't depend on the API route's serializer)."""
    d = {
        "value": n.value,
        "ntype": n.ntype.value,
        "stage": n.stage.value,
        "alive": n.alive,
        "selected": n.selected,
        "eliminated_stage": n.eliminated_stage.value if n.eliminated_stage else None,
        "eliminated_reason": n.eliminated_reason,
    }
    for k in ("ip", "hosting", "net_org", "net_asn", "cdn_name", "scheme", "http_status",
              "title", "server", "technologies", "score", "score_breakdown", "screenshot"):
        if k in n.data:
            d[k] = n.data[k]
    fps = [f.get("product") for f in (n.data.get("fingerprints") or [])
           if isinstance(f, dict) and f.get("product")]
    if fps:
        d["fingerprints"] = fps
    # Every responding web port when a host answers on more than one (e.g. 404 on :443 but 200 on
    # :80) — the Scheme/HTTP-status columns show only the primary, so surface the rest as text.
    ports = n.data.get("ports")
    if isinstance(ports, list) and len(ports) > 1:
        parts = []
        for p in ports:
            if isinstance(p, dict) and p.get("port"):
                st = p.get("http_status")
                parts.append(f"{p.get('scheme') or 'https'}:{p['port']}→{st if st is not None else '—'}")
        if parts:
            d["web_ports"] = ", ".join(parts)
    nuclei = n.data.get("nuclei") or {}
    paths = n.data.get("paths") or []
    fuzz = n.data.get("fuzz") or []
    findings = int(nuclei.get("count") or 0) + len(paths) + len(fuzz)
    if findings:
        d["findings"] = findings
    return d


def filter_nodes(funnel, scope: str, *, shots_only: bool = False) -> list:
    """Nodes for the chosen scope, actionable rows first (alive, then selected, then name).
    An unknown scope falls back to 'all'."""
    nodes = list(funnel.nodes.values())
    if scope == "selected":
        nodes = [n for n in nodes if n.selected]
    elif scope == "live":
        nodes = [n for n in nodes if n.alive]
    elif scope == "eliminated":
        nodes = [n for n in nodes if n.eliminated_stage is not None]
    # "all" (and anything unrecognized) keeps every node.
    if shots_only:
        nodes = [n for n in nodes if n.data.get("screenshot")]
    return sorted(nodes, key=lambda n: (not n.alive, not n.selected, n.value))


def _thumbnail(path: Path, max_w: int = _THUMB_W, max_h: int = _THUMB_H):
    """Downscale a screenshot within (max_w, max_h). Returns (png_bytes, w, h), or None
    if the file is missing/unreadable — a bad image never breaks the export. Excel uses the
    small email-friendly default; the HTML export passes a larger box for a usable lightbox."""
    try:
        from PIL import Image
        from src.safeguards import artifact_store
        # Screenshots may be encrypted at rest — decrypt in memory before PIL. A plaintext (legacy)
        # file passes through; a missing file / locked vault (SecretsError) is swallowed below, so
        # the export degrades to no-thumbnail rather than erroring.
        raw = artifact_store.read_bytes(path)
        if raw is None:
            return None
        with Image.open(io.BytesIO(raw)) as im:
            im = im.convert("RGB")
            im.thumbnail((max_w, max_h))
            w, h = im.size
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            return buf.getvalue(), w, h
    except Exception:
        log.debug("screenshot thumbnail failed for %s", path, exc_info=True)
        return None


# ── styling ───────────────────────────────────────────────────────────────────
# Hannibal bronze title band + dark header, thin grid, and colour-coding that mirrors
# the HTML export (status by code, on-prem/cloud, findings, a priority colour-scale).
_BRONZE = "C8862B"
_HEADER_BG = "2B2620"
_TITLE_TXT = "231C13"
_WHITE = "FFFFFF"
_GRID = "D9D9D9"
_ELIM_FILL = "F3F2F0"
_ELIM_TXT = "9A9A9A"
_GREEN, _GREEN_FILL = "1E7D34", "E9F5EA"
_AMBER, _AMBER_FILL = "9A6A00", "FCF3DA"
_RED, _RED_FILL = "B23A2E", "FBE9E7"
_CLOUD = "8A8A8A"

# Per-column presentation. Width in char-units; wrap for long free-text; centre for short.
_WIDTHS = {"value": 30, "ntype": 6, "stage": 13, "alive": 7, "selected": 8, "ip": 15,
           "hosting": 10, "net_org": 22, "net_asn": 9, "cdn_name": 12, "scheme": 8, "http_status": 8,
           "web_ports": 26,
           "title": 32, "server": 20, "technologies": 26, "fingerprints": 22, "score": 7,
           "score_breakdown": 34, "findings": 8, "eliminated_stage": 14,
           "eliminated_reason": 26}
_WRAP = {"title", "technologies", "fingerprints", "score_breakdown", "eliminated_reason", "server", "net_org", "web_ports"}
_CENTER = {"ntype", "alive", "selected", "scheme", "http_status", "score", "findings"}
_NUMERIC = {"http_status", "score", "findings"}


def _fmt_breakdown(bd) -> str:
    """Score breakdown as readable per-line text (each signal on its own wrapped line)."""
    if isinstance(bd, list):
        parts = []
        for b in bd:
            if isinstance(b, dict) and "points" in b:
                pts, desc = b.get("points"), b.get("desc", "")
                sign = "+" if isinstance(pts, (int, float)) and pts >= 0 else ""
                parts.append(f"{sign}{pts} {desc}".strip())
            else:
                parts.append(str(b))
        return "\n".join(parts)
    if isinstance(bd, dict):
        return "\n".join(f"{k}: {v}" for k, v in bd.items())
    return _flatten(bd)


def build_workbook(funnel, engagement_id: str, *, scope: str = "all",
                   shots_only: bool = False) -> bytes:
    """Build the .xlsx (as bytes) for the funnel's hosts in `scope`, embedding each host's
    gowitness screenshot in its row. Styled: a bronze title band, a frozen dark header,
    colour-coded status / hosting / findings, a priority colour-scale, and muted eliminated
    rows. Runs synchronously (CPU/image work) — the caller should offload it to a thread."""
    from datetime import datetime, timezone
    from openpyxl import Workbook
    from openpyxl.drawing.image import Image as XLImage
    from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
    from openpyxl.formatting.rule import ColorScaleRule
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Active hosts"

    ncol = len(_COLUMNS)
    shot_col = ncol + 1
    shot_letter = get_column_letter(shot_col)
    side = Side(style="thin", color=_GRID)
    border = Border(left=side, right=side, top=side, bottom=side)
    elim_fill = PatternFill(fill_type="solid", fgColor=_ELIM_FILL)

    nodes = filter_nodes(funnel, scope, shots_only=shots_only)
    shot_dir = SHOT_ROOT / engagement_id

    # Row 1 — branded title band (merged across every column).
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    title = (f"ĦΔΠΠΙΒΔŁ     Active recon — {engagement_id}     ·     scope: {scope}"
             f"     ·     {len(nodes)} host(s)     ·     generated {generated}")
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=shot_col)
    tcell = ws.cell(row=1, column=1, value=title)
    tcell.fill = PatternFill(fill_type="solid", fgColor=_BRONZE)
    tcell.font = Font(bold=True, size=12, color=_TITLE_TXT)
    tcell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 26

    # Row 2 — column headers.
    hdr_fill = PatternFill(fill_type="solid", fgColor=_HEADER_BG)
    for col, (_, header) in enumerate(_COLUMNS, start=1):
        c = ws.cell(row=2, column=col, value=header)
        c.fill = hdr_fill
        c.font = Font(bold=True, size=10, color=_WHITE)
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = border
    sc = ws.cell(row=2, column=shot_col, value=_SHOT_HEADER)
    sc.fill = hdr_fill
    sc.font = Font(bold=True, size=10, color=_WHITE)
    sc.alignment = Alignment(horizontal="center", vertical="center")
    sc.border = border
    ws.row_dimensions[2].height = 26

    for key, _ in _COLUMNS:
        ws.column_dimensions[get_column_letter(1 + [k for k, _ in _COLUMNS].index(key))].width = _WIDTHS.get(key, 14)
    ws.column_dimensions[shot_letter].width = _THUMB_W / 7.0
    ws.freeze_panes = "B3"                            # keep the header rows AND the Host column

    row = 2
    for node in nodes:
        row += 1
        d = _row(node)
        alive = node.alive
        for col, (key, _) in enumerate(_COLUMNS, start=1):
            val = d.get(key)
            if key in _NUMERIC and isinstance(val, (int, float)) and not isinstance(val, bool):
                cell = ws.cell(row=row, column=col, value=val)
                cell.number_format = "0"
            elif key == "score_breakdown":
                cell = ws.cell(row=row, column=col, value=escape_formula(_fmt_breakdown(val)))
            else:
                cell = ws.cell(row=row, column=col, value=escape_formula(_flatten(val)))
            cell.border = border
            cell.alignment = Alignment(horizontal="center" if key in _CENTER else "left",
                                       vertical="top", wrap_text=key in _WRAP)
            font_kw: dict = {}
            if not alive:                            # eliminated → muted grey, no accents
                cell.fill = elim_fill
                font_kw["color"] = _ELIM_TXT
            elif key == "http_status" and isinstance(d.get("http_status"), int):
                s = d["http_status"]
                fill, txt = ((_GREEN_FILL, _GREEN) if s < 300 else
                             (_AMBER_FILL, _AMBER) if s < 400 else (_RED_FILL, _RED))
                cell.fill = PatternFill(fill_type="solid", fgColor=fill)
                font_kw.update(color=txt, bold=True)
            elif key == "hosting":
                h = (d.get("hosting") or "").lower()
                if h == "on-prem":
                    font_kw.update(color=_GREEN, bold=True)
                elif h == "cloud":
                    font_kw["color"] = _CLOUD
            elif key == "findings" and isinstance(d.get("findings"), int) and d["findings"] > 0:
                font_kw.update(color=_RED, bold=True)
            elif key == "value" and node.selected:
                font_kw["bold"] = True
            elif key == "selected" and node.selected:
                font_kw.update(color=_BRONZE, bold=True)
            cell.font = Font(size=10, **font_kw)

        shot = d.get("screenshot")
        thumb = _thumbnail(shot_dir / shot) if shot else None
        scell = ws.cell(row=row, column=shot_col)
        scell.border = border
        scell.alignment = Alignment(vertical="top", horizontal="center")
        if thumb:
            png, w, h = thumb
            img = XLImage(io.BytesIO(png))
            img.width, img.height = w, h
            ws.add_image(img, f"{shot_letter}{row}")
            ws.row_dimensions[row].height = h * 0.75          # px -> points
        else:
            scell.value = "—" if not shot else "(unavailable)"
            scell.font = Font(size=10, color=_ELIM_TXT)
            if not alive:
                scell.fill = elim_fill

    # Priority colour-scale over the ALIVE rows only (they sort to the top, so contiguous):
    # low scores calm green → high scores urgent red, on the fixed 0–100 EASM range.
    alive_count = sum(1 for n in nodes if n.alive)
    if alive_count:
        score_letter = get_column_letter(1 + [k for k, _ in _COLUMNS].index("score"))
        ws.conditional_formatting.add(
            f"{score_letter}3:{score_letter}{2 + alive_count}",
            ColorScaleRule(start_type="num", start_value=0, start_color="63BE7B",
                           mid_type="num", mid_value=50, mid_color="FFEB84",
                           end_type="num", end_value=100, end_color="F8696B"))

    ws.auto_filter.ref = f"A2:{get_column_letter(ncol)}{row}"

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
