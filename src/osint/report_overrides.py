"""Report-scoped override store for the AI report editor.

Overrides are non-destructive edits applied to a report ONLY at render time — they
never mutate `osint_findings` or any other report. Clearing a row reverts the report
to its auto-generated form. Currently only the OSINT Executive report
(`report_type='executive'`) is editable; the column is kept for future report kinds.

Override schema (all keys optional; see _build_exec_report_html for how each applies):
    title            str            — title-page heading
    summary_replace  str            — replace the Executive Summary prose
    summary_extra    str            — OR append a paragraph to the summary
    hidden_sections  list[str]      — section TITLEs to omit
    section_notes    {title: note}  — analyst note appended to a section
    added_findings   list[dict]     — analyst-authored findings (severity, category,
                                      what_it_is, link, evidence, recommend)
    column_labels    {caption: {orig_header: new_header}}  — table header RENAME only
    finding_edits    {key: {...}}   — edits to auto-generated findings (Tier 2)
    header_text      str            — running-header line (default "<brand> – <eng> Report")
    footer_left      str            — footer left text (default "© <year> <brand>")
    footer_center    str            — footer centre text (default = classification)
    page_numbers     bool           — show "Page N / M" on the footer (default True)
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from src.database import get_conn

log = logging.getLogger(__name__)

# Whitelisted top-level override keys mapped to their required value type. Anything
# else, or a value of the wrong type (e.g. an LLM returning a bare string where a list
# is expected), is dropped — keeping the render/validation paths crash-proof.
EXPECTED_TYPES: dict[str, type | tuple[type, ...]] = {
    "title": str, "summary_replace": str, "summary_extra": str,
    "hidden_sections": list, "added_findings": list,
    "section_notes": dict, "column_labels": dict, "finding_edits": dict,
    "table_edits": dict,
    "header_text": str, "footer_left": str, "footer_center": str,
    "page_numbers": bool,
}
ALLOWED_KEYS = set(EXPECTED_TYPES)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_overrides(engagement_id: str, report_type: str = "executive") -> dict:
    """Return the stored overrides dict for an engagement's report (``{}`` if none)."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT overrides_json FROM report_overrides "
            "WHERE engagement_id=? AND report_type=?",
            (engagement_id, report_type),
        ).fetchone()
    if not row:
        return {}
    try:
        data = json.loads(row["overrides_json"] or "{}")
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def load_history(engagement_id: str, report_type: str = "executive") -> list:
    """Return the persisted chat history (list of {role, content}); ``[]`` if none."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT history_json FROM report_overrides "
            "WHERE engagement_id=? AND report_type=?",
            (engagement_id, report_type),
        ).fetchone()
    if not row:
        return []
    try:
        data = json.loads(row["history_json"] or "[]")
    except (ValueError, TypeError):
        return []
    return data if isinstance(data, list) else []


def clean_overrides(raw: dict) -> dict:
    """Drop unknown top-level keys and null/empty values. Defensive boundary filter;
    deeper validation (valid section names, severity clamping) happens in the chat
    endpoint where the report's real section list is known."""
    if not isinstance(raw, dict):
        return {}
    out: dict = {}
    for k, expected in EXPECTED_TYPES.items():
        if k not in raw:
            continue
        v = raw[k]
        if v in (None, "", [], {}):
            continue
        if not isinstance(v, expected):   # wrong-typed LLM output → drop, don't crash
            continue
        out[k] = v
    return out


def save_overrides(engagement_id: str, overrides: dict,
                   history: list | None = None,
                   report_type: str = "executive") -> dict:
    """Persist overrides (and optionally chat history) for an engagement's report.
    Returns the cleaned overrides that were stored."""
    cleaned = clean_overrides(overrides)
    with get_conn() as conn:
        if history is None:
            conn.execute(
                "INSERT INTO report_overrides (engagement_id, report_type, overrides_json, updated_at) "
                "VALUES (?,?,?,?) "
                "ON CONFLICT(engagement_id, report_type) DO UPDATE SET "
                "overrides_json=excluded.overrides_json, updated_at=excluded.updated_at",
                (engagement_id, report_type, json.dumps(cleaned), _now()),
            )
        else:
            conn.execute(
                "INSERT INTO report_overrides "
                "(engagement_id, report_type, overrides_json, history_json, updated_at) "
                "VALUES (?,?,?,?,?) "
                "ON CONFLICT(engagement_id, report_type) DO UPDATE SET "
                "overrides_json=excluded.overrides_json, history_json=excluded.history_json, "
                "updated_at=excluded.updated_at",
                (engagement_id, report_type, json.dumps(cleaned), json.dumps(history), _now()),
            )
    return cleaned


def reset_overrides(engagement_id: str, report_type: str = "executive") -> None:
    """Clear all overrides (and history) for an engagement's report — reverts it to
    the auto-generated form."""
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM report_overrides WHERE engagement_id=? AND report_type=?",
            (engagement_id, report_type),
        )
