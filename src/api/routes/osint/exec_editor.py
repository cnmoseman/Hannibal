"""OSINT API — AI editor for the Executive report (chat-driven overrides)."""
from __future__ import annotations

import asyncio
import html
import json
import logging
import re
from pathlib import Path
from typing import Optional

from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.osint.dorks import normalize_category, normalize_severity
from src.osint.report_overrides import (load_overrides, load_history, save_overrides,
                                        reset_overrides, clean_overrides)
from src.api.routes.report_common import _norm_url
from src.api.routes.exec_report import _build_exec_report_html, _collect_dork_items
from ._common import _SSE_HEADERS, _sse
from ._router import router

log = logging.getLogger(__name__)


# ── AI report editor (OSINT Executive report) ────────────────────────────────────
# Chat-driven, non-destructive editing of the executive deliverable. The LLM returns a
# complete overrides object each turn; we validate it against the report's real section
# list and persist it. Edits never touch osint_findings — see report_overrides.py.

_EXEC_INSTRUCTIONS_PATH = Path(__file__).resolve().parents[4] / "config" / "exec_report_instructions.md"
_EXEC_INSTRUCTIONS_DEFAULT = (
    "You are an editing assistant for the OSINT Executive report. Make changes only by "
    "returning non-destructive overrides; never invent data. Respond with ONLY a JSON "
    'object: {"overrides": {...}, "reply": "<short>", "need": false}. Allowed override '
    "keys: title, summary_replace, summary_extra, hidden_sections, section_notes, "
    "added_findings, column_labels, finding_edits, table_edits. table_edits restructures a "
    "table: {\"<caption>\": {\"remove_columns\":[...], \"add_columns\":[{\"header\":\"\",\"value\":\"\"}], "
    "\"remove_rows\":[<1-based>], \"add_rows\":[[\"cell\",...]]}}. Reference only section titles, "
    "table captions, columns, and finding links you are told exist. To add a finding you need "
    "its severity and category — if missing, set need:true and ask."
)


def _load_exec_instructions() -> str:
    try:
        return _EXEC_INSTRUCTIONS_PATH.read_text(encoding="utf-8")
    except OSError:
        return _EXEC_INSTRUCTIONS_DEFAULT


def _exec_report_surface(eng: dict, runs: list[dict], findings: list[dict],
                         overrides: dict | None = None,
                         include: set[str] | None = None) -> dict:
    """Section titles + table captions actually present in the rendered exec report.
    Built with NO overrides so the full catalog of editable sections/tables is always
    referenceable — used both to ground the editor LLM and to validate its output.

    `include` (a set of section-picker ids) scopes the surface to the currently-SELECTED
    sections, so the Scribe only sees/edits what the operator chose to include."""
    page = _build_exec_report_html(eng, runs, findings, overrides=overrides or {},
                                   include=include)
    secs = [html.unescape(t).strip()
            for t in re.findall(r"<section class='xsec' id='xs\d+'><h2>\d+\.\s*([^<]+)</h2>", page)]
    caps = sorted({html.unescape(c).strip()
                   for c in re.findall(r"<tr class='tcap'><th colspan='\d+'>([^<]+)</th>", page)})
    # Per-table column headers (for table_edits add/remove-column references).
    table_headers: dict[str, list[str]] = {}
    for m in re.finditer(r"<tr class='tcap'><th colspan='\d+'>([^<]+)</th></tr><tr>(.*?)</tr>", page, re.DOTALL):
        cap = html.unescape(m.group(1)).strip()
        hs = [html.unescape(h).strip() for h in re.findall(r"<th>([^<]*)</th>", m.group(2))]
        table_headers.setdefault(cap, hs)
    # Editable auto-generated findings (dork + verified), keyed by link, for finding_edits.
    verified = [f for f in findings if f.get("source") == "dork_verified"]
    dorks = [f for f in findings if f.get("source") in ("dork", "dorks")]
    finds = [{"link": i["link"], "title": i["title"], "severity": i["severity"], "category": i["category"]}
             for i in _collect_dork_items(dorks, verified)]
    return {"sections": secs, "tables": caps, "findings": finds, "table_headers": table_headers}


def _validate_exec_overrides(ov: dict, surface: dict) -> dict:
    """Boundary validation of LLM-produced overrides: whitelist keys, drop references to
    sections/tables that do not exist, and clamp finding severity/category."""
    ov = clean_overrides(ov)
    secs = set(surface.get("sections") or [])
    caps = set(surface.get("tables") or [])
    if "hidden_sections" in ov:
        ov["hidden_sections"] = [s for s in ov["hidden_sections"] if s in secs]
        if not ov["hidden_sections"]:
            ov.pop("hidden_sections")
    if "section_notes" in ov:
        ov["section_notes"] = {k: v for k, v in ov["section_notes"].items() if k in secs and v}
        if not ov["section_notes"]:
            ov.pop("section_notes")
    if "column_labels" in ov:
        ov["column_labels"] = {cap: m for cap, m in ov["column_labels"].items()
                               if cap in caps and isinstance(m, dict) and m}
        if not ov["column_labels"]:
            ov.pop("column_labels")
    if "added_findings" in ov:
        cleaned = []
        for it in ov["added_findings"]:
            if not isinstance(it, dict) or not (it.get("what_it_is") or it.get("link")):
                continue
            what, link = str(it.get("what_it_is", "")), str(it.get("link", ""))
            cleaned.append({**it,
                            "severity": normalize_severity(it.get("severity")),
                            "category": normalize_category(it.get("category"), what, link)})
        if cleaned:
            ov["added_findings"] = cleaned
        else:
            ov.pop("added_findings")
    if "finding_edits" in ov:
        # Match on the normalized link (apply path normalizes both sides too), so a
        # non-canonical link form from the LLM still validates instead of vanishing.
        known = {_norm_url(f["link"]) for f in (surface.get("findings") or [])}
        fe = {}
        for k, v in ov["finding_edits"].items():
            if _norm_url(k) not in known or not isinstance(v, dict):
                continue
            e = {}
            if v.get("hidden"):
                e["hidden"] = True
            if v.get("severity"):
                e["severity"] = normalize_severity(v["severity"])
            if v.get("text"):
                e["text"] = str(v["text"])
            if e:
                fe[k] = e
        if fe:
            ov["finding_edits"] = fe
        else:
            ov.pop("finding_edits")
    if "table_edits" in ov:
        te_out = {}
        for cap, spec in ov["table_edits"].items():
            if cap not in caps or not isinstance(spec, dict):
                continue
            clean: dict = {}
            if isinstance(spec.get("remove_columns"), list):
                rc = [str(x) for x in spec["remove_columns"] if str(x)]
                if rc:
                    clean["remove_columns"] = rc
            if isinstance(spec.get("add_columns"), list):
                ac = [{"header": str(c.get("header", "")), "value": str(c.get("value", ""))}
                      for c in spec["add_columns"] if isinstance(c, dict) and c.get("header")]
                if ac:
                    clean["add_columns"] = ac
            if isinstance(spec.get("remove_rows"), list):
                rr = [int(x) for x in spec["remove_rows"] if str(x).lstrip("-").isdigit()]
                if rr:
                    clean["remove_rows"] = rr
            if isinstance(spec.get("add_rows"), list):
                ar = [[str(x) for x in r] for r in spec["add_rows"] if isinstance(r, list)]
                if ar:
                    clean["add_rows"] = ar
            if clean:
                te_out[cap] = clean
        if te_out:
            ov["table_edits"] = te_out
        else:
            ov.pop("table_edits")
    return ov


def _exec_chat_system(instructions: str, current: dict, surface: dict) -> str:
    """Assemble the system prompt: steering instructions + the report's real editable
    surface + the analyst's edits so far."""
    secs = "\n- ".join(surface.get("sections") or ["(none)"])
    th = surface.get("table_headers") or {}
    if th:
        tbl_lines = "\n- ".join(f"{cap}  [columns: {', '.join(hdrs)}]" for cap, hdrs in th.items())
    else:
        tbl_lines = "\n- ".join(surface.get("tables") or ["(none)"])
    finds = surface.get("findings") or []
    find_lines = "\n- ".join(f"[{f['severity']}] {f['title']} — {f['link']}" for f in finds[:40]) or "(none)"
    return (f"{instructions}\n\n"
            "## Current report state\n"
            f"Sections present (reference these exact titles):\n- {secs}\n\n"
            "Tables (caption + current columns) — rename via column_labels, restructure via "
            f"table_edits:\n- {tbl_lines}\n\n"
            "Auto-generated findings you may edit via finding_edits (key = the link):\n"
            f"- {find_lines}\n\n"
            "Overrides applied so far (already in effect — do NOT repeat them):\n"
            f"{json.dumps(current, indent=2)}\n\n"
            "## How to answer (IMPORTANT — read carefully)\n"
            "Reply in TWO parts, in this exact order:\n"
            "1. A short plain-text sentence to the operator describing what you changed.\n"
            "2. A line containing exactly ===PATCH=== followed by a JSON object holding ONLY "
            "the override keys you are CHANGING this turn — a patch, not the whole set. For a "
            "dict field (column_labels, finding_edits, table_edits) include only the entries "
            "you touch; the rest are preserved. Set a key (or sub-key) to null to REMOVE that "
            "override. Small scalar/list fields (title, hidden_sections) should be given in "
            "full when changed. If nothing needs changing, use {} . If you need clarification, "
            'use {"need": true} and put your question in the plain-text part.\n'
            "Example:\n"
            "Renamed the first column and hid the appendix.\n"
            '===PATCH===\n{"column_labels": {"Host|Status": "Asset|State"}, '
            '"hidden_sections": ["Appendix"]}')


def _parse_chat_json(content: str) -> Optional[dict]:
    """Return the LAST top-level JSON object in `content`, or None.

    Models write prose (and sometimes a markdown ```json fence or an illustrative
    example object) and then the real patch LAST, so the final top-level object is
    the answer. Scanning each '{' with the raw decoder and skipping past a decoded
    object's span means: nested objects are kept whole, a decoy example earlier in
    the prose is superseded by the real patch, and a code fence / trailing commentary
    around the object is tolerated — none of which the old first-'{'..last-'}' span
    handled. (Unknown keys are whitelisted away later by clean_overrides, so even a
    stray example object can't corrupt the saved overrides.)"""
    content = (content or "").strip()
    decoder = json.JSONDecoder()
    last: Optional[dict] = None
    i, n = 0, len(content)
    while i < n:
        if content[i] != "{":
            i += 1
            continue
        try:
            data, end = decoder.raw_decode(content, i)   # idx form: no substring copy
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(data, dict):
            last = data
        i = end                                          # skip past this object's span
    return last


_PATCH_SENTINEL = "===PATCH==="


def _unwrap_patch(p: Optional[dict]) -> Optional[dict]:
    """Normalize a parsed answer to a flat patch. The new format is already flat (override
    keys at top level). A model that emits the old whole-object shape — everything nested
    under `overrides` — is unwrapped to the flat form so both work."""
    if not isinstance(p, dict):
        return None
    if isinstance(p.get("overrides"), dict):
        flat = dict(p["overrides"])
        if p.get("need") is not None:
            flat["need"] = p["need"]
        return flat
    return p


def _split_reply_patch(full: str) -> tuple[str, Optional[dict]]:
    """Split a scribe answer into (reply_text, patch_dict). The model is asked to write a
    plain-text reply, then `===PATCH===`, then a JSON patch. Falls back gracefully: if there
    is no sentinel we parse a JSON object anywhere (old whole-object format), and its `reply`
    field becomes the reply text."""
    if _PATCH_SENTINEL in full:
        reply, _, tail = full.partition(_PATCH_SENTINEL)
        return reply.strip(), _unwrap_patch(_parse_chat_json(tail))
    parsed = _parse_chat_json(full)
    if parsed is not None:
        return str(parsed.get("reply", "")).strip(), _unwrap_patch(parsed)
    return full.strip(), None


def _merge_override_patch(current: dict, patch: dict) -> dict:
    """Apply a patch to the current overrides. Top-level dict values merge one level deep
    (so `finding_edits: {link: {...}}` updates just that entry); everything else replaces.
    A null value removes the key (or, inside a dict field, the sub-key) — lets the scribe
    undo an edit without re-sending the whole set."""
    import copy
    merged = copy.deepcopy(current) if isinstance(current, dict) else {}
    for k, v in (patch or {}).items():
        if k in ("reply", "need"):
            continue
        if v is None:
            merged.pop(k, None)
        elif isinstance(v, dict) and isinstance(merged.get(k), dict):
            for sk, sv in v.items():
                if sv is None:
                    merged[k].pop(sk, None)
                else:
                    merged[k][sk] = sv
            if not merged[k]:
                merged.pop(k, None)
        else:
            merged[k] = v
    return merged


async def _stream_model(msgs):
    """Yield text chunks from the chat model, preferring native streaming and falling back
    to a single buffered call for providers that don't stream (e.g. some local wrappers)."""
    from src.llm.provider import get_chat_model
    model = get_chat_model()
    got = False
    try:
        async for chunk in model.astream(msgs):
            c = getattr(chunk, "content", "")
            if isinstance(c, list):
                c = "".join(str(x) for x in c)
            if c:
                got = True
                yield c
    except Exception:
        if got:
            raise                       # already mid-stream; don't double-emit
        resp = await asyncio.to_thread(model.invoke, msgs)
        c = getattr(resp, "content", resp)
        yield c if isinstance(c, str) else str(c)


class ExecChatRequest(BaseModel):
    engagement_id: str
    message: str
    history: list[dict] = []
    sections: list[str] | None = None   # section-picker ids currently selected (None = all)


class InstructionsRequest(BaseModel):
    content: str


@router.post("/exec-report/chat")
async def exec_report_chat(req: ExecChatRequest):
    """One editing turn, STREAMED. The LLM writes a plain-text reply (streamed to the UI as
    it types) then a JSON PATCH of only the override keys it changes. The patch is merged
    into the current overrides, validated, and persisted. Streams SSE events:
    {type: reply, delta} … then {type: done, reply, need, changed} or {type: error}."""
    from langchain_core.messages import SystemMessage, HumanMessage, AIMessage

    with get_conn() as conn:
        eng = conn.execute("SELECT * FROM engagements WHERE id=?", (req.engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            # Exclude recon-only modes (attribution): the Findings-Report editor previews the same
            # scan set as the report, not the recon engine's internal phase rows.
            f"SELECT * FROM osint_runs WHERE engagement_id=?{EXCLUDE_RECON_REPORT_MODES_SQL} "
            "ORDER BY started_at DESC",
            (req.engagement_id,)).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (req.engagement_id,)).fetchall()

    eng_d, runs_d = dict(eng), [dict(r) for r in runs]
    finds_d = [dict(f) for f in findings]
    current = load_overrides(req.engagement_id)
    # Validate against the FULL surface so edits the operator made to now-deselected sections
    # survive; ground the LLM on the SELECTED-sections view so it only touches what's chosen.
    include = {s.strip() for s in (req.sections or []) if s and s.strip()} or None
    surface = _exec_report_surface(eng_d, runs_d, finds_d, {})
    view = (_exec_report_surface(eng_d, runs_d, finds_d, {}, include=include)
            if include is not None else surface)
    system = _exec_chat_system(_load_exec_instructions(), current, view)

    msgs = [SystemMessage(content=system)]
    for h in (req.history or [])[-12:]:
        content = str(h.get("content", ""))
        if h.get("role") == "assistant":
            msgs.append(AIMessage(content=content))
        elif h.get("role") == "user":
            msgs.append(HumanMessage(content=content))
    msgs.append(HumanMessage(content=req.message))

    async def event_stream():
        full = ""
        reply_sent = 0                       # chars of the reply already streamed
        try:
            async for piece in _stream_model(msgs):
                full += piece
                # The reply is everything before the patch sentinel. Don't stream a leading
                # JSON blob (a model that ignored the format and answered JSON-first).
                cut = full.find(_PATCH_SENTINEL)
                reply_portion = full if cut == -1 else full[:cut]
                if reply_portion.lstrip().startswith("{"):
                    continue             # looks like raw JSON — buffer, parse at the end
                if len(reply_portion) > reply_sent:
                    yield _sse({'type': 'reply', 'delta': reply_portion[reply_sent:]})
                    reply_sent = len(reply_portion)
        except Exception as exc:
            log.exception("exec-report chat LLM error")
            yield _sse({'type': 'error', 'error': f'LLM error: {exc}'[:200]})
            return

        reply, patch = _split_reply_patch(full)
        if patch is None:                    # no usable JSON — show the text, change nothing
            yield _sse({'type': 'done', 'reply': reply[:2000] or '(no response)', 'need': True, 'changed': False, 'overrides': current})
            return
        if bool(patch.get("need", False)):
            yield _sse({'type': 'done', 'reply': reply or 'Could you give me a bit more detail?', 'need': True, 'changed': False, 'overrides': current})
            return

        merged = _merge_override_patch(current, patch)
        new_ov = _validate_exec_overrides(merged, surface)
        history2 = (req.history or []) + [
            {"role": "user", "content": req.message},
            {"role": "assistant", "content": reply or "Done."},
        ]
        saved = save_overrides(req.engagement_id, new_ov, history=history2)
        yield _sse({'type': 'done', 'reply': reply or 'Done.', 'need': False, 'changed': True, 'overrides': saved})

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


@router.get("/exec-report/overrides/{engagement_id}")
async def exec_report_overrides(engagement_id: str):
    """Current overrides + persisted chat history (for the editor modal to reload)."""
    return {"overrides": load_overrides(engagement_id), "history": load_history(engagement_id)}


@router.post("/exec-report/reset/{engagement_id}")
async def exec_report_reset(engagement_id: str):
    """Clear all overrides + history — revert the exec report to its auto-generated form."""
    reset_overrides(engagement_id)
    return {"ok": True, "overrides": {}}


@router.get("/exec-report/instructions")
async def get_exec_instructions():
    """The global, hand-editable steering file for the report editor."""
    return {"content": _load_exec_instructions()}


@router.put("/exec-report/instructions")
async def put_exec_instructions(req: InstructionsRequest):
    _EXEC_INSTRUCTIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    _EXEC_INSTRUCTIONS_PATH.write_text(req.content, encoding="utf-8")
    return {"ok": True}
