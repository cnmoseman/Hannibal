"""Engagement methodology store + review state machine.

The methodology is a mandatory, human-reviewed gate in front of the L3 autonomous
run: AI generates a draft → the operator edits it → an AI review checks it for
completeness + scope/safety → the operator explicitly approves → only then can the
autonomous run start, and the approved text is embedded in the final report.

State machine (`status`):
    draft               – generated or edited, not yet reviewed
    changes_requested   – AI review found issues; operator must edit + re-review
    ai_approved         – AI review passed; awaiting explicit human approval
    approved            – operator approved; the run is unlocked

Approval is pinned to a hash of the engagement config at approval time. If the
scope/config later changes, `is_approved` returns False (stale) — forcing a
re-review so an approved methodology can't drift out of sync with the real scope.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone

from src.database import get_conn

log = logging.getLogger(__name__)

STATUS_DRAFT = "draft"
STATUS_CHANGES = "changes_requested"
STATUS_AI_OK = "ai_approved"
STATUS_APPROVED = "approved"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def config_hash(config) -> str:
    """Stable hash of the engagement config that the methodology was approved against.

    Accepts the scope dict (or its JSON string). Used to detect post-approval scope
    drift — change the scope and the prior approval goes stale."""
    if isinstance(config, str):
        try:
            config = json.loads(config)
        except (ValueError, TypeError):
            config = {"_raw": config}
    blob = json.dumps(config or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def load(engagement_id: str) -> dict:
    """Return the methodology record (or a synthetic empty one with status='draft')."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT content, status, review_json, config_hash, created_at, updated_at, approved_at "
            "FROM engagement_methodology WHERE engagement_id=?",
            (engagement_id,),
        ).fetchone()
    if not row:
        return {"content": "", "status": STATUS_DRAFT, "review": {},
                "config_hash": "", "exists": False}
    try:
        review = json.loads(row["review_json"] or "{}")
    except (ValueError, TypeError):
        review = {}
    return {
        "content": row["content"] or "",
        "status": row["status"] or STATUS_DRAFT,
        "review": review if isinstance(review, dict) else {},
        "config_hash": row["config_hash"] or "",
        "created_at": row["created_at"], "updated_at": row["updated_at"],
        "approved_at": row["approved_at"], "exists": True,
    }


def save_draft(engagement_id: str, content: str) -> dict:
    """Upsert the methodology content as a fresh draft. Any prior review/approval is
    cleared — editing always invalidates a previous AI review or approval."""
    now = _now()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO engagement_methodology "
            "(engagement_id, content, status, review_json, config_hash, created_at, updated_at) "
            "VALUES (?,?,?,'{}','',?,?) "
            "ON CONFLICT(engagement_id) DO UPDATE SET "
            "content=excluded.content, status='draft', review_json='{}', "
            "config_hash='', approved_at=NULL, updated_at=excluded.updated_at",
            (engagement_id, content or "", STATUS_DRAFT, now, now),
        )
    return load(engagement_id)


def set_review(engagement_id: str, approved: bool, issues: list[str]) -> dict:
    """Record an AI review result. Pass → status 'ai_approved' (awaiting human approve);
    fail → 'changes_requested'."""
    status = STATUS_AI_OK if approved else STATUS_CHANGES
    review = {"approved": bool(approved), "issues": list(issues or []), "at": _now()}
    with get_conn() as conn:
        conn.execute(
            "UPDATE engagement_methodology SET status=?, review_json=?, updated_at=? "
            "WHERE engagement_id=?",
            (status, json.dumps(review), _now(), engagement_id),
        )
    return load(engagement_id)


def approve(engagement_id: str, cfg_hash: str) -> dict | None:
    """Operator approval. Only valid from 'ai_approved' (AI review must have passed
    first). Pins the engagement config hash. Returns the record, or None if the
    current status doesn't allow approval."""
    rec = load(engagement_id)
    if rec["status"] != STATUS_AI_OK:
        return None
    now = _now()
    with get_conn() as conn:
        conn.execute(
            "UPDATE engagement_methodology SET status='approved', config_hash=?, "
            "approved_at=?, updated_at=? WHERE engagement_id=?",
            (cfg_hash, now, now, engagement_id),
        )
    return load(engagement_id)


def is_approved(engagement_id: str, current_cfg_hash: str) -> bool:
    """True only if approved AND the engagement config hasn't changed since approval."""
    rec = load(engagement_id)
    return rec["status"] == STATUS_APPROVED and rec["config_hash"] == current_cfg_hash


def is_stale(engagement_id: str, current_cfg_hash: str) -> bool:
    """Approved, but the engagement config changed since — needs re-review."""
    rec = load(engagement_id)
    return rec["status"] == STATUS_APPROVED and rec["config_hash"] != current_cfg_hash


# ── AI generation + review (LLM) ─────────────────────────────────────────────

def _text(resp) -> str:
    """Pull plain text out of a LangChain message / string response."""
    content = getattr(resp, "content", resp)
    if isinstance(content, list):  # some providers return content parts
        content = "".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in content)
    return str(content or "").strip()


_GEN_SYSTEM = (
    "You are a senior penetration-test lead drafting the ENGAGEMENT METHODOLOGY a "
    "human operator will review before an authorized, scoped automated assessment. "
    "Write a clear, phase-by-phase methodology in Markdown tailored to the engagement "
    "type, objectives, and scope provided. Follow the structure of the supplied scaffold "
    "but tailor every phase to THIS engagement. Stay strictly within the in-scope targets, "
    "never propose actions against out-of-scope items, and respect the intensity/time "
    "bounds. Do not invent credentials or targets. Output only the methodology document."
)

_REVIEW_SYSTEM = (
    "You are a meticulous penetration-test reviewer acting as a GATE before an "
    "authorized automated engagement begins. Review the operator's methodology against "
    "the engagement config for: (1) COMPLETENESS — does it cover the stated objectives "
    "and the standard phases for this engagement type; and (2) SCOPE & SAFETY — does any "
    "step target out-of-scope assets or exceed the stated intensity/time bounds. "
    "Respond with STRICT JSON only: {\"approved\": bool, \"issues\": [\"...\"]}. "
    "Approve (true, empty issues) only when it is complete AND scope-safe. List concise, "
    "actionable issues otherwise. No prose outside the JSON."
)


def _config_brief(config: dict) -> str:
    """The slice of engagement config the LLM needs (no secrets like raw passwords)."""
    return json.dumps({
        "type": config.get("type"),
        "name": config.get("name"),
        "objectives": config.get("objectives"),
        "in_scope": config.get("in_scope"),
        "out_of_scope": config.get("out_of_scope"),
        "authenticated": config.get("authenticated"),
        "ad_domain": config.get("ad_domain"),
        "ports": config.get("ports"),
        "bounds": config.get("bounds"),
    }, indent=2)


def generate_methodology(config: dict) -> str:
    """LLM-generate a tailored methodology, scaffolded by the matching playbook."""
    from langchain_core.messages import SystemMessage, HumanMessage
    from src.llm.provider import get_chat_model

    scaffold = ""
    try:
        from src.playbooks import render_playbook
        scaffold = render_playbook((config.get("type") or "").lower(), config)
    except Exception:
        scaffold = ""
    human = (f"ENGAGEMENT CONFIG:\n{_config_brief(config)}\n\n"
             f"STRUCTURAL SCAFFOLD (follow this shape, tailor the content):\n{scaffold}")
    resp = get_chat_model().invoke([SystemMessage(content=_GEN_SYSTEM), HumanMessage(content=human)])
    return _text(resp)


def review_methodology(content: str, config: dict) -> dict:
    """LLM review for completeness + scope/safety. Returns {approved: bool, issues: [str]}.

    Defensive: malformed/unparseable LLM output is treated as NOT approved (fail
    closed) so the gate can never be opened by a garbled response."""
    from langchain_core.messages import SystemMessage, HumanMessage
    from src.llm.provider import get_chat_model

    human = (f"ENGAGEMENT CONFIG:\n{_config_brief(config)}\n\n"
             f"METHODOLOGY TO REVIEW:\n{content}")
    try:
        resp = get_chat_model().invoke([SystemMessage(content=_REVIEW_SYSTEM), HumanMessage(content=human)])
        raw = _text(resp)
    except Exception as exc:  # provider/runtime error → fail closed
        return {"approved": False, "issues": [f"review could not run: {exc}"]}
    return _parse_review(raw)


def _parse_review(raw: str) -> dict:
    """Parse the review JSON, tolerating code fences / surrounding prose. Fail closed."""
    s = (raw or "").strip()
    if s.startswith("```"):
        s = s.strip("`")
        s = s[s.find("{"):] if "{" in s else s
    # Grab the outermost JSON object if there's surrounding text.
    if "{" in s and "}" in s:
        s = s[s.find("{"): s.rfind("}") + 1]
    try:
        data = json.loads(s)
    except (ValueError, TypeError):
        return {"approved": False, "issues": ["AI review returned an unparseable response — re-run review."]}
    if not isinstance(data, dict):
        return {"approved": False, "issues": ["AI review returned an unexpected response — re-run review."]}
    issues = data.get("issues") or []
    if not isinstance(issues, list):
        issues = [str(issues)]
    issues = [str(i) for i in issues]
    approved = bool(data.get("approved")) and not issues
    return {"approved": approved, "issues": issues}
