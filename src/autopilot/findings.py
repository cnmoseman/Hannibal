"""Receipts-grounded findings + the autopilot run/findings store (ADR 0005).

`distill_finding` turns one step's raw output into a structured finding via the LLM, but
emits it only if the cited evidence actually appears in that output (cite-or-omit) — a
finding that can't point at real tool output is dropped. Findings persist in the `findings`
table tagged source='autopilot' + run_id so the dedicated report selects only an autonomous
run's results and curated reports can exclude them.
"""
from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from langchain_core.messages import HumanMessage, SystemMessage

from src.database import get_conn
from src.llm.provider import get_chat_model

log = logging.getLogger(__name__)

_SOURCE = "autopilot"

_FINDING_SYSTEM = (
    "You analyze the raw output of ONE security tool command and extract at most one "
    "finding. Respond with strict JSON only:\n"
    '{"found": bool, "title": str, "severity": "info|low|medium|high|critical", '
    '"target": str, "evidence": str, "description": str}\n'
    "Rules:\n"
    "- found=false if the output shows nothing noteworthy.\n"
    "- evidence MUST be a short verbatim quote copied from the output (your proof). Never "
    "invent it.\n"
    "- Keep title and description concise and factual."
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "")).strip().lower()


def evidence_supported(evidence: str, output: str) -> bool:
    """The cite-or-omit invariant: True only if the cited evidence quote actually appears in
    the tool's output (whitespace-insensitive). This is what keeps a finding tool-proven
    rather than model-asserted — a claim the raw output doesn't back is not a finding."""
    ev = (evidence or "").strip()
    return bool(ev) and _norm(ev) in _norm(output)


def _redact_secrets(text: str) -> str:
    """Mask secret-looking tokens in raw tool output before distillation. Lazy import so
    the secret-pattern set (and its http stack) load only when the autopilot actually
    distils. This is the single boundary that keeps a live secret scanner's stdout — or any
    tool that prints a credential — from being copied verbatim into a stored/synced finding."""
    from src.webscan.secret_scan import redact_text
    return redact_text(text or "")


def distill_finding(command: str, output: str, *, model=None) -> Optional[dict]:
    """Distill one finding from a step's output, or None. Cite-or-omit: the model's evidence
    quote must actually appear in `output`. The producing command is carried on the finding
    as provenance, so every finding traces to the exact command (and its audit entry)."""
    model = model or get_chat_model()
    output = _redact_secrets(output)  # boundary: raw secrets never reach the LLM, the evidence, the DB, or the CP sync
    user = f"COMMAND: {command}\n\nOUTPUT:\n{output}"
    try:
        resp = model.invoke([SystemMessage(content=_FINDING_SYSTEM),
                             HumanMessage(content=user)])
        content = resp.content if hasattr(resp, "content") else str(resp)
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError, TypeError, AttributeError) as exc:
        log.warning("Finding distillation unparseable: %s", exc)
        return None
    if not isinstance(data, dict) or not data.get("found"):
        return None
    evidence = (data.get("evidence") or "").strip()
    if not evidence_supported(evidence, output):
        return None  # cite-or-omit — the finding must point at real output
    return {
        "title": (data.get("title") or "Untitled finding").strip(),
        "severity": (data.get("severity") or "info").strip().lower(),
        "target": (data.get("target") or "").strip(),
        "evidence": evidence,
        "command": command,                       # provenance → the audit trail
        "description": (data.get("description") or "").strip(),
    }


# ─── run records ──────────────────────────────────────────────────────────────
def create_run_record(
    engagement_id: str,
    *,
    target: str,
    engagement_type: str,
    step_cap: Optional[int] = None,
    time_cap_secs: Optional[float] = None,
    run_id: Optional[str] = None,
    kind: str = "autopilot",
    autonomy: Optional[str] = None,
) -> str:
    """Persist a new autonomous run row, returning its id. `kind` selects the run flavour in
    the shared table ('autopilot' default keeps existing callers unchanged; 'recon' for the
    recon engine, ADR R7); `autonomy` records a recon run's dial level (NULL for autopilot)."""
    rid = run_id or uuid.uuid4().hex
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO autopilot_runs "
            "(id, engagement_id, target, engagement_type, kind, autonomy, status, "
            " step_cap, time_cap_secs, started_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (rid, engagement_id, target, engagement_type, kind, autonomy, "running",
             step_cap, time_cap_secs, _now()),
        )
    return rid


def finish_run_record(run_id: str, *, status: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE autopilot_runs SET status=?, finished_at=? WHERE id=?",
            (status, _now(), run_id),
        )


def get_run(run_id: str) -> Optional[dict]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM autopilot_runs WHERE id=?", (run_id,)).fetchone()
    return dict(row) if row else None


def get_engagement_runs(engagement_id: str, *, kind: Optional[str] = "autopilot") -> list[dict]:
    """Runs for an engagement, newest first. `kind` filters the shared table to one flavour
    ('autopilot'/'recon', ADR R7). Defaults to 'autopilot' so an unscoped caller keeps the
    pre-shared-table invariant (every row is an autopilot run) rather than silently getting
    recon rows mixed in; pass kind=None explicitly for an all-kinds view."""
    with get_conn() as conn:
        if kind is None:
            rows = conn.execute(
                "SELECT * FROM autopilot_runs WHERE engagement_id=? ORDER BY started_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM autopilot_runs WHERE engagement_id=? AND kind=? "
                "ORDER BY started_at DESC",
                (engagement_id, kind),
            ).fetchall()
    return [dict(r) for r in rows]


# ─── findings ─────────────────────────────────────────────────────────────────
def record_finding(engagement_id: str, run_id: str, finding: dict,
                   *, source: str = _SOURCE) -> None:
    """Persist an autonomous-run finding (tagged `source` + run_id), including the command
    that proved it so provenance survives into the DB. `source` defaults to 'autopilot' so
    existing callers are unchanged; recon runs pass source='recon_run' (ADR R7) so a
    source-keyed consumer classifies them correctly — the read side must use the same source."""
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO findings "
            "(engagement_id, title, description, severity, target, evidence, command, "
            " source, run_id, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (engagement_id, finding.get("title", "Untitled"),
             finding.get("description", ""), finding.get("severity", "info"),
             finding.get("target", ""), finding.get("evidence", ""),
             finding.get("command", ""),
             source, run_id, _now()),
        )


def verify_run_findings(run_id: str, *, source: str = _SOURCE) -> list[dict]:
    """Integrity check — "no trust-me findings": return any persisted findings for this run
    that lack provenance (an empty evidence citation). Cite-or-omit should keep this list
    empty; a non-empty result flags a regression or a finding written without proof, so it
    can gate a report/CI ('a claim that can't be reproduced doesn't ship'). `source` matches
    the write side (recon passes 'recon_run')."""
    return [r for r in get_run_findings(run_id, source=source)
            if not (r.get("evidence") or "").strip()]


def get_run_findings(run_id: str, *, source: str = _SOURCE) -> list[dict]:
    """A run's findings. `source` must match what record_finding wrote ('autopilot' default;
    'recon_run' for recon runs) — run_id alone is unique, but the source filter keeps the two
    flavours cleanly separable for their respective report views."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE source=? AND run_id=? ORDER BY id",
            (source, run_id),
        ).fetchall()
    return [dict(r) for r in rows]
