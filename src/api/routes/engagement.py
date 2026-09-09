"""Engagement CRUD endpoints."""
from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from src.api.models import (
    CreateEngagementRequest,
    EngagementResponse,
    UpdateEngagementRequest,
)
from src.database import get_conn, IntegrityError
from src.safeguards import phishing_gate

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/engagements", tags=["engagements"])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slugify_engagement_id(name: str) -> str:
    """Human-meaningful engagement id derived from the name, so the id a lead enrolls
    an operator into is the SAME string the operator sees in HC — no separate uuid to
    hunt down. Keep letters/digits, collapse every other run to a single '-', and trim
    stray '-'. Case is preserved: 'Test2' -> 'Test2', 'My Engagement' -> 'My-Engagement'."""
    return re.sub(r"[^A-Za-z0-9]+", "-", (name or "").strip()).strip("-")


def _row_to_response(row: dict) -> EngagementResponse:
    scope = json.loads(row["scope_json"]) if isinstance(row["scope_json"], str) else row["scope_json"]
    return EngagementResponse(
        id=row["id"],
        name=row["name"],
        description=row.get("description"),
        scope=scope,
        status=row["status"],
        current_phase=scope.get("current_phase", "recon"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


@router.get("/", response_model=list[EngagementResponse])
def list_engagements():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM engagements ORDER BY created_at DESC"
        ).fetchall()
    return [_row_to_response(dict(r)) for r in rows]


@router.post("/", response_model=EngagementResponse, status_code=201)
def create_engagement(req: CreateEngagementRequest):
    ts = _now()
    scope_data = req.scope.model_dump()
    scope_data["current_phase"] = req.current_phase
    scope_data["engagement_type"] = req.engagement_type
    scope_data["engagement_brief"] = req.engagement_brief

    phishing_errors = phishing_gate.validate_phishing(scope_data)
    if phishing_errors:
        raise HTTPException(status_code=400, detail="; ".join(phishing_errors))

    scope_json = json.dumps(scope_data)

    # The id IS the name (slugified), not a random uuid — so the Command Post lead
    # enrolls an operator with the exact string shown in HC. Fall back to a short uuid
    # only when the name has no id-safe characters; append -2/-3 on a name collision.
    base = _slugify_engagement_id(req.name) or ("engagement-" + uuid.uuid4().hex[:6])

    with get_conn() as conn:
        # Claim the first free id (name, then name-2, name-3, ...). The INSERT is the
        # real arbiter: a concurrent same-name create can slip past the SELECT probe, so
        # a PK violation just means "taken" — advance the suffix and retry, never 500.
        eid = base
        for n in range(2, 10002):
            if not conn.execute("SELECT 1 FROM engagements WHERE id=?", (eid,)).fetchone():
                try:
                    conn.execute(
                        """INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at)
                           VALUES (?, ?, ?, ?, 'active', ?, ?)""",
                        (eid, req.name, req.description, scope_json, ts, ts),
                    )
                    break
                except IntegrityError:   # driver-agnostic (stdlib OR sqlcipher3) — see src.database
                    pass  # lost the race for this id; fall through to the next suffix
            eid = f"{base}-{n}"
        else:
            raise HTTPException(status_code=500, detail="could not allocate a unique engagement id")

    return EngagementResponse(
        id=eid, name=req.name, description=req.description,
        scope=scope_data, status="active", current_phase=req.current_phase,
        created_at=ts, updated_at=ts,
    )


@router.get("/{engagement_id}", response_model=EngagementResponse)
def get_engagement(engagement_id: str):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return _row_to_response(dict(row))


@router.patch("/{engagement_id}", response_model=EngagementResponse)
def update_engagement(engagement_id: str, req: UpdateEngagementRequest):
    with get_conn() as conn:
        # BEGIN IMMEDIATE grabs the RESERVED lock up front so this read-modify-write is ONE
        # atomic transaction serialized against active_funnel.apply_scope_candidates (which
        # also BEGIN IMMEDIATEs). A concurrent ASN writer waits on the lock (busy_timeout=30s,
        # set in database.py) instead of racing; the SELECT below then re-reads scope_json in
        # the freshly-committed state, so we merge onto the ASN writer's result, never a stale
        # snapshot. get_conn commits on context exit.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")

        row_dict = dict(row)
        # Optimistic concurrency: if the client sent the updated_at it last read and the row has
        # since moved (a concurrent ASN scope-write, or another editor), reject rather than
        # overwrite — so a concurrently-added CIDR is never silently dropped by a stale full-array
        # save. The client reloads (seeing the new state) and reapplies. BEGIN IMMEDIATE above
        # guarantees this comparison sees the freshly-committed updated_at. Omitted token =>
        # last-writer-wins (back-compat for append-only callers like the quick add-to-scope).
        if req.expected_updated_at is not None and req.expected_updated_at != row_dict["updated_at"]:
            raise HTTPException(
                status_code=409,
                detail="This engagement changed since you opened it — reload and reapply your edit.",
            )
        scope_data = json.loads(row_dict["scope_json"])

        if req.name is not None:
            row_dict["name"] = req.name
        if req.description is not None:
            row_dict["description"] = req.description
        if req.status is not None:
            row_dict["status"] = req.status
        if req.scope is not None:
            # Replace the scope keys the client sent (exclude_none drops untouched Optional fields),
            # so an entry the client omitted is genuinely removed — the edit UI relies on this to
            # delete a CIDR/IP/domain. The optimistic-concurrency guard above is what stops this
            # replace from clobbering a concurrent ASN-writer addition: a stale save is rejected
            # (409), not silently merged, so the ASN CIDR survives and the operator reapplies.
            scope_data.update(req.scope.model_dump(exclude_none=True))
        if req.current_phase is not None:
            scope_data["current_phase"] = req.current_phase

        phishing_errors = phishing_gate.validate_phishing(scope_data)
        if phishing_errors:
            raise HTTPException(status_code=400, detail="; ".join(phishing_errors))

        ts = _now()
        conn.execute(
            """UPDATE engagements SET name=?, description=?, scope_json=?, status=?, updated_at=?
               WHERE id=?""",
            (row_dict["name"], row_dict.get("description"), json.dumps(scope_data),
             row_dict["status"], ts, engagement_id),
        )
        row_dict["scope_json"] = json.dumps(scope_data)
        row_dict["updated_at"] = ts

    return _row_to_response(row_dict)


@router.delete("/{engagement_id}", status_code=204)
def delete_engagement(engagement_id: str):
    """Delete an engagement and everything tied to it.

    SQLite foreign keys aren't cascading by default, so dependent rows are removed
    explicitly to avoid orphans. The per-engagement data directory (chat memory,
    etc.) is removed best-effort.
    """
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")
        # FKs are enforced (PRAGMA foreign_keys=ON) but NOT cascading, so every
        # table that references engagements must be cleared first or the final
        # DELETE raises FOREIGN KEY constraint failed. Discover those child tables
        # from the schema rather than hardcoding them — a hardcoded list silently
        # went stale before (report_overrides was missed, which made data-rich
        # engagements impossible to delete). Table/column names come from the
        # schema, never user input, so the f-strings are safe.
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for table in tables:
            for fk in conn.execute(f"PRAGMA foreign_key_list({table})").fetchall():
                if str(fk[2]).lower() == "engagements":   # fk[2]=referenced table, fk[3]=local column
                    conn.execute(f"DELETE FROM {table} WHERE {fk[3]}=?", (engagement_id,))
        conn.execute("DELETE FROM engagements WHERE id=?", (engagement_id,))

    # Remove the engagement's data dir (data/engagements/<id>/memory.md, etc.).
    # Resolve+contain the path first so a malformed id can never point rmtree
    # outside data/engagements (audit Low #6); best-effort like the rest of cleanup.
    import shutil
    from src.common import engagement_data_dir
    try:
        eng_dir = engagement_data_dir(engagement_id)
    except ValueError:
        log.warning("skipping data-dir removal for unsafe engagement id %r", engagement_id)
        eng_dir = None
    if eng_dir is not None and eng_dir.exists():
        shutil.rmtree(eng_dir, ignore_errors=True)

    # On-disk + in-memory artifacts that live outside the DB and the data dir.
    # Each best-effort so one failure can't leave the others orphaned.
    try:
        from src.osint import screenshots as screenshot_svc
        screenshot_svc.delete_screenshots(engagement_id)   # data/screenshots/<id>/*.png
    except Exception:
        log.warning("could not delete screenshots for %s", engagement_id, exc_info=True)
    try:
        from src.api.websocket import clear_conversation
        clear_conversation(engagement_id)                  # in-memory chat history
    except Exception:
        log.warning("could not clear chat history for %s", engagement_id, exc_info=True)


@router.post("/{engagement_id}/purge-data")
def purge_engagement_data(engagement_id: str):
    """Remove uploaded/parsed intelligence and chat history for one engagement.

    Returns a verification report confirming each item was cleared.
    """
    from src.common import engagement_data_dir

    with get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")

    report: list[dict] = []
    # Resolve+contain the path so a malformed id can never let unlink escape
    # data/engagements (audit Low #6). Valid slugified ids resolve as before.
    try:
        eng_dir = engagement_data_dir(engagement_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid engagement id")

    for name in ("parser_context.md", "memory.md"):
        f = eng_dir / name
        existed = f.exists()
        if existed:
            f.unlink(missing_ok=True)
        cleared = not f.exists()
        report.append({"item": name, "existed": existed, "cleared": cleared})

    chat_cleared = False
    try:
        from src.api.websocket import clear_conversation
        clear_conversation(engagement_id)
        chat_cleared = True
    except Exception:
        pass
    report.append({"item": "chat_history", "existed": True, "cleared": chat_cleared})

    all_clear = all(r["cleared"] for r in report)
    log.info("Purge %s for %s: %s", "OK" if all_clear else "PARTIAL", engagement_id, report)
    return {"verified": all_clear, "items": report}
