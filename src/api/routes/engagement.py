"""Engagement CRUD endpoints."""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src.api.models import (
    CreateEngagementRequest,
    EngagementResponse,
    UpdateEngagementRequest,
)
from src.config import get_config
from src.database import get_conn, IntegrityError
from src.safeguards import phishing_gate
from src.safeguards.audit_trail import append_audit_mirror, record_scope_add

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
        current_phase=scope.get("current_phase", "osint"),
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
                detail="This engagement changed since you opened it. Reload and reapply your edit.",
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


def _normalize_resource(resource: str) -> str:
    """Reduce a pasted URL / host-with-path / host:port down to the bare host the scope gate
    actually matches, so 'https://example.com/login' or 'example.com:8080/x' becomes
    'example.com' rather than being stored as a literal the gate can never match. A CIDR is
    left intact (its '/' is a prefix length, not a path); a bare IP or domain is unchanged."""
    r = resource.strip()
    if not r:
        return r
    # A (non-bracketed) CIDR's '/' is a prefix length — don't mistake it for a URL path.
    if "/" in r and "://" not in r:
        try:
            ipaddress.ip_network(r, strict=False)
            return r
        except ValueError:
            pass
    if "://" in r:
        r = r.split("://", 1)[1]
    # Strip URL userinfo (user[:pass]@) when the '@' is in the authority — before the first
    # path separator — so 'https://user:pass@example.com/x' normalizes to 'example.com' and not
    # an unmatchable 'user:pass@example.com' literal.
    at = r.find("@")
    if at != -1:
        first_sep = len(r)
        for sep in ("/", "?", "#"):
            i = r.find(sep)
            if i != -1 and i < first_sep:
                first_sep = i
        if at < first_sep:
            r = r[at + 1:]
    # Bracketed IPv6 [addr], optionally with a :port or a /prefix — handled BEFORE path
    # stripping so a bracketed-IPv6 CIDR keeps its prefix length instead of collapsing to a
    # single host:  [2001:db8::1]:8080 -> 2001:db8::1 ;  [2001:db8::]/64 -> 2001:db8::/64
    if r.startswith("["):
        end = r.find("]")
        if end != -1:
            host = r[1:end]
            rest = r[end + 1:]
            if rest.startswith("/"):
                cidr = host + rest.split("?", 1)[0].split("#", 1)[0]
                try:
                    ipaddress.ip_network(cidr, strict=False)
                    return cidr
                except ValueError:
                    pass
            return host
    for sep in ("/", "?", "#"):      # drop any path / query / fragment
        i = r.find(sep)
        if i != -1:
            r = r[:i]
    # Strip a trailing :port, but only when the host part has no other colon — so a bare IPv6
    # literal (which is colon-bearing) is left alone.
    if r.count(":") == 1:
        host, _, port = r.partition(":")
        if port.isdigit():
            r = host
    return r


def _classify_resource(resource: str) -> str:
    """Bucket a console-added resource into the scope_json array it belongs in: 'cidrs'
    (has a /prefix and parses as a network), 'ips' (a bare IPv4/IPv6 address), else
    'domains'. Mirrors the three arrays the scope gate reads (ScopeModel)."""
    r = resource.strip()
    if "/" in r:
        try:
            ipaddress.ip_network(r, strict=False)
            return "cidrs"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(r)
        return "ips"
    except ValueError:
        return "domains"


class AddResourceRequest(BaseModel):
    resource: str


@router.post("/{engagement_id}/resources", response_model=EngagementResponse)
def add_resource(engagement_id: str, req: AddResourceRequest):
    """Append a single resource (domain / IP / CIDR) to an engagement's scope allow-list.

    Backs the console's 'add to allow-list' action: when an operator promotes an
    out-of-scope host, the resource is classified into its scope bucket, de-duplicated,
    validated through the phishing gate, and the addition is recorded as a 'scope_add'
    audit event. The read-modify-write runs under BEGIN IMMEDIATE (the same lock
    discipline as update_engagement) so a concurrent ASN scope-writer isn't clobbered."""
    resource = _normalize_resource(req.resource or "")
    if not resource:
        raise HTTPException(status_code=400, detail="resource must not be empty")
    bucket = _classify_resource(resource)

    mirror = None
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")
        row_dict = dict(row)
        scope_data = json.loads(row_dict["scope_json"])
        existing = list(scope_data.get(bucket) or [])
        # Dedupe case-insensitively: hostnames and IPv6 literals are case-insensitive, so a
        # case/host variant of an entry already in scope must not be appended as a duplicate.
        if resource.lower() not in {str(e).lower() for e in existing}:
            existing.append(resource)
            scope_data[bucket] = existing
            # No phishing-gate validation here: appending a domain/IP/CIDR to the allow-list does
            # not touch the engagement's phishing config, so re-validating the whole scope would
            # wrongly block a benign scope add on unrelated phishing-authorization state.
            ts = _now()
            conn.execute(
                "UPDATE engagements SET scope_json=?, updated_at=? WHERE id=?",
                (json.dumps(scope_data), ts, engagement_id),
            )
            row_dict["scope_json"] = json.dumps(scope_data)
            row_dict["updated_at"] = ts
            # Write the audit ROW on THIS transaction (conn=conn) so it commits atomically with
            # the scope change — a scope edit must never persist unaudited; if the insert fails
            # the whole thing rolls back. No source_ip: HC's audit source_ip is the EXECUTION
            # host's egress IP and a scope edit executes nothing; operator identity is in
            # agent_name. The append-only mirror is appended AFTER commit (below).
            operator = (get_config().operator.name or "operator").strip() or "operator"
            mirror = record_scope_add(engagement_id, resource, bucket, agent_name=operator, conn=conn)

    # Append the mirror only after the transaction has committed, so the file write stays off
    # the DB write lock and a commit failure can't leave an orphaned mirror line.
    if mirror is not None:
        append_audit_mirror(mirror)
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
