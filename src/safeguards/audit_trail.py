"""Audit trail: write every command event to SQLite + append-only log file."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from src.database import get_conn

_log_path: str = "./audit.log"
_lock = threading.Lock()


def configure(log_path: str) -> None:
    global _log_path
    # Anchor a relative log path to the repo root (not CWD) via the same helper the DB uses, so
    # the append-only audit file lands beside the DB and a restart from any directory keeps
    # writing to the SAME file instead of silently starting a fresh one.
    from src.database import anchor_path
    _log_path = anchor_path(log_path)
    Path(_log_path).parent.mkdir(parents=True, exist_ok=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _append_log(record: dict) -> None:
    with _lock:
        with open(_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")


def record_proposed(
    engagement_id: str,
    agent_name: str,
    command: str,
    target: Optional[str] = None,
    rationale: Optional[str] = None,
) -> int:
    """Record that an agent proposed a command. Returns pending_commands.id."""
    ts = _now()
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO pending_commands
               (engagement_id, agent_name, command, rationale, status, created_at)
               VALUES (?, ?, ?, ?, 'pending', ?)""",
            (engagement_id, agent_name, command, rationale, ts),
        )
        pending_id = cur.lastrowid

        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, target, timestamp)
               VALUES (?, 'proposed', ?, ?, ?, ?)""",
            (engagement_id, agent_name, command, target, ts),
        )

    _append_log({
        "event": "proposed", "engagement_id": engagement_id,
        "agent": agent_name, "command": command, "target": target,
        "rationale": rationale, "timestamp": ts,
    })
    return pending_id


def record_approved(engagement_id: str, pending_id: int, agent_name: str, command: str) -> None:
    ts = _now()
    with get_conn() as conn:
        conn.execute(
            "UPDATE pending_commands SET status='approved', decided_at=? WHERE id=?",
            (ts, pending_id),
        )
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, timestamp)
               VALUES (?, 'approved', ?, ?, ?)""",
            (engagement_id, agent_name, command, ts),
        )
    _append_log({"event": "approved", "engagement_id": engagement_id,
                 "pending_id": pending_id, "timestamp": ts})


def record_rejected(engagement_id: str, pending_id: int, agent_name: str, command: str) -> None:
    ts = _now()
    with get_conn() as conn:
        conn.execute(
            "UPDATE pending_commands SET status='rejected', decided_at=? WHERE id=?",
            (ts, pending_id),
        )
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, timestamp)
               VALUES (?, 'rejected', ?, ?, ?)""",
            (engagement_id, agent_name, command, ts),
        )
    _append_log({"event": "rejected", "engagement_id": engagement_id,
                 "pending_id": pending_id, "timestamp": ts})


def record_executed(
    engagement_id: str,
    agent_name: str,
    command: str,
    output: str,
    exit_code: int,
    target: Optional[str] = None,
    source_ip: Optional[str] = None,
) -> None:
    ts = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, target, output, exit_code, source_ip, timestamp)
               VALUES (?, 'executed', ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, command, target, output, exit_code, source_ip, ts),
        )
    _append_log({
        "event": "executed", "engagement_id": engagement_id,
        "agent": agent_name, "command": command, "target": target,
        "exit_code": exit_code, "output_bytes": len(output),
        "source_ip": source_ip, "timestamp": ts,
    })


def record_osint_command(
    engagement_id: str,
    agent_name: str,
    command: str,
    target: Optional[str] = None,
    source_ip: Optional[str] = None,
) -> None:
    """Record a recon-pipeline subprocess (passive/active OSINT, active funnel).

    These tools are spawned outside the command executor, so they'd otherwise
    never reach the audit trail. Logged as an 'executed' event (so it renders in
    the existing audit views unchanged) with provenance carried in agent_name;
    output/exit_code stay NULL because the argv is recorded at spawn time."""
    ts = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, target, source_ip, timestamp)
               VALUES (?, 'executed', ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, command, target, source_ip, ts),
        )
    _append_log({
        "event": "osint_command", "engagement_id": engagement_id,
        "agent": agent_name, "command": command, "target": target,
        "source_ip": source_ip, "timestamp": ts,
    })


def record_blocked(
    engagement_id: str,
    agent_name: str,
    command: str,
    reason: str,
    source_ip: Optional[str] = None,
) -> None:
    ts = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, output, source_ip, timestamp)
               VALUES (?, 'blocked', ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, command, reason, source_ip, ts),
        )
    _append_log({
        "event": "blocked", "engagement_id": engagement_id,
        "agent": agent_name, "command": command, "reason": reason,
        "source_ip": source_ip, "timestamp": ts,
    })


def get_audit_log(
    engagement_id: str,
    limit: int = 200,
    offset: int = 0,
    q: Optional[str] = None,
    event_types: Optional[list[str]] = None,
) -> list[dict]:
    """A page of audit rows, newest first. `offset` pages through the FULL log (Load-more).
    `q` searches the WHOLE log server-side (command/target/operator), so search is never limited
    to the rows already loaded in the UI. `event_types` restricts to the view's kinds (the list
    view asks for 'executed'; the timeline asks for 'proposed','executed')."""
    clauses = ["engagement_id=?"]
    params: list = [engagement_id]
    if event_types:
        clauses.append(f"event_type IN ({','.join('?' * len(event_types))})")
        params.extend(event_types)
    if q:
        like = f"%{q}%"
        clauses.append("(command LIKE ? OR target LIKE ? OR agent_name LIKE ?)")
        params.extend([like, like, like])
    sql = (f"SELECT * FROM audit_log WHERE {' AND '.join(clauses)} "
           f"ORDER BY timestamp DESC LIMIT ? OFFSET ?")
    params.extend([max(1, limit), max(0, offset)])
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_pending_commands(engagement_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT * FROM pending_commands
               WHERE engagement_id=? AND status='pending'
               ORDER BY created_at ASC""",
            (engagement_id,),
        ).fetchall()
    return [dict(r) for r in rows]
