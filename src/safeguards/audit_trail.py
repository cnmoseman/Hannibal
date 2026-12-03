"""Audit trail: write every command event to SQLite + append-only log file.

The append-only file is encrypted at rest PER LINE when the operator vault is armed: each JSON
record is Fernet-sealed into a single newline-free token (src.safeguards.secrets.encrypt_line), so
the one-record-per-line framing is preserved and the reader can decrypt each line independently. A
line that isn't a valid token is treated as legacy plaintext, so a log that predates encryption (or
a half-migrated one) still reads back — which is what makes the migration sweep resumable."""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from src.database import get_conn
from src.safeguards import secrets
from src.safeguards.redact import redact_command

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


def _line_encryption_active() -> bool:
    return secrets.file_encryption_enabled() and secrets.secret_available()


def _append_log(record: dict) -> None:
    line = json.dumps(record)
    if _line_encryption_active():
        # Seal the record into a single newline-free Fernet token so '\n' stays a line delimiter.
        line = secrets.encrypt_line(line)
    with _lock:
        with open(_log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def _decode_log_line(line: str) -> Optional[dict]:
    """One stored line -> record. Tries Fernet-decrypt first (encrypted lines), then falls back to
    plaintext JSON (legacy / pre-encryption lines). Returns None for a blank or unparseable line."""
    line = line.strip()
    if not line:
        return None
    if secrets.secret_available():
        try:
            return json.loads(secrets.decrypt_line(line))
        except Exception:
            # Not an encrypted token: SecretsError (plaintext / wrong key) OR a non-ASCII legacy
            # plaintext line (decrypt_line's ascii-encode raises). Fall through to plaintext parse
            # rather than dropping a valid legacy record.
            pass
    try:
        return json.loads(line)
    except Exception:
        return None


def read_log_records() -> list[dict]:
    """All records from the append-only file (decrypting encrypted lines), oldest first. The audit
    UI reads from SQLite via get_audit_log; this file reader exists for tamper-evidence checks and
    the migration sweep. Best-effort: skips lines it can't decode."""
    with _lock:
        try:
            with open(_log_path, "r", encoding="utf-8") as f:
                raw_lines = f.readlines()
        except FileNotFoundError:
            return []
    out: list[dict] = []
    for line in raw_lines:
        rec = _decode_log_line(line)
        if rec is not None:
            out.append(rec)
    return out


def encrypt_existing_log() -> bool:
    """Migrate a plaintext audit.log to per-line encryption in place (used by the boot sweep).

    Returns True if it rewrote the file, False if there was nothing to do (no file, empty, already
    fully encrypted, or encryption not active). Atomic: writes a temp sibling then os.replace, so a
    crash never truncates the trail. Idempotent: a line already sealed is left as-is, so re-running
    is safe (resumable)."""
    if not _line_encryption_active():
        return False
    with _lock:
        try:
            with open(_log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except FileNotFoundError:
            return False
        rewritten: list[str] = []
        changed = False
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            # Already an encrypted token? keep it. Else it's plaintext -> seal it. Any failure to
            # decrypt (SecretsError, or a non-ASCII legacy line that fails decrypt_line's
            # ascii-encode) means "not our token" -> seal via encrypt_line (utf-8 safe).
            try:
                secrets.decrypt_line(stripped)
                rewritten.append(stripped)
            except Exception:
                rewritten.append(secrets.encrypt_line(stripped))
                changed = True
        if not changed:
            return False
        tmp = _log_path + ".enc.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in rewritten))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, _log_path)
    return True


def record_proposed(
    engagement_id: str,
    agent_name: str,
    command: str,
    target: Optional[str] = None,
    rationale: Optional[str] = None,
) -> int:
    """Record that an agent proposed a command. Returns pending_commands.id."""
    ts = _now()
    # pending_commands keeps the REAL command (an approved command runs from it); the audit trail
    # and append-only log get inline secrets masked.
    red = redact_command(command)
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
            (engagement_id, agent_name, red, target, ts),
        )

    _append_log({
        "event": "proposed", "engagement_id": engagement_id,
        "agent": agent_name, "command": red, "target": target,
        "rationale": rationale, "timestamp": ts,
    })
    return pending_id


def record_executed(
    engagement_id: str,
    agent_name: str,
    command: str,
    output: str,
    exit_code: int,
    target: Optional[str] = None,
    source_ip: Optional[str] = None,
    target_host: Optional[str] = None,
    target_ip: Optional[str] = None,
    target_url: Optional[str] = None,
) -> None:
    ts = _now()
    red = redact_command(command)
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, target, target_host, target_ip,
                target_url, output, exit_code, source_ip, timestamp)
               VALUES (?, 'executed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, red, target, target_host, target_ip, target_url,
             output, exit_code, source_ip, ts),
        )
    _append_log({
        "event": "executed", "engagement_id": engagement_id,
        "agent": agent_name, "command": red, "target": target,
        "target_host": target_host, "target_ip": target_ip, "target_url": target_url,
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
    red = redact_command(command)
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, target, source_ip, timestamp)
               VALUES (?, 'executed', ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, red, target, source_ip, ts),
        )
    _append_log({
        "event": "osint_command", "engagement_id": engagement_id,
        "agent": agent_name, "command": red, "target": target,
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
    red = redact_command(command)
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO audit_log
               (engagement_id, event_type, agent_name, command, output, source_ip, timestamp)
               VALUES (?, 'blocked', ?, ?, ?, ?, ?)""",
            (engagement_id, agent_name, red, reason, source_ip, ts),
        )
    _append_log({
        "event": "blocked", "engagement_id": engagement_id,
        "agent": agent_name, "command": red, "reason": reason,
        "source_ip": source_ip, "timestamp": ts,
    })


def record_scope_add(
    engagement_id: str,
    resource: str,
    bucket: str,
    agent_name: str = "operator",
    source_ip: Optional[str] = None,
    *,
    conn=None,
) -> dict:
    """Record that a resource was added to an engagement's scope allow-list from the console
    (an operator promoting an out-of-scope host). Logged as its own 'scope_add' event so the
    change lands in both the DB audit view and the append-only mirror log. The resource is an
    allow-list entry, not a command, so it is not redacted. Returns the mirror-log record.

    Pass `conn` to write the DB row on an already-open transaction, so the audit row commits
    ATOMICALLY with the scope change it describes — a scope edit must never persist unaudited.
    In that mode the append-only MIRROR is deliberately NOT written here: file I/O must not run
    under the DB write lock, and the mirror must not be appended before the caller's commit (a
    commit failure would otherwise leave an orphan mirror line with no DB row). The caller
    appends it with append_audit_mirror() AFTER committing. With conn=None, this writes the row
    on its own connection and appends the mirror itself."""
    ts = _now()
    mirror = {
        "event": "scope_add", "engagement_id": engagement_id,
        "agent": agent_name, "bucket": bucket, "resource": resource,
        "source_ip": source_ip, "timestamp": ts,
    }
    sql = (
        "INSERT INTO audit_log "
        "(engagement_id, event_type, agent_name, command, target, source_ip, timestamp) "
        "VALUES (?, 'scope_add', ?, ?, ?, ?, ?)"
    )
    params = (engagement_id, agent_name, f"scope += {bucket}: {resource}", resource, source_ip, ts)
    if conn is not None:
        conn.execute(sql, params)
        return mirror
    with get_conn() as c:
        c.execute(sql, params)
    _append_log(mirror)
    return mirror


def append_audit_mirror(record: dict) -> None:
    """Append a pre-built audit record to the append-only mirror log. For a caller that wrote
    the DB audit row on its own transaction (record_scope_add(conn=...)) and must append the
    mirror only AFTER committing, so the file write stays outside the DB write lock."""
    _append_log(record)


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
