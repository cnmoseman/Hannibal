"""SQLite-backed Team Server store.

Manages operators, aggregated findings, activity log, idempotency ledger,
and hash-chained audit. All state lives in the main hannibal.db so no
separate database is needed.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone

from src.database import get_conn


# ── helpers ──────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _parse_instant(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    s = ts.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _newer(a: str, b: str) -> bool:
    ia, ib = _parse_instant(a), _parse_instant(b)
    if ia is None:
        return False
    if ib is None:
        return True
    return ia > ib


# ── config ───────────────────────────────────────────────────────────────────

def is_enabled() -> bool:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT value FROM ts_config WHERE key='enabled'",
        ).fetchone()
        return row is not None and row["value"] == "1"


def set_enabled(on: bool) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ts_config (key, value) VALUES ('enabled', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            ("1" if on else "0",),
        )


# ── operators ────────────────────────────────────────────────────────────────

def enroll_operator(name: str) -> dict:
    raw_key = secrets.token_urlsafe(32)
    op_id = hashlib.sha256(name.encode()).hexdigest()[:12]
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM ts_operators WHERE name=?", (name,),
        ).fetchone()
        if existing:
            raise ValueError(f"Operator '{name}' already enrolled")
        conn.execute(
            "INSERT INTO ts_operators (id, name, api_key_hash, enrolled_at)"
            " VALUES (?, ?, ?, ?)",
            (op_id, name, _hash_key(raw_key), _now()),
        )
    return {"id": op_id, "name": name, "api_key": raw_key}


def revoke_operator(op_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM ts_operators WHERE id=?", (op_id,))
        return cur.rowcount > 0


def list_operators() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, enrolled_at FROM ts_operators ORDER BY enrolled_at",
        ).fetchall()
        return [dict(r) for r in rows]


def authenticate(api_key: str) -> dict | None:
    h = _hash_key(api_key)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, name FROM ts_operators WHERE api_key_hash=?", (h,),
        ).fetchone()
        return dict(row) if row else None


# ── idempotency ──────────────────────────────────────────────────────────────

def _idempotency_key(operator_id: str, engagement_id: str,
                     findings: list[dict]) -> str:
    items = sorted(
        (
            f.get("fingerprint", ""),
            f.get("source", ""),
            f.get("severity", ""),
            f.get("title", ""),
            f.get("asset", ""),
            f.get("last_seen", ""),
            json.dumps(f.get("data", {}), sort_keys=True, separators=(",", ":")),
        )
        for f in findings
    )
    canonical = json.dumps(
        {"operator": operator_id, "engagement": engagement_id, "items": items},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def check_idempotency(key: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT result_json FROM ts_idempotency WHERE key_hash=?", (key,),
        ).fetchone()
        return json.loads(row["result_json"]) if row else None


def record_idempotency(key: str, result: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO ts_idempotency (key_hash, result_json, created_at)"
            " VALUES (?, ?, ?)",
            (key, json.dumps(result), _now()),
        )


# ── audit chain ──────────────────────────────────────────────────────────────

GENESIS_PREV = "0" * 64


def _payload_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _entry_hash(prev_hash: str, seq: int, ts: str, operator_id: str,
                action: str, ph: str) -> str:
    material = f"{prev_hash}|{seq}|{ts}|{operator_id}|{action}|{ph}"
    return hashlib.sha256(material.encode()).hexdigest()


def append_audit(operator_id: str, action: str, payload: dict) -> None:
    ts = _now()
    ph = _payload_hash(payload)
    with get_conn() as conn:
        last = conn.execute(
            "SELECT seq, entry_hash FROM ts_audit_chain ORDER BY seq DESC LIMIT 1",
        ).fetchone()
        seq = (last["seq"] + 1) if last else 0
        prev = last["entry_hash"] if last else GENESIS_PREV
        eh = _entry_hash(prev, seq, ts, operator_id, action, ph)
        conn.execute(
            "INSERT INTO ts_audit_chain (seq, ts, operator_id, action,"
            " payload_hash, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?)",
            (seq, ts, operator_id, action, ph, prev, eh),
        )


# ── finding merge ────────────────────────────────────────────────────────────

def _operator_name(op_id: str) -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM ts_operators WHERE id=?", (op_id,)).fetchone()
        return row["name"] if row else op_id


def push_findings(operator_id: str, engagement_id: str,
                  findings: list[dict]) -> dict:
    idem_key = _idempotency_key(operator_id, engagement_id, findings)
    cached = check_idempotency(idem_key)
    if cached is not None:
        cached["idempotent_replay"] = True
        return cached

    delta = {"new": 0, "updated": 0, "operators_added": 0}
    op_name = _operator_name(operator_id)

    with get_conn() as conn:
        for f in findings:
            fp = f.get("fingerprint", "")
            if not fp:
                continue
            row = conn.execute(
                "SELECT reported_by, first_seen, last_seen, promoted, exploitable"
                " FROM ts_findings WHERE engagement_id=? AND fingerprint=?",
                (engagement_id, fp),
            ).fetchone()

            if row is None:
                conn.execute(
                    "INSERT INTO ts_findings"
                    " (engagement_id, fingerprint, source, severity, title, asset,"
                    "  reported_by, first_seen, last_seen, data_json,"
                    "  exploitable, updated_at)"
                    " VALUES (?,?,?,?,?,?, ?,?,?,?, ?,?)",
                    (
                        engagement_id, fp,
                        f.get("source", ""), f.get("severity", ""),
                        f.get("title", ""), f.get("asset", ""),
                        json.dumps([op_name]),
                        f.get("last_seen", _now()),
                        f.get("last_seen", _now()),
                        json.dumps(f.get("data", {})),
                        f.get("exploitable"),
                        _now(),
                    ),
                )
                delta["new"] += 1
                delta["operators_added"] += 1
            else:
                delta["updated"] += 1
                reporters = json.loads(row["reported_by"])
                if op_name not in reporters:
                    reporters.append(op_name)
                    delta["operators_added"] += 1

                incoming_ls = f.get("last_seen", "")
                existing_ls = row["last_seen"] or ""
                existing_fs = row["first_seen"] or ""

                updates: dict = {"reported_by": json.dumps(reporters)}
                if _newer(incoming_ls, existing_ls):
                    updates.update({
                        "source": f.get("source", ""),
                        "severity": f.get("severity", ""),
                        "title": f.get("title", ""),
                        "asset": f.get("asset", ""),
                        "last_seen": incoming_ls,
                        "data_json": json.dumps(f.get("data", {})),
                    })
                if _newer(existing_fs, incoming_ls):
                    updates["first_seen"] = incoming_ls
                if f.get("exploitable") is not None and row["exploitable"] is None:
                    updates["exploitable"] = f["exploitable"]

                updates["updated_at"] = _now()
                set_clause = ", ".join(f"{k}=?" for k in updates)
                conn.execute(
                    f"UPDATE ts_findings SET {set_clause}"
                    " WHERE engagement_id=? AND fingerprint=?",
                    (*updates.values(), engagement_id, fp),
                )

    result = {"delta": delta, "idempotent_replay": False}
    record_idempotency(idem_key, result)
    append_audit(operator_id, "push", {
        "engagement_id": engagement_id,
        "count": len(findings),
        "delta": delta,
    })
    return result


# ── activity (command log) ───────────────────────────────────────────────────

def push_activity(operator_id: str, engagement_id: str,
                  commands: list[dict]) -> int:
    stored = 0
    with get_conn() as conn:
        for cmd in commands:
            text = cmd.get("command", "")
            if not text:
                continue
            existing = conn.execute(
                "SELECT 1 FROM ts_activity"
                " WHERE engagement_id=? AND operator_id=? AND command=?"
                " AND timestamp=?",
                (engagement_id, operator_id, text, cmd.get("timestamp", "")),
            ).fetchone()
            if existing:
                continue
            conn.execute(
                "INSERT INTO ts_activity"
                " (engagement_id, operator_id, command, target, timestamp)"
                " VALUES (?,?,?,?,?)",
                (
                    engagement_id, operator_id, text,
                    cmd.get("target", ""),
                    cmd.get("timestamp", _now()),
                ),
            )
            stored += 1
    if stored:
        append_audit(operator_id, "activity", {
            "engagement_id": engagement_id, "stored": stored,
        })
    return stored


# ── read queries ─────────────────────────────────────────────────────────────

def list_findings(engagement_id: str | None = None,
                  promoted_only: bool = False) -> list[dict]:
    with get_conn() as conn:
        clauses, params = [], []
        if engagement_id:
            clauses.append("engagement_id=?")
            params.append(engagement_id)
        if promoted_only:
            clauses.append("promoted=1")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM ts_findings{where} ORDER BY last_seen DESC",
            params,
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["reported_by"] = json.loads(d.get("reported_by", "[]"))
            d["data"] = json.loads(d.get("data_json", "{}"))
            d.pop("data_json", None)
            result.append(d)
        return result


def get_metrics(engagement_id: str | None = None) -> dict:
    findings = list_findings(engagement_id)
    sev_counts: dict[str, int] = {}
    operators: set[str] = set()
    exploitable = {"yes": 0, "no": 0, "unassessed": 0}
    assets: dict[str, int] = {}

    for f in findings:
        sev = (f.get("severity") or "info").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        for op in f.get("reported_by", []):
            operators.add(op)
        exp = f.get("exploitable")
        if exp == 1 or exp is True:
            exploitable["yes"] += 1
        elif exp == 0 or exp is False:
            exploitable["no"] += 1
        else:
            exploitable["unassessed"] += 1
        asset = f.get("asset", "")
        if asset:
            assets[asset] = assets.get(asset, 0) + 1

    with get_conn() as conn:
        clauses, params = [], []
        if engagement_id:
            clauses.append("engagement_id=?")
            params.append(engagement_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        cmd_count = conn.execute(
            f"SELECT COUNT(*) FROM ts_activity{where}", params,
        ).fetchone()[0]

    top_assets = sorted(assets.items(), key=lambda x: -x[1])[:10]

    return {
        "total_findings": len(findings),
        "severity": sev_counts,
        "operators": sorted(operators),
        "operator_count": len(operators),
        "exploitable": exploitable,
        "top_assets": [{"asset": a, "count": c} for a, c in top_assets],
        "command_count": cmd_count,
    }


def list_activity(engagement_id: str | None = None,
                  limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        clauses, params = [], []
        if engagement_id:
            clauses.append("engagement_id=?")
            params.append(engagement_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM ts_activity{where}"
            " ORDER BY timestamp DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def promote_finding(engagement_id: str, fingerprint: str,
                    promoted: bool) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE ts_findings SET promoted=?, updated_at=?"
            " WHERE engagement_id=? AND fingerprint=?",
            (1 if promoted else 0, _now(), engagement_id, fingerprint),
        )
        return cur.rowcount > 0
