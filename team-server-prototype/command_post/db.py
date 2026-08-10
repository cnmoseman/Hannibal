"""Postgres-durable twin of app.py's in-memory `MemoryStore`.

`PgStore` is a FAITHFUL DROP-IN: it exposes the exact surface the push handler
already drives on `MemoryStore` — the attributes `.aggregates`, `.events`,
`.audit`, `.ledger` and the methods `next_seq()`, `append_event()`,
`events_for()` — but every read reconstructs core objects from the schema in
infra/postgres/001_schema.sql and every write persists there. The handler in
app.py is UNCHANGED; swap the store and the same code runs on Postgres.

It stores what `core/` computes; it never re-derives merge/idempotency/audit
logic. psycopg (v3), synchronous, single autocommit connection under a lock.

TWO P0 CONSTRAINTS baked into this design, to lift before real load:
  * SINGLE WORKER ONLY. One connection under an RLock is safe only at
    `--workers 1` (the compose CMD). With multiple workers/processes, concurrent
    pushes race on the `audit_chain.seq` PK and can lose a merge. Raising workers
    requires per-request connections + a DB-side merge (SELECT ... FOR UPDATE or
    an upsert that unions in-DB) instead of read-all / write-all here.
  * O(N) PER PUSH. The `aggregates` getter SELECTs every findings_agg row and the
    setter upserts the whole merged map, so a push costs O(table), not O(batch) —
    fine for prototype volumes, a quadratic cliff for a long engagement. Fix is to
    merge only the touched fingerprints (push handler passes the batch keys) once
    P1 moves merge into a scoped query.

LAZY BY DESIGN: psycopg is imported only when a PgStore is constructed, so the
pure-core test suite imports `command_post` with nothing installed.
"""

from __future__ import annotations

import threading
from typing import Any

from core.audit_chain import AuditEntry
from core.fingerprint import AggFinding


# --------------------------------------------------------------------------- #
# Row shims — the shapes core/ + app.py expect back out of the DB.
# --------------------------------------------------------------------------- #
class _EventRow:
    """Mirror of app.py's Event: `.seq` drives cursor paging, `.as_dict()` serializes."""

    __slots__ = ("seq", "ts", "operator_id", "engagement_id", "kind", "payload")

    def __init__(self, seq: int, ts: str, operator_id: str, engagement_id: str,
                 kind: str, payload: dict) -> None:
        self.seq = seq
        self.ts = ts
        self.operator_id = operator_id
        self.engagement_id = engagement_id
        self.kind = kind
        self.payload = payload

    def as_dict(self) -> dict:
        return {
            "seq": self.seq, "ts": self.ts, "operator_id": self.operator_id,
            "engagement_id": self.engagement_id, "kind": self.kind,
            "payload": self.payload,
        }


def _iso(v: Any) -> str:
    """Coerce a timestamptz (datetime) or text back to an ISO string.

    core.fingerprint.parse_instant only accepts strings; a datetime read from
    Postgres would be treated as 'oldest' and silently lose freshest-wins.
    """
    if v is None:
        return ""
    return v.isoformat() if hasattr(v, "isoformat") else str(v)


# --------------------------------------------------------------------------- #
# Idempotency ledger — same 3-method contract as core.idempotency.IdempotencyLedger,
# backed by the `idempotency` table (first-writer-wins via ON CONFLICT DO NOTHING).
# --------------------------------------------------------------------------- #
class _PgLedger:
    def __init__(self, store: "PgStore") -> None:
        self._s = store

    def seen(self, key: str) -> bool:
        return bool(self._s._all("SELECT 1 FROM idempotency WHERE key = %s", (key,)))

    def result_for(self, key: str) -> dict | None:
        rows = self._s._all("SELECT result FROM idempotency WHERE key = %s", (key,))
        if not rows:
            return None
        val = rows[0]["result"]
        return val if isinstance(val, dict) else None

    def record(self, key: str, result: dict) -> None:
        self._s._run(
            "INSERT INTO idempotency (key, result) VALUES (%s, %s) "
            "ON CONFLICT (key) DO NOTHING",
            (key, self._s._json(result)),
        )


# --------------------------------------------------------------------------- #
# Audit chain — a list subclass so core.audit_chain.append(store.audit, ...) works
# verbatim: it reads len()/[-1] to link the hash chain, then calls .append(entry).
# The subclass is preloaded (dense, seq-ordered) and its .append persists the row.
# --------------------------------------------------------------------------- #
class _AuditList(list):
    def __init__(self, store: "PgStore", entries: list[AuditEntry]) -> None:
        super().__init__(entries)
        self._s = store

    def append(self, entry: AuditEntry) -> None:  # type: ignore[override]
        self._s._run(
            "INSERT INTO audit_chain "
            "(seq, ts, operator_id, action, payload_hash, prev_hash, entry_hash) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (entry.seq, entry.ts, entry.operator_id, entry.action,
             entry.payload_hash, entry.prev_hash, entry.entry_hash),
        )
        super().append(entry)


# --------------------------------------------------------------------------- #
# PgStore
# --------------------------------------------------------------------------- #
class PgStore:
    """Postgres-backed store with MemoryStore's exact interface."""

    def __init__(self, dsn: str) -> None:
        # Lazy driver import — never at module load (pure-core tests need none).
        import psycopg
        from psycopg.rows import dict_row
        from psycopg.types.json import Json

        self._psycopg = psycopg
        self._dict_row = dict_row
        self._Json = Json
        self.dsn = dsn
        self._lock = threading.RLock()
        self._conn = psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
        self.ledger = _PgLedger(self)

    # -- low-level (single connection, lock-guarded, reconnect-on-drop) -------
    def _json(self, obj: Any):
        return self._Json(obj)

    def _cursor(self):
        # Revive a dropped connection so a restarted Postgres doesn't wedge the app.
        if self._conn.closed:
            self._conn = self._psycopg.connect(
                self.dsn, autocommit=True, row_factory=self._dict_row)
        return self._conn.cursor()

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            with self._cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()

    def _run(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            with self._cursor() as cur:
                cur.execute(sql, params)

    def close(self) -> None:
        with self._lock:
            if not self._conn.closed:
                self._conn.close()

    # -- aggregates: read reconstructs the core map; write upserts it --------
    _AGG_COLS = ("engagement_id, fingerprint, source, severity, title, asset, "
                 "reported_by, first_seen, last_seen, data, promoted")

    @staticmethod
    def _row_to_agg(r: dict) -> AggFinding:
        return AggFinding(
            engagement_id=r["engagement_id"],
            fingerprint=r["fingerprint"],
            source=r["source"],
            severity=r["severity"],
            title=r["title"],
            asset=r["asset"],
            reported_by=set(r["reported_by"] or []),
            first_seen=_iso(r["first_seen"]),
            last_seen=_iso(r["last_seen"]),
            data=r["data"] or {},
            promoted=bool(r.get("promoted")),
        )

    @property
    def aggregates(self) -> dict[tuple, AggFinding]:
        rows = self._all(f"SELECT {self._AGG_COLS} FROM findings_agg")
        out: dict[tuple, AggFinding] = {}
        for r in rows:
            agg = self._row_to_agg(r)
            out[(agg.engagement_id, agg.fingerprint)] = agg
        return out

    @aggregates.setter
    def aggregates(self, new_map: dict[tuple, AggFinding]) -> None:
        # The handler assigns the post-merge map; upsert each row. The upsert is
        # idempotent (GREATEST/LEAST + reported_by union), so re-writing unchanged
        # rows is harmless — a faithful mirror of `store.aggregates = new_map`.
        for agg in new_map.values():
            self._upsert_agg(agg)

    def _upsert_agg(self, agg: AggFinding) -> None:
        # `promoted` is written on INSERT only; the ON CONFLICT SET omits it so a
        # re-push never clobbers sticky operator triage (set_promoted owns it).
        self._run(
            "INSERT INTO findings_agg "
            "(engagement_id, fingerprint, source, severity, title, asset, "
            " reported_by, first_seen, last_seen, data, promoted) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (engagement_id, fingerprint) DO UPDATE SET "
            "  source = EXCLUDED.source, severity = EXCLUDED.severity, "
            "  title = EXCLUDED.title, asset = EXCLUDED.asset, data = EXCLUDED.data, "
            "  last_seen = GREATEST(findings_agg.last_seen, EXCLUDED.last_seen), "
            "  first_seen = LEAST(findings_agg.first_seen, EXCLUDED.first_seen), "
            "  reported_by = ARRAY(SELECT DISTINCT unnest("
            "     findings_agg.reported_by || EXCLUDED.reported_by))",
            (agg.engagement_id, agg.fingerprint, agg.source, agg.severity,
             agg.title, agg.asset, sorted(agg.reported_by), agg.first_seen,
             agg.last_seen, self._json(agg.data), bool(agg.promoted)),
        )

    # -- P1 read/triage queries (mirror MemoryStore) ------------------------
    def list_findings(self, engagement_id: str | None = None,
                      severity: str | None = None,
                      promoted: bool | None = None) -> list[AggFinding]:
        where, params = [], []
        if engagement_id is not None:
            where.append("engagement_id = %s"); params.append(engagement_id)
        if severity is not None:
            where.append("lower(severity) = lower(%s)"); params.append(severity)
        if promoted is not None:
            where.append("promoted = %s"); params.append(promoted)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        # Rank matches MemoryStore's _SEV_RANK exactly (unknown=5, unmapped bands=99)
        # so the two stores order identically.
        rows = self._all(
            f"SELECT {self._AGG_COLS} FROM findings_agg{clause} "
            "ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 "
            "WHEN 'unknown' THEN 5 ELSE 99 END, "
            "engagement_id, fingerprint",
            tuple(params))
        return [self._row_to_agg(r) for r in rows]

    def get_finding(self, engagement_id: str, fingerprint: str) -> AggFinding | None:
        # Keyed on the FULL identity (engagement_id, fingerprint) — the PK and merge
        # key. Fingerprint alone is not unique: it is operator-supplied and the same
        # string can exist under two engagements, so a bare-fingerprint lookup would
        # cross the engagement boundary.
        rows = self._all(
            f"SELECT {self._AGG_COLS} FROM findings_agg "
            "WHERE engagement_id = %s AND fingerprint = %s",
            (engagement_id, fingerprint))
        return self._row_to_agg(rows[0]) if rows else None

    def set_promoted(self, engagement_id: str, fingerprint: str,
                     promoted: bool) -> AggFinding | None:
        rows = self._all(
            "UPDATE findings_agg SET promoted = %s "
            "WHERE engagement_id = %s AND fingerprint = %s "
            f"RETURNING {self._AGG_COLS}",
            (bool(promoted), engagement_id, fingerprint))
        return self._row_to_agg(rows[0]) if rows else None

    # -- command log (P2): deduped per-command, reported_by unions -----------
    def add_commands(self, rows: list[dict]) -> int:
        for r in rows:
            self._run(
                "INSERT INTO command_log "
                "(engagement_id, fingerprint, ts, agent_name, command, target, "
                " exit_code, blocked, reported_by) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (engagement_id, fingerprint) DO UPDATE SET "
                "  reported_by = ARRAY(SELECT DISTINCT unnest("
                "     command_log.reported_by || EXCLUDED.reported_by))",
                (r["engagement_id"], r["fingerprint"], r["ts"], r.get("agent_name", ""),
                 r.get("command", ""), r.get("target", ""), r.get("exit_code"),
                 bool(r.get("blocked")), sorted(r.get("reported_by") or [])))
        return len(rows)

    def commands_for(self, engagement_id: str) -> list[dict]:
        rows = self._all(
            "SELECT ts, agent_name, command, target, exit_code, blocked, reported_by "
            "FROM command_log WHERE engagement_id = %s ORDER BY ts ASC", (engagement_id,))
        return [{
            "ts": _iso(r["ts"]), "agent_name": r["agent_name"], "command": r["command"],
            "target": r["target"], "exit_code": r["exit_code"], "blocked": bool(r["blocked"]),
            "reported_by": list(r["reported_by"] or []),
        } for r in rows]

    # -- audit: preloaded list subclass whose .append persists --------------
    @property
    def audit(self) -> _AuditList:
        rows = self._all(
            "SELECT seq, ts, operator_id, action, payload_hash, prev_hash, entry_hash "
            "FROM audit_chain ORDER BY seq ASC")
        entries = [
            AuditEntry(
                seq=int(r["seq"]), ts=_iso(r["ts"]), operator_id=r["operator_id"],
                action=r["action"], payload_hash=r["payload_hash"],
                prev_hash=r["prev_hash"], entry_hash=r["entry_hash"],
            )
            for r in rows
        ]
        return _AuditList(self, entries)

    # -- event log ----------------------------------------------------------
    def next_seq(self) -> int:
        # Advisory only; event_log.seq is BIGSERIAL (assigned by append_event).
        rows = self._all("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM event_log")
        return int(rows[0]["n"])

    @property
    def _seq(self) -> int:
        # Latest assigned seq — the handler encodes this as the pull cursor.
        rows = self._all("SELECT COALESCE(MAX(seq), 0) AS n FROM event_log")
        return int(rows[0]["n"])

    def append_event(self, ts: str, operator_id: str, engagement_id: str,
                     kind: str, payload: dict) -> _EventRow:
        rows = self._all(
            "INSERT INTO event_log (ts, operator_id, engagement_id, kind, payload) "
            "VALUES (%s,%s,%s,%s,%s) RETURNING seq",
            (ts, operator_id, engagement_id, kind, self._json(payload)),
        )
        return _EventRow(int(rows[0]["seq"]), ts, operator_id, engagement_id,
                         kind, payload)

    def events_for(self, engagement_id: str | None) -> list[_EventRow]:
        if engagement_id:
            rows = self._all(
                "SELECT seq, ts, operator_id, engagement_id, kind, payload "
                "FROM event_log WHERE engagement_id = %s ORDER BY seq ASC",
                (engagement_id,))
        else:
            rows = self._all(
                "SELECT seq, ts, operator_id, engagement_id, kind, payload "
                "FROM event_log ORDER BY seq ASC")
        return [
            _EventRow(int(r["seq"]), _iso(r["ts"]), r["operator_id"],
                      r["engagement_id"], r["kind"], r["payload"] or {})
            for r in rows
        ]

    @property
    def events(self) -> list[_EventRow]:
        # Only /healthz reads this (len). Kept for interface parity.
        return self.events_for(None)
