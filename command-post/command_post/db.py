"""Postgres-durable twin of app.py's in-memory `MemoryStore`.

`PgStore` is a FAITHFUL DROP-IN: it exposes the exact surface the push handler
already drives on `MemoryStore` — the attributes `.aggregates`, `.events`,
`.audit`, `.ledger` and the methods `next_seq()`, `append_event()`,
`events_for()` — but every read reconstructs core objects from the schema in
infra/postgres/001_schema.sql and every write persists there. The handler in
app.py is UNCHANGED; swap the store and the same code runs on Postgres.

It stores what `core/` computes; it never re-derives merge/idempotency/audit
logic. psycopg (v3), synchronous, over a bounded connection pool (a connection
borrowed per operation) — no longer one shared connection behind a global lock.

O(N)-PER-PUSH CLIFF — RESOLVED on the hot path (ITEM 8):
  * The push handler no longer reads/writes the whole table. It scopes the merge to the
    batch: `aggregates_subset(keys)` reads ONLY the rows whose (engagement_id, fingerprint)
    keys are in the incoming batch (index-backed `WHERE engagement_id=%s AND fingerprint=ANY(%s)`
    over the findings_agg PRIMARY KEY), and `write_aggregates(aggs)` upserts ONLY the rows the
    merge actually changed — O(batch) read + O(changed) write instead of O(table)+O(table). This
    is exact because core.fingerprint.merge is batch-local (it clones `existing` and only ever
    reads/writes keys present in `incoming`), so a batch-scoped subset is identical input for
    those keys and every other row is untouched output. The `aggregates` getter/setter are KEPT
    for interface parity and existing tests (test_review_fixes / test_reliability_fixes read/
    monkeypatch the property) but are now OFF the push hot path.

LAZY BY DESIGN: psycopg is imported only when a PgStore is constructed, so the
pure-core test suite imports `command_post` with nothing installed.
"""

from __future__ import annotations

import logging
import threading
import zlib
from contextlib import contextmanager
from typing import Any, Iterable

from core import operator_audit as operator_audit_mod
from core.audit_chain import AuditEntry
from core.fingerprint import AggFinding

from . import crypto

_log = logging.getLogger(__name__)


def _mirror_enqueue_management(store: "PgStore", entry: AuditEntry) -> None:
    """Best-effort off-box mirror enqueue for a management-chain entry. NEVER raises —
    a mirror problem must not fail the DB write that just committed. Twin of app.py's
    helper of the same name; kept local so db.py never imports app.py."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_management(entry)
    except Exception:
        _log.exception("audit mirror enqueue (management) failed")


def _mirror_enqueue_operator(store: "PgStore", row: dict) -> None:
    """Best-effort off-box mirror enqueue for one ACTUALLY-inserted per-operator row."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_operator(row)
    except Exception:
        _log.exception("audit mirror enqueue (operator) failed")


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
        # Off-box mirror: serialize from the in-memory AuditEntry (byte-stable ts),
        # NOT a DB read-back. Best-effort — never fails the just-persisted write.
        _mirror_enqueue_management(self._s, entry)


# --------------------------------------------------------------------------- #
# Connection pool — one borrowed connection PER operation, so independent DB ops
# run concurrently instead of serializing on a single connection under a global
# lock. Autocommit connections carry no cross-op state, so a healthy one returns
# to the free list for reuse; a connection that errored or dropped is closed and
# a fresh one opened on the next borrow (preserving the old reconnect-on-drop).
# --------------------------------------------------------------------------- #
def _conn_closed(conn: Any) -> bool:
    return bool(getattr(conn, "closed", False))


def _conn_usable(conn: Any) -> bool:
    """Reusable unless closed or the driver flagged it broken. psycopg3 sets ``.broken`` only
    when a connection is unrecoverable (network drop / protocol desync); an ordinary statement
    or transaction error leaves the connection healthy and reusable."""
    if conn is None or _conn_closed(conn):
        return False
    return not bool(getattr(conn, "broken", False))


def _conn_needs_rollback(conn: Any) -> bool:
    """True only when the connection sits in an open/aborted transaction (psycopg
    TransactionStatus INTRANS=2 / INERROR=3) that must be cleared before reuse. Autocommit
    connections are IDLE=0 after a failed statement, so this returns False — no rollback,
    no churn."""
    try:
        return int(getattr(getattr(conn, "info", None), "transaction_status", 0)) in (2, 3)
    except Exception:
        return False


def _safe_close(conn: Any) -> None:
    if conn is None:
        return
    try:
        conn.close()
    except Exception:  # pragma: no cover - best-effort teardown
        pass


class _ConnectionPool:
    """Small thread-safe pool of connections. `connect` opens a fresh connection;
    `maxsize` bounds how many are checked out at once (a BoundedSemaphore blocks a
    borrow past the cap until one is returned). The internal lock guards only the
    free list, never DB I/O, so borrowers never serialize on each other."""

    def __init__(self, connect, maxsize: int = 10) -> None:
        if maxsize < 1:
            raise ValueError("pool maxsize must be >= 1")
        self._connect = connect
        self._sem = threading.BoundedSemaphore(maxsize)
        self._lock = threading.Lock()
        self._free: list = []

    def _take(self):
        with self._lock:
            while self._free:
                conn = self._free.pop()
                if not _conn_closed(conn):
                    return conn
        return self._connect()

    @contextmanager
    def connection(self):
        self._sem.acquire()
        conn = None
        try:
            conn = self._take()
            yield conn
        except BaseException:
            # Only a genuinely BROKEN connection is dropped. A healthy connection whose op
            # merely raised (a rolled-back transaction, a unique-violation the caller catches)
            # is reset if needed and RETURNED to the pool — not churned open/closed on every
            # error the way the first cut did.
            if _conn_usable(conn):
                if _conn_needs_rollback(conn):
                    try:
                        conn.rollback()
                    except Exception:
                        _safe_close(conn)
                        conn = None
                if conn is not None:
                    with self._lock:
                        self._free.append(conn)
                    conn = None
            else:
                _safe_close(conn)
                conn = None
            raise
        else:
            if conn is not None and not _conn_closed(conn):
                with self._lock:
                    self._free.append(conn)
            else:
                _safe_close(conn)
        finally:
            self._sem.release()

    def close(self) -> None:
        with self._lock:
            free, self._free = self._free, []
        for conn in free:
            _safe_close(conn)


# Namespace for our Postgres advisory locks (the high key of the two-int4 form), so a lock we
# take can never collide with another advisory-lock user in the same database. Value is a fixed
# positive int4 ("HAC1"); the low key is derived per (engagement, operator).
_ADVISORY_NS = 0x48414331
# Two MORE namespaces (distinct high keys) so a lock in one class can never wait on a lock in
# another: the SINGLE global management audit chain (M10) and the per-engagement push RMW (M12).
# A distinct high key guarantees no crc32 low-key collision can cross the classes.
_ADVISORY_NS_MGMT = 0x48414332   # "HAC2" — management audit_chain read-tip -> seq -> INSERT
_ADVISORY_NS_PUSH = 0x48414333   # "HAC3" — per-engagement aggregates read-modify-write


def _advisory_keys(engagement_id: str, operator_id: str) -> tuple[int, int]:
    """Map (engagement_id, operator_id) to the (int4, int4) key pair for pg_advisory_lock.
    Deterministic and collision-namespaced: the high key is our constant namespace, the low key
    is crc32 of the pair folded into signed-int4 range (Postgres advisory keys are signed)."""
    raw = f"{engagement_id}\x00{operator_id}".encode("utf-8")
    return _ADVISORY_NS, _fold_int4(zlib.crc32(raw))


def _fold_int4(u32: int) -> int:
    """Fold an unsigned 32-bit int into signed-int4 range [-2^31, 2^31) — Postgres advisory keys
    are signed int4."""
    low = u32 & 0xFFFFFFFF
    if low >= 0x80000000:
        low -= 0x100000000
    return low


def _engagement_advisory_key(engagement_id: str) -> int:
    """Fold an engagement id to a signed-int4 advisory low key (crc32), used with the per-
    engagement push namespace."""
    return _fold_int4(zlib.crc32((engagement_id or "").encode("utf-8")))


# --------------------------------------------------------------------------- #
# PgStore
# --------------------------------------------------------------------------- #
class PgStore:
    """Postgres-backed store with MemoryStore's exact interface."""

    # Blob-encryption DEK default (class-level) so instances built via __new__ (fake-pool tests)
    # and any pre-create_app construction resolve self._dek to None = encryption off / pass-through.
    _dek: Any = None

    def __init__(self, dsn: str, max_connections: int = 10) -> None:
        # Lazy driver import — never at module load (pure-core tests need none).
        import psycopg
        from psycopg.rows import dict_row
        from psycopg.types.json import Json

        self._Json = Json
        self.dsn = dsn
        # A connection per operation from a bounded pool — no more single shared
        # connection serialized behind a process-global lock. Each connection is
        # autocommit; multi-statement atomic ops use _transaction() below.
        self._pool = _ConnectionPool(
            lambda: psycopg.connect(dsn, autocommit=True, row_factory=dict_row),
            maxsize=max_connections,
        )
        self.ledger = _PgLedger(self)
        # Off-box audit mirror sink; wired by create_app after the sink is built. None
        # means mirroring is disabled — PgStore behaves exactly as before.
        self.mirror: Any = None
        # Blob-encryption DEK; wired by create_app (dek_client.load). None means encryption is
        # off, and crypto.wrap_*/unwrap_* pass through — PgStore behaves exactly as before.
        self._dek: Any = None

    # -- low-level (pooled connection per op, reconnect-on-drop) --------------
    def _json(self, obj: Any):
        return self._Json(obj)

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()

    def _run(self, sql: str, params: tuple = ()) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)

    @contextmanager
    def _transaction(self):
        """Run several statements atomically on ONE borrowed connection. The
        connection is autocommit, so psycopg's transaction() issues an explicit
        BEGIN/COMMIT (ROLLBACK on error) around the block — used by multi-write
        ops like add_operator. Because the whole block holds a single connection,
        the statements are on the same transaction, not spread across the pool."""
        with self._pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    yield cur

    @contextmanager
    def _session_advisory_lock(self, k1: int, k2: int):
        """Hold a Postgres SESSION-level advisory lock on (k1, k2) for the block, on ONE dedicated
        pooled connection. Session-scoped (not xact) so it spans multiple autocommit statements;
        the guarded reads/writes borrow their OWN connection, so the pool must allow >= 2 checkouts
        (default maxsize is 10 — fine). A dropped session releases the lock server-side, so a
        failed unlock is non-fatal: the connection is CLOSED (releasing the lock) rather than
        returned to the pool still holding it (which would wedge that key forever)."""
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                # ::int4 casts pin the two-arg overload. Postgres has pg_advisory_lock(int,int)
                # and (bigint) but NOT (bigint,bigint); if psycopg adapts the keys as bigint the
                # call would fail to resolve and 500 every push, so cast explicitly.
                cur.execute("SELECT pg_advisory_lock(%s::int4, %s::int4)", (k1, k2))
            try:
                yield
            finally:
                try:
                    with conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s::int4, %s::int4)", (k1, k2))
                except Exception:
                    _log.debug("pg_advisory_unlock failed; closing connection to release lock",
                               exc_info=True)
                    _safe_close(conn)

    @contextmanager
    def advisory_lock(self, engagement_id: str, operator_id: str):
        """Cluster-wide serialization for the per-operator audit read-tip -> assign-seq -> INSERT
        section, lifting the multi-worker half of R1. The in-process ingest lock in app.py only
        serializes threads inside ONE worker; with >1 worker two processes can still read the same
        chain tip, compute the same seq and collide on the audit PK. This holds a session advisory
        lock keyed on (engagement, operator), so a second worker's push for the SAME operator
        blocks here until release, while distinct (eng, op) pairs hash to different keys and never
        wait on each other."""
        k1, k2 = _advisory_keys(engagement_id, operator_id)
        with self._session_advisory_lock(k1, k2):
            yield

    @contextmanager
    def management_advisory_lock(self):
        """Cluster-wide serialization for the SINGLE global management audit chain (audit_chain):
        the read-tip -> assign-seq (= len(chain)) -> INSERT section (M10). The management chain's
        seq is app-assigned, so under >1 worker two concurrent management writes read the same tip,
        compute the same seq and collide on the audit_chain PK — the per-operator chain got an
        advisory lock but the management chain never did. A FIXED key in a distinct namespace
        (_ADVISORY_NS_MGMT) serializes every management write against each other but never against
        a per-(eng,op) operator-chain lock or a per-engagement push lock (different high key)."""
        with self._session_advisory_lock(_ADVISORY_NS_MGMT, 0):
            yield

    @contextmanager
    def engagement_push_lock(self, engagement_id: str):
        """Per-ENGAGEMENT serialization for the push aggregates read-modify-write
        (aggregates_subset -> merge -> write_aggregates) (M12). The RMW is non-atomic and held no
        lock, so two concurrent pushes to the same fingerprint could tear a fresher last_seen
        against older data/data_operator (the upsert splits last_seen=GREATEST from data=EXCLUDED).
        Keyed in a distinct namespace (_ADVISORY_NS_PUSH) so it serializes ALL operators pushing to
        one engagement without colliding with the operator-chain or management locks."""
        with self._session_advisory_lock(_ADVISORY_NS_PUSH,
                                         _engagement_advisory_key(engagement_id)):
            yield

    def close(self) -> None:
        self._pool.close()

    # -- schema migrations: bring an existing pgdata volume up to date -------
    def apply_migrations(self, directory=None) -> list[str]:
        """Apply any migration SQL the DB has not recorded, in order, recording each in
        schema_migrations. Returns the filenames applied this run (empty when current).

        MIGRATION CONTRACT — both required by how a legacy volume is handled:
          * Every migration MUST be idempotent (CREATE TABLE IF NOT EXISTS,
            INSERT ... ON CONFLICT DO NOTHING, ...). A pgdata volume that predates the
            schema_migrations table has NO record, so on its first boot the runner sees
            applied=∅ and re-executes EVERY file to guarantee the newest one lands. A
            non-idempotent statement would then fail on that legacy volume and, because
            app.py leaves this call uncaught (fail-fast), refuse to boot the upgraded
            stack. Once schema_migrations exists, only genuinely new files apply.
          * Each file runs as ONE script (no params -> simple query protocol), i.e.
            inside a single transaction. A migration needing a NON-transactional
            statement (CREATE INDEX CONCURRENTLY, ALTER TYPE ... ADD VALUE on old PG) is
            NOT expressible here — extend the runner to a per-statement execute, or apply
            it out-of-band, before adding one.

        Safe on every boot: a fresh volume where initdb already ran the SQL just re-runs
        the IF-NOT-EXISTS DDL as a no-op and records it."""
        from pathlib import Path

        from . import migrations as mig
        directory = Path(directory) if directory else mig.migrations_dir()
        available = mig.discover_migrations(directory)
        if not available:
            return []
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations ("
                    "  filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
                cur.execute("SELECT filename FROM schema_migrations")
                applied = {r["filename"] for r in cur.fetchall()}
                done: list[str] = []
                for name in mig.pending_migrations(available, applied):
                    sql = (directory / name).read_text(encoding="utf-8")
                    cur.execute(sql)  # DDL script; carries its own BEGIN/COMMIT
                    cur.execute(
                        "INSERT INTO schema_migrations (filename) VALUES (%s) "
                        "ON CONFLICT (filename) DO NOTHING", (name,))
                    done.append(name)
                return done

    # -- trust store: queried LIVE per request (the MemoryStore twin holds sets) --
    # A fingerprint is trusted iff it has a non-revoked operator_certs row AND the
    # owning operator is active; enrollment is an engagement_enrollment membership.
    # Reading straight from the tables means a lead's runtime add/revoke is visible
    # on the very next request with no app restart.
    def is_trusted_fingerprint(self, fingerprint: str) -> bool:
        fp = (fingerprint or "").strip().lower()
        if not fp:
            return False
        rows = self._all(
            "SELECT 1 FROM operator_certs c "
            "JOIN operators o ON o.id = c.operator_id "
            "WHERE c.fingerprint = %s AND c.revoked_at IS NULL "
            "AND o.status = 'active' LIMIT 1",
            (fp,))
        return bool(rows)

    def is_enrolled(self, operator_id: str, engagement_id: str) -> bool:
        if not operator_id or not engagement_id:
            return False
        rows = self._all(
            "SELECT 1 FROM engagement_enrollment "
            "WHERE operator_id = %s AND engagement_id = %s LIMIT 1",
            (operator_id, engagement_id))
        return bool(rows)

    def add_operator(self, operator_id: str, fingerprint: str,
                     engagements: list[str] | None = None,
                     display_name: str = "") -> None:
        """Enroll (or re-activate) an operator + cert + engagements, ATOMICALLY.

        The seam the lead's 'Add operator' flow builds on. All writes run in one
        transaction, so a mid-sequence failure rolls back rather than leaving a
        half-enrolled operator (trusted cert but no engagements, or vice versa).

        PRECONDITION (the future enrollment endpoint validates this before calling,
        returning a clean 409): the fingerprint is not already LIVE under a
        DIFFERENT operator. A fingerprint is one operator's identity; a cross-
        operator collision violates the partial-unique live-fp index (or the legacy
        operators.cert_fingerprint UNIQUE) and rolls the whole call back — trust is
        never left corrupt. Re-seeding the same operator, or rotating in a second
        cert for the same operator, is fine."""
        fp = (fingerprint or "").strip().lower()
        engs = [e for e in (engagements or []) if e]
        with self._transaction() as cur:
            # Keep the legacy single-cert column in sync so it can't go stale; the
            # authoritative trust source is operator_certs below.
            cur.execute(
                "INSERT INTO operators (id, cert_fingerprint, display_name, status) "
                "VALUES (%s, %s, %s, 'active') "
                "ON CONFLICT (id) DO UPDATE SET status = 'active', "
                "  cert_fingerprint = EXCLUDED.cert_fingerprint, "
                "  display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), "
                "                          operators.display_name)",
                (operator_id, fp, display_name))
            cur.execute(
                "INSERT INTO operator_certs (operator_id, fingerprint) VALUES (%s, %s) "
                "ON CONFLICT (operator_id, fingerprint) DO UPDATE SET revoked_at = NULL",
                (operator_id, fp))
            for eng in engs:
                cur.execute(
                    "INSERT INTO engagement_enrollment (operator_id, engagement_id) "
                    "VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (operator_id, eng))

    def seed_operators(self, roster: list[tuple[str, str, set[str]]]) -> int:
        """One-time bootstrap of the trust store from trust.json (config.resolve_
        operators). No-op if ANY operator already exists, so it seeds only a fresh
        DB and never resurrects an operator a lead revoked at runtime once the DB is
        authoritative. Returns the number of operators seeded (0 when skipped)."""
        if self._all("SELECT 1 FROM operators LIMIT 1"):
            return 0
        n = 0
        for operator_id, fp, engs in roster:
            self.add_operator(operator_id, fp, sorted(engs))
            n += 1
        return n

    def revoke_fingerprint(self, fingerprint: str) -> bool:
        """Revoke a single cert (tombstone, not delete — history stays auditable).
        Returns True if a live cert was revoked."""
        fp = (fingerprint or "").strip().lower()
        rows = self._all(
            "UPDATE operator_certs SET revoked_at = now() "
            "WHERE fingerprint = %s AND revoked_at IS NULL RETURNING operator_id",
            (fp,))
        return bool(rows)

    # -- enrollment tokens (one-time join tokens; hash-only, like MemoryStore) ---
    def create_enrollment_token(self, token_hash: str, operator_id: str,
                                engagements: list[str] | None = None,
                                expires_at: str = "", created_by: str = "") -> None:
        self._run(
            "INSERT INTO enrollment_tokens "
            "(token_hash, operator_id, engagements, created_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (token_hash) DO NOTHING",
            (token_hash, operator_id, sorted(engagements or []), created_by, expires_at))

    def find_enrollment_token(self, token_hash: str) -> dict | None:
        rows = self._all(
            "SELECT token_hash, operator_id, engagements, expires_at, used_at, created_by "
            "FROM enrollment_tokens WHERE token_hash = %s", (token_hash,))
        if not rows:
            return None
        r = rows[0]
        return {
            "token_hash": r["token_hash"], "operator_id": r["operator_id"],
            "engagements": list(r["engagements"] or []),
            "expires_at": _iso(r["expires_at"]),
            "used_at": _iso(r["used_at"]) if r["used_at"] else None,
            "created_by": r["created_by"],
        }

    def mark_enrollment_token_used(self, token_hash: str, used_at: str) -> bool:
        """Atomic single-use claim: succeeds only while used_at IS NULL."""
        rows = self._all(
            "UPDATE enrollment_tokens SET used_at = %s "
            "WHERE token_hash = %s AND used_at IS NULL RETURNING token_hash",
            (used_at, token_hash))
        return bool(rows)

    def release_enrollment_token(self, token_hash: str) -> None:
        self._run(
            "UPDATE enrollment_tokens SET used_at = NULL WHERE token_hash = %s",
            (token_hash,))

    # -- named lead accounts + operator roster (mirror MemoryStore) --------------
    def find_lead(self, username: str) -> dict | None:
        rows = self._all(
            "SELECT username, password_hash FROM lead_accounts WHERE username = %s",
            (username,))
        if not rows:
            return None
        return {"username": rows[0]["username"], "password_hash": rows[0]["password_hash"]}

    def create_lead(self, username: str, password_hash: str) -> bool:
        """Insert a lead; False if the username already exists (ON CONFLICT no-op)."""
        rows = self._all(
            "INSERT INTO lead_accounts (username, password_hash) VALUES (%s, %s) "
            "ON CONFLICT (username) DO NOTHING RETURNING username",
            (username, password_hash))
        return bool(rows)

    def update_lead(self, username: str, *, new_username: str | None = None,
                    new_password_hash: str | None = None) -> bool:
        """Rename a lead and/or set its password in one UPDATE. False if the source
        username does not exist or the new username collides with another account (PK
        unique violation). Only the column fragments are interpolated (never user data);
        every value is bound. Twins MemoryStore.update_lead."""
        sets: list[str] = []
        params: list = []
        if new_username and new_username != username:
            sets.append("username = %s")
            params.append(new_username)
        if new_password_hash is not None:
            sets.append("password_hash = %s")
            params.append(new_password_hash)
        if not sets:
            return False
        params.append(username)
        try:
            rows = self._all(
                f"UPDATE lead_accounts SET {', '.join(sets)} "
                "WHERE username = %s RETURNING username",
                tuple(params))
        except psycopg.errors.UniqueViolation:
            return False
        return bool(rows)

    def list_operators(self) -> list[dict]:
        rows = self._all(
            "SELECT o.id, o.status, "
            "  COALESCE(array_agg(e.engagement_id) FILTER (WHERE e.engagement_id IS NOT NULL), "
            "           '{}') AS engagements "
            "FROM operators o "
            "LEFT JOIN engagement_enrollment e ON e.operator_id = o.id "
            "GROUP BY o.id, o.status ORDER BY o.id")
        return [{"id": r["id"], "status": r["status"],
                 "engagements": sorted(r["engagements"] or [])} for r in rows]

    def operator_exists(self, operator_id: str) -> bool:
        return bool(self._all(
            "SELECT 1 FROM operators WHERE id = %s LIMIT 1", (operator_id,)))

    def grant_engagement(self, operator_id: str, engagement_id: str) -> bool:
        """Grant an operator access to an engagement (lead action). Idempotent."""
        if not operator_id or not engagement_id:
            return False
        self._run(
            "INSERT INTO engagement_enrollment (operator_id, engagement_id) "
            "VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (operator_id, engagement_id))
        return True

    def revoke_operator(self, operator_id: str) -> bool:
        """Fully revoke, ATOMICALLY: flip the operator to 'revoked' (is_trusted_fingerprint
        gates on 'active'), tombstone all their live certs, and drop every engagement grant
        so no orphaned enrollment survives (matches MemoryStore; an orphaned grant let a
        lead assign into a revoked, un-pushable identity). True if the operator existed.
        All three writes run in one transaction, so a mid-sequence failure rolls back
        rather than leaving a half-revoked operator."""
        with self._transaction() as cur:
            cur.execute(
                "UPDATE operators SET status = 'revoked' WHERE id = %s RETURNING id",
                (operator_id,))
            if cur.fetchone() is None:
                return False
            cur.execute(
                "UPDATE operator_certs SET revoked_at = now() "
                "WHERE operator_id = %s AND revoked_at IS NULL",
                (operator_id,))
            cur.execute(
                "DELETE FROM engagement_enrollment WHERE operator_id = %s",
                (operator_id,))
        return True

    # -- operator presence (ITEM 9; twins MemoryStore) ----------------------
    def touch_presence(self, operator_id: str, engagement_id: str, activity: str,
                       source_ip: str = "") -> None:
        """Server-stamped liveness upsert keyed on (operator_id, engagement_id). last_seen is
        set by the DB's now() — never client-supplied — so a beacon/body can't poison freshness."""
        self._run(
            "INSERT INTO operator_presence "
            "(operator_id, engagement_id, last_seen, last_activity, source_ip) "
            "VALUES (%s, %s, now(), %s, %s) "
            "ON CONFLICT (operator_id, engagement_id) DO UPDATE SET "
            "  last_seen = now(), last_activity = EXCLUDED.last_activity, "
            "  source_ip = EXCLUDED.source_ip",
            (operator_id, engagement_id or "", activity or "", source_ip or ""))

    def list_presence(self, engagement_id: str | None = None) -> list[dict]:
        if engagement_id is not None:
            rows = self._all(
                "SELECT operator_id, engagement_id, last_seen, last_activity, source_ip "
                "FROM operator_presence WHERE engagement_id = %s ORDER BY operator_id",
                (engagement_id,))
        else:
            rows = self._all(
                "SELECT operator_id, engagement_id, last_seen, last_activity, source_ip "
                "FROM operator_presence ORDER BY operator_id, engagement_id")
        return [{"operator_id": r["operator_id"], "engagement_id": r["engagement_id"],
                 "last_seen": _iso(r["last_seen"]), "last_activity": r["last_activity"] or "",
                 "source_ip": r["source_ip"] or ""} for r in rows]

    # -- assignments (mirror MemoryStore) -----------------------------------
    _ASSIGN_COLS = ("id, engagement_id, operator_id, target_type, target_value, "
                    "note, status, assigned_by, priority, decline_reason, reassigned_from")

    @staticmethod
    def _assign_row(r: dict) -> dict:
        return {"id": int(r["id"]), "engagement_id": r["engagement_id"],
                "operator_id": r["operator_id"], "target_type": r["target_type"],
                "target_value": r["target_value"], "note": r["note"],
                "status": r["status"], "assigned_by": r["assigned_by"],
                "priority": r.get("priority") or "normal",
                "decline_reason": r.get("decline_reason") or "",
                "reassigned_from": r.get("reassigned_from") or ""}

    def create_assignment(self, engagement_id: str, operator_id: str, target_type: str,
                          target_value: str, note: str = "", assigned_by: str = "",
                          priority: str = "normal") -> dict:
        rows = self._all(
            "INSERT INTO assignments "
            "(engagement_id, operator_id, target_type, target_value, note, assigned_by, priority) "
            f"VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING {self._ASSIGN_COLS}",
            (engagement_id, operator_id, target_type, target_value, note, assigned_by,
             priority or "normal"))
        return self._assign_row(rows[0])

    def list_assignments(self, engagement_id: str | None = None,
                         operator_id: str | None = None) -> list[dict]:
        where, params = [], []
        if engagement_id is not None:
            where.append("engagement_id = %s"); params.append(engagement_id)
        if operator_id is not None:
            where.append("operator_id = %s"); params.append(operator_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = self._all(
            f"SELECT {self._ASSIGN_COLS} FROM assignments{clause} ORDER BY id",
            tuple(params))
        return [self._assign_row(r) for r in rows]

    def update_assignment_status(self, assignment_id: int, operator_id: str,
                                 status: str, reason: str = "") -> dict | None:
        # A 'declined' status records decline_reason; any other status leaves the stored
        # reason untouched (COALESCE(NULL, ...) keeps the existing value). Owner-scoped.
        dr = reason if status == "declined" else None
        rows = self._all(
            "UPDATE assignments SET status = %s, updated_at = now(), "
            "  decline_reason = COALESCE(%s, decline_reason) "
            f"WHERE id = %s AND operator_id = %s RETURNING {self._ASSIGN_COLS}",
            (status, dr, assignment_id, operator_id))
        return self._assign_row(rows[0]) if rows else None

    def reassign_assignment(self, assignment_id: int, new_operator_id: str,
                            by: str = "") -> dict | None:
        """Lead reassign: reassigned_from is stamped from the OLD operator_id (Postgres SET RHS
        reads the pre-UPDATE row), the item moves to new_operator_id, resets to 'assigned' and
        clears decline_reason. None if the id is unknown."""
        rows = self._all(
            "UPDATE assignments SET operator_id = %s, reassigned_from = operator_id, "
            "  status = 'assigned', decline_reason = '', updated_at = now() "
            f"WHERE id = %s RETURNING {self._ASSIGN_COLS}",
            (new_operator_id, assignment_id))
        return self._assign_row(rows[0]) if rows else None

    def update_assignment_admin(self, assignment_id: int, *, priority: str | None = None,
                                note: str | None = None, status: str | None = None,
                                by: str = "") -> dict | None:
        """Lead partial edit: only non-None fields are written; the lead may set ANY status. Only
        column fragments are interpolated (never user data); every value is bound. None if nothing
        to change or the id is unknown."""
        sets: list[str] = []
        params: list = []
        if priority is not None:
            sets.append("priority = %s"); params.append(priority)
        if note is not None:
            sets.append("note = %s"); params.append(note)
        if status is not None:
            sets.append("status = %s"); params.append(status)
        if not sets:
            return None
        sets.append("updated_at = now()")
        params.append(assignment_id)
        rows = self._all(
            f"UPDATE assignments SET {', '.join(sets)} "
            f"WHERE id = %s RETURNING {self._ASSIGN_COLS}",
            tuple(params))
        return self._assign_row(rows[0]) if rows else None

    def advance_assignments(self, assignment_ids: list[int], operator_id: str) -> list[int]:
        """Auto-advance on push: ONE guarded, set-based UPDATE ('assigned' ->
        'in_progress') scoped to the owner, returning the ids that actually moved. The
        status='assigned' predicate keeps it atomic and race-safe — it never reopens an
        in_progress/done item, and concurrent pushes advance each id once."""
        ids = list(assignment_ids)
        if not ids:
            return []
        rows = self._all(
            "UPDATE assignments SET status = 'in_progress', updated_at = now() "
            "WHERE id = ANY(%s) AND operator_id = %s AND status = 'assigned' RETURNING id",
            (ids, operator_id))
        return [int(r["id"]) for r in rows]

    # -- aggregates: read reconstructs the core map; write upserts it --------
    _AGG_COLS = ("engagement_id, fingerprint, source, severity, title, asset, "
                 "reported_by, first_seen, last_seen, data, data_operator, promoted, "
                 "withdrawn_by, withdrawn, lead_withdrawn, withdrawn_reason, withdrawn_at")

    def _row_to_agg(self, r: dict) -> AggFinding:
        # Per-row isolation: a single undecryptable blob (wrong/rotated DEK, or reads while the DEK
        # is unavailable) degrades to empty detail + a log line, never a 500 on the whole listing.
        try:
            data = crypto.unwrap_json(r["data"], self._dek) or {}
        except crypto.BlobDecryptError:
            _log.warning("findings_agg.data undecryptable for %s/%s — showing empty detail",
                         r.get("engagement_id"), r.get("fingerprint"))
            data = {}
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
            data=data,
            data_operator=r.get("data_operator") or "",
            promoted=bool(r.get("promoted")),
            withdrawn_by=set(r.get("withdrawn_by") or []),
            withdrawn=bool(r.get("withdrawn")),
            lead_withdrawn=bool(r.get("lead_withdrawn")),
            withdrawn_reason=r.get("withdrawn_reason") or "",
            withdrawn_at=_iso(r["withdrawn_at"]) if r.get("withdrawn_at") else "",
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

    def aggregates_subset(self, keys: Iterable[tuple[str, str]]) -> dict[tuple, AggFinding]:
        """Batch-scoped read: reconstruct ONLY the aggregate rows whose (engagement_id,
        fingerprint) keys are in `keys` — the input core.fingerprint.merge needs on the push
        hot path, replacing the whole-table `aggregates` getter (ITEM 8). Grouped by engagement
        so each query is a single index-backed `WHERE engagement_id=%s AND fingerprint=ANY(%s)`
        over the (engagement_id, fingerprint) PRIMARY KEY — O(batch), not O(table). Reuses
        _AGG_COLS/_row_to_agg so a row is byte-identical to what the getter would return; an
        empty `keys` issues no query at all. psycopg3 adapts the Python list to a Postgres array
        for `= ANY(%s)`."""
        by_eng: dict[str, list[str]] = {}
        for eng, fp in keys:
            by_eng.setdefault(eng, []).append(fp)
        out: dict[tuple, AggFinding] = {}
        for eng, fps in by_eng.items():
            rows = self._all(
                f"SELECT {self._AGG_COLS} FROM findings_agg "
                "WHERE engagement_id = %s AND fingerprint = ANY(%s)", (eng, fps))
            for r in rows:
                agg = self._row_to_agg(r)
                out[(agg.engagement_id, agg.fingerprint)] = agg
        return out

    def _upsert_agg(self, agg: AggFinding) -> None:
        # `promoted` is written on INSERT only; the ON CONFLICT SET omits it so a
        # re-push never clobbers sticky operator triage (set_promoted owns it).
        self._run(
            "INSERT INTO findings_agg "
            "(engagement_id, fingerprint, source, severity, title, asset, "
            " reported_by, first_seen, last_seen, data, data_operator, promoted, "
            " withdrawn_by, withdrawn, lead_withdrawn, withdrawn_reason, withdrawn_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (engagement_id, fingerprint) DO UPDATE SET "
            "  source = EXCLUDED.source, severity = EXCLUDED.severity, "
            "  title = EXCLUDED.title, asset = EXCLUDED.asset, data = EXCLUDED.data, "
            # data_operator mirrors the merge result (it moves in lockstep with `data`), so it
            # updates on conflict — unlike `promoted`, which is INSERT-only sticky triage.
            "  data_operator = EXCLUDED.data_operator, "
            "  last_seen = GREATEST(findings_agg.last_seen, EXCLUDED.last_seen), "
            "  first_seen = LEAST(findings_agg.first_seen, EXCLUDED.first_seen), "
            "  reported_by = ARRAY(SELECT DISTINCT unnest("
            "     findings_agg.reported_by || EXCLUDED.reported_by)), "
            # withdrawn_by is REPLACED (not unioned like reported_by): the Python merge is
            # authoritative over a whole-table read, and a UNION would resurrect an operator
            # the merge just discarded on a re-assertion. withdrawn OR-s in the persisted
            # lead flag so a stale concurrent operator push can't un-hide a lead-withdrawn
            # finding. lead_withdrawn and withdrawn_at are INSERT-only sticky (like promoted):
            # omitted from the SET so an operator re-push never clears a lead's decision.
            "  withdrawn_by = EXCLUDED.withdrawn_by, "
            "  withdrawn = (EXCLUDED.withdrawn OR findings_agg.lead_withdrawn), "
            "  withdrawn_reason = EXCLUDED.withdrawn_reason",
            (agg.engagement_id, agg.fingerprint, agg.source, agg.severity,
             agg.title, agg.asset, sorted(agg.reported_by), agg.first_seen,
             agg.last_seen, self._json(crypto.wrap_json(agg.data, self._dek)), agg.data_operator,
             bool(agg.promoted), sorted(agg.withdrawn_by), bool(agg.withdrawn),
             bool(agg.lead_withdrawn), agg.withdrawn_reason,
             (agg.withdrawn_at or None)),
        )

    def write_aggregates(self, aggs: Iterable[AggFinding]) -> None:
        """Upsert ONLY the rows the merge actually changed (delta['changed']) — replacing the
        whole-map `aggregates` setter on the push hot path (ITEM 8). Delegates to the existing
        idempotent _upsert_agg unchanged, so GREATEST/LEAST last_seen/first_seen, the reported_by
        union, the withdrawn OR-in of the sticky lead flag, and INSERT-only promoted/lead_withdrawn
        are all preserved verbatim — merge correctness and provenance are untouched. O(changed),
        not O(table)."""
        for agg in aggs:
            self._upsert_agg(agg)

    # -- P1 read/triage queries (mirror MemoryStore) ------------------------
    def list_findings(self, engagement_id: str | None = None,
                      severity: str | None = None,
                      promoted: bool | None = None,
                      include_withdrawn: bool = False) -> list[AggFinding]:
        where, params = [], []
        if engagement_id is not None:
            where.append("engagement_id = %s"); params.append(engagement_id)
        if severity is not None:
            where.append("lower(severity) = lower(%s)"); params.append(severity)
        if promoted is not None:
            where.append("promoted = %s"); params.append(promoted)
        # THE hiding chokepoint: withdrawn findings drop from every lead surface at once
        # (findings list + count, asset grid/detail, picker badge, metrics) because they all
        # funnel through list_findings and the asset/metric computations are pure over its rows.
        if not include_withdrawn:
            where.append("NOT withdrawn")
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

    def set_lead_withdrawn(self, engagement_id: str, fingerprint: str,
                           on: bool, by: str = "", reason: str = "") -> AggFinding | None:
        # Lead-owned hide/restore (gap #2), sticky and separate from operator retraction. On
        # restore (on=False) `withdrawn` re-derives from the operator sets, so a finding that
        # operators still assert reappears while one they'd all withdrawn stays hidden.
        rows = self._all(
            "UPDATE findings_agg SET lead_withdrawn = %s, "
            "  withdrawn = (%s OR (array_length(reported_by, 1) IS NOT NULL "
            "                      AND reported_by <@ withdrawn_by)), "
            "  withdrawn_at = now(), withdrawn_reason = %s "
            "WHERE engagement_id = %s AND fingerprint = %s "
            f"RETURNING {self._AGG_COLS}",
            (bool(on), bool(on), reason, engagement_id, fingerprint))
        return self._row_to_agg(rows[0]) if rows else None

    # -- command log (P2): deduped per-command, reported_by unions -----------
    def add_commands(self, rows: list[dict]) -> int:
        for r in rows:
            self._run(
                "INSERT INTO command_log "
                "(engagement_id, fingerprint, ts, agent_name, command, target, "
                " target_host, target_ip, target_url, exit_code, blocked, reported_by, "
                " output, output_full_len) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (engagement_id, fingerprint) DO UPDATE SET "
                "  reported_by = ARRAY(SELECT DISTINCT unnest("
                "     command_log.reported_by || EXCLUDED.reported_by)), "
                # Backfill output once (a row first pushed by an older client); never overwrite.
                "  output_full_len = CASE WHEN command_log.output IS NULL "
                "     THEN EXCLUDED.output_full_len ELSE command_log.output_full_len END, "
                "  output = COALESCE(command_log.output, EXCLUDED.output)",
                (r["engagement_id"], r["fingerprint"], r["ts"], r.get("agent_name", ""),
                 r.get("command", ""), r.get("target", ""), r.get("target_host", ""),
                 r.get("target_ip", ""), r.get("target_url", ""), r.get("exit_code"),
                 bool(r.get("blocked")), sorted(r.get("reported_by") or []),
                 # Sealed with the data key like operator_audit.output; empty -> NULL so a
                 # later push can still backfill it.
                 crypto.wrap_text(r.get("output") or None, self._dek),
                 int(r.get("output_full_len") or 0)))
        return len(rows)

    def commands_for(self, engagement_id: str, with_output: bool = False) -> list[dict]:
        """The engagement's command log, oldest first. Output is only read (and decrypted) when
        asked for: one asset's detail needs it; the grid and the 8s metrics poll never do."""
        cols = ("ts, agent_name, command, target, target_host, target_ip, target_url, "
                "exit_code, blocked, reported_by")
        if with_output:
            cols += ", output, output_full_len"
        rows = self._all(
            f"SELECT {cols} FROM command_log WHERE engagement_id = %s ORDER BY ts ASC",
            (engagement_id,))
        out = []
        for r in rows:
            c = {
                "ts": _iso(r["ts"]), "agent_name": r["agent_name"], "command": r["command"],
                "target": r["target"], "target_host": r["target_host"] or "",
                "target_ip": r["target_ip"] or "", "target_url": r["target_url"] or "",
                "exit_code": r["exit_code"], "blocked": bool(r["blocked"]),
                "reported_by": list(r["reported_by"] or []),
            }
            if with_output:
                # Per-row isolation, as in _oa_row: an undecryptable output degrades to a marker
                # instead of 500ing the asset detail.
                try:
                    c["output"] = crypto.unwrap_text(r["output"], self._dek) or ""
                except crypto.BlobDecryptError:
                    _log.warning("command_log.output undecryptable for %s", engagement_id)
                    c["output"] = "[output unavailable: decryption failed]"
                c["output_full_len"] = int(r["output_full_len"] or 0)
            out.append(c)
        return out

    # -- per-operator audit log (P3): append-only, hash-chained per operator --
    _OA_COLS = ("engagement_id, operator_id, seq, fingerprint, ts, event_type, "
                "agent_name, command, target, output, source_ip, exit_code, "
                "payload_hash, prev_hash, entry_hash")

    def _oa_row(self, r: dict) -> dict:
        # Per-row isolation (see _row_to_agg): an undecryptable output degrades to a marker rather
        # than 500ing the whole audit listing. The marker won't match the plaintext payload hash, so
        # verify_operator_chain surfaces the affected row as unverified — a loud, non-fatal signal.
        try:
            output = crypto.unwrap_text(r["output"], self._dek) or ""
        except crypto.BlobDecryptError:
            _log.warning("operator_audit.output undecryptable for %s/%s seq=%s",
                         r.get("engagement_id"), r.get("operator_id"), r.get("seq"))
            output = "[output unavailable: decryption failed]"
        return {
            "engagement_id": r["engagement_id"], "operator_id": r["operator_id"],
            "seq": int(r["seq"]), "fingerprint": r["fingerprint"], "ts": r["ts"] or "",
            "event_type": r["event_type"] or "", "agent_name": r["agent_name"] or "",
            "command": r["command"] or "", "target": r["target"] or "",
            "output": output, "source_ip": r["source_ip"] or "",
            "exit_code": r["exit_code"], "payload_hash": r["payload_hash"],
            "prev_hash": r["prev_hash"], "entry_hash": r["entry_hash"],
        }

    def operator_audit_chain(self, engagement_id: str,
                             operator_id: str) -> list[AuditEntry]:
        rows = self._all(
            "SELECT seq, ts, operator_id, event_type, payload_hash, prev_hash, entry_hash "
            "FROM operator_audit WHERE engagement_id = %s AND operator_id = %s "
            "ORDER BY seq ASC", (engagement_id, operator_id))
        return operator_audit_mod.rows_to_chain(rows)

    def operator_audit_fingerprints(self, engagement_id: str,
                                    operator_id: str) -> set[str]:
        rows = self._all(
            "SELECT fingerprint FROM operator_audit "
            "WHERE engagement_id = %s AND operator_id = %s",
            (engagement_id, operator_id))
        return {r["fingerprint"] for r in rows}

    def add_operator_audit(self, rows: list[dict]) -> int:
        # seq is app-assigned from the chain tip read just before this call, so the ON CONFLICT
        # arbiter is the fingerprint index (dedup a replay); a genuinely-new row is a fresh seq.
        # Two concurrent same-(engagement, operator) batches could otherwise compute the same seq
        # and collide on the PRIMARY KEY (a gap-free chain rules out a BIGSERIAL). The app.py
        # /v1/audit handler now wraps read-tip -> assign-seq -> this INSERT in BOTH the in-process
        # ingest lock AND PgStore.advisory_lock (a Postgres session advisory lock keyed on
        # (eng,op)), so the section is serialized across threads AND worker processes — the F4
        # multi-worker gap is closed. Distinct operators still ingest concurrently.
        added = 0
        for r in rows:
            res = self._all(
                "INSERT INTO operator_audit "
                f"({self._OA_COLS}) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (engagement_id, operator_id, fingerprint) DO NOTHING "
                "RETURNING seq",
                (r["engagement_id"], r["operator_id"], r["seq"], r["fingerprint"],
                 r.get("ts", ""), r.get("event_type", ""), r.get("agent_name", ""),
                 r.get("command", ""), r.get("target", ""),
                 crypto.wrap_text(r.get("output", ""), self._dek),
                 r.get("source_ip", ""), r.get("exit_code"),
                 r["payload_hash"], r["prev_hash"], r["entry_hash"]))
            if res:
                added += 1
                # Mirror ONLY the rows the INSERT actually wrote (res truthy). A skipped
                # duplicate must not be mirrored, or the mirror gains a seq the DB lacks.
                _mirror_enqueue_operator(self, r)
        return added

    def operator_audit_for(self, engagement_id: str) -> list[dict]:
        rows = self._all(
            f"SELECT {self._OA_COLS} FROM operator_audit "
            "WHERE engagement_id = %s ORDER BY operator_id, seq ASC", (engagement_id,))
        return [self._oa_row(r) for r in rows]

    def audit_engagements(self) -> set[str]:
        """Engagement ids with synced audit entries (mirrors MemoryStore) so the picker
        can surface an engagement whose only activity so far is a synced command log."""
        rows = self._all("SELECT DISTINCT engagement_id FROM operator_audit")
        return {r["engagement_id"] for r in rows}

    # -- engagement metadata (HC -> CP; migration 011; twins MemoryStore) --------
    def upsert_engagement(self, engagement_id: str, name: str = "",
                          engagement_type: str = "", phase: str = "") -> None:
        """Store (or refresh) one engagement's HC-pushed metadata, keyed on engagement_id.
        HC owns the data and overwrites on every sync, so this is an idempotent upsert (mirror
        of _upsert_agg): a re-push of the same values is harmless and bumps updated_at."""
        if not engagement_id:
            return
        self._run(
            "INSERT INTO engagements (engagement_id, name, engagement_type, phase) "
            "VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (engagement_id) DO UPDATE SET "
            "  name = EXCLUDED.name, engagement_type = EXCLUDED.engagement_type, "
            "  phase = EXCLUDED.phase, updated_at = now()",
            (engagement_id, name or "", engagement_type or "", phase or ""))

    def list_engagements(self) -> dict[str, dict]:
        """All engagement metadata, keyed by id -> {name, engagement_type, phase}. The
        picker attaches this to each metrics entry (empty strings when an id has no row)."""
        rows = self._all(
            "SELECT engagement_id, name, engagement_type, phase FROM engagements")
        return {r["engagement_id"]: {
            "name": r["name"] or "", "engagement_type": r["engagement_type"] or "",
            "phase": r["phase"] or "",
        } for r in rows}

    def archived_engagements(self) -> set[str]:
        """Ids a lead has archived — hidden from the active picker/metrics roster (gap #2)."""
        rows = self._all("SELECT engagement_id FROM engagements WHERE archived")
        return {r["engagement_id"] for r in rows}

    def archive_engagement(self, engagement_id: str, on: bool, by: str = "") -> bool:
        """Lead archives / unarchives a whole engagement. Creates the row if only findings
        exist (name/type/phase default to ''); upsert_engagement leaves `archived` untouched,
        so an HC meta re-push never clears a lead's decision."""
        if not engagement_id:
            return False
        self._run(
            "INSERT INTO engagements (engagement_id, archived, archived_at, archived_by) "
            "VALUES (%s, %s, CASE WHEN %s THEN now() ELSE NULL END, %s) "
            "ON CONFLICT (engagement_id) DO UPDATE SET "
            "  archived = EXCLUDED.archived, "
            "  archived_at = CASE WHEN EXCLUDED.archived THEN now() ELSE NULL END, "
            "  archived_by = EXCLUDED.archived_by",
            (engagement_id, bool(on), bool(on), by if on else ""))
        return True

    # -- engagement sync policy (LEAD WINS; twins MemoryStore; migration 014) --------
    @staticmethod
    def _sync_policy_row(r: dict) -> dict:
        return {"engagement_id": r["engagement_id"], "operator_id": r["operator_id"],
                "mode": r["mode"], "set_by": r["set_by"] or "",
                "updated_at": _iso(r["updated_at"])}

    def set_engagement_sync_policy(self, engagement_id: str, mode: str, *,
                                   operator_id: str = "", set_by: str = "") -> dict:
        """Lead sets the authoritative sync mode for an engagement. operator_id='' is the
        engagement-wide row (the only one written today). Idempotent upsert keyed on the
        composite PK — a re-set of the same values just refreshes set_by/updated_at."""
        rows = self._all(
            "INSERT INTO engagement_sync_policy (engagement_id, operator_id, mode, set_by) "
            "VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (engagement_id, operator_id) DO UPDATE SET "
            "  mode = EXCLUDED.mode, set_by = EXCLUDED.set_by, updated_at = now() "
            "RETURNING engagement_id, operator_id, mode, set_by, updated_at",
            (engagement_id, operator_id or "", mode, set_by or ""))
        return self._sync_policy_row(rows[0])

    def get_engagement_sync_policy(self, engagement_id: str,
                                   operator_id: str = "") -> dict | None:
        """Resolve the effective policy: a (engagement_id, operator_id) row if operator_id is
        given and one exists, else the engagement-wide (engagement_id, '') row, else None."""
        if operator_id:
            rows = self._all(
                "SELECT engagement_id, operator_id, mode, set_by, updated_at "
                "FROM engagement_sync_policy WHERE engagement_id = %s AND operator_id = %s",
                (engagement_id, operator_id))
            if rows:
                return self._sync_policy_row(rows[0])
        rows = self._all(
            "SELECT engagement_id, operator_id, mode, set_by, updated_at "
            "FROM engagement_sync_policy WHERE engagement_id = %s AND operator_id = ''",
            (engagement_id,))
        return self._sync_policy_row(rows[0]) if rows else None

    def list_engagement_sync_policies(self) -> list[dict]:
        """All stored sync policies (dashboard roster)."""
        rows = self._all(
            "SELECT engagement_id, operator_id, mode, set_by, updated_at "
            "FROM engagement_sync_policy ORDER BY engagement_id, operator_id")
        return [self._sync_policy_row(r) for r in rows]

    # -- box-wide settings KV (cp_settings; twins MemoryStore; migration 015) --------
    def get_setting(self, key: str) -> dict | None:
        """One settings row {key, value(dict), set_by, updated_at} or None when unset."""
        rows = self._all(
            "SELECT key, value, set_by, updated_at FROM cp_settings WHERE key = %s", (key,))
        if not rows:
            return None
        r = rows[0]
        return {"key": r["key"], "value": r["value"], "set_by": r["set_by"] or "",
                "updated_at": _iso(r["updated_at"])}

    def set_setting(self, key: str, value: dict, *, set_by: str = "") -> dict:
        """Idempotent upsert of one settings row; a re-set refreshes value/set_by/updated_at."""
        rows = self._all(
            "INSERT INTO cp_settings (key, value, set_by) VALUES (%s, %s, %s) "
            "ON CONFLICT (key) DO UPDATE SET "
            "  value = EXCLUDED.value, set_by = EXCLUDED.set_by, updated_at = now() "
            "RETURNING key, value, set_by, updated_at",
            (key, self._json(dict(value)), set_by or ""))
        r = rows[0]
        return {"key": r["key"], "value": r["value"], "set_by": r["set_by"] or "",
                "updated_at": _iso(r["updated_at"])}

    def delete_setting(self, key: str) -> bool:
        """Remove a settings row (revert that key to its env default). True if one was removed."""
        rows = self._all("DELETE FROM cp_settings WHERE key = %s RETURNING key", (key,))
        return bool(rows)

    # -- Phase-2 batch-tip signatures (operator_tip_sig; twins MemoryStore) --------
    _TS_COLS = ("engagement_id, operator_id, seq, entry_hash, alg, sig_b64, "
                "signer_spki_b64")

    def save_tip_signature(self, engagement_id: str, operator_id: str, seq: int,
                           entry_hash: str, alg: str, sig_b64: str,
                           signer_spki_b64: str) -> None:
        """Persist (or refresh) a verified batch-tip signature, keyed on the PRIMARY KEY
        (engagement_id, operator_id, seq). A re-push of the same full-log tip is an
        idempotent overwrite (ON CONFLICT DO UPDATE), never a duplicate row."""
        self._run(
            f"INSERT INTO operator_tip_sig ({self._TS_COLS}) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (engagement_id, operator_id, seq) DO UPDATE SET "
            "  entry_hash = EXCLUDED.entry_hash, alg = EXCLUDED.alg, "
            "  sig_b64 = EXCLUDED.sig_b64, signer_spki_b64 = EXCLUDED.signer_spki_b64, "
            "  received_at = now()",
            (engagement_id, operator_id, int(seq), entry_hash, alg or "", sig_b64,
             signer_spki_b64 or ""))

    def get_tip_signatures(self, engagement_id: str,
                           operator_id: str | None = None) -> list[dict]:
        """Stored tip signatures for an engagement (optionally one operator), seq-ordered
        per operator — the badge re-verify input (twins MemoryStore)."""
        if operator_id is None:
            rows = self._all(
                f"SELECT {self._TS_COLS} FROM operator_tip_sig "
                "WHERE engagement_id = %s ORDER BY operator_id, seq ASC",
                (engagement_id,))
        else:
            rows = self._all(
                f"SELECT {self._TS_COLS} FROM operator_tip_sig "
                "WHERE engagement_id = %s AND operator_id = %s ORDER BY seq ASC",
                (engagement_id, operator_id))
        return [{
            "engagement_id": r["engagement_id"], "operator_id": r["operator_id"],
            "seq": int(r["seq"]), "entry_hash": r["entry_hash"], "alg": r["alg"] or "",
            "sig_b64": r["sig_b64"], "signer_spki_b64": r["signer_spki_b64"] or "",
        } for r in rows]

    def signed_high_water_mark(self, engagement_id: str, operator_id: str) -> int:
        """Highest seq this operator has EVER had a stored signature for, or -1 if never
        (the 0-based-seq-safe never-signed sentinel; twins MemoryStore). A current tip with
        no signature while this is >= 0 is a downgrade."""
        rows = self._all(
            "SELECT COALESCE(MAX(seq), -1) AS hwm FROM operator_tip_sig "
            "WHERE engagement_id = %s AND operator_id = %s",
            (engagement_id, operator_id))
        return int(rows[0]["hwm"]) if rows else -1

    # -- Phase-2 enrolled operator->key anchor cache (operator_cert_keys; twins Memory) --
    def save_operator_spki(self, operator_id: str, fingerprint: str, alg: str,
                           spki_b64: str) -> None:
        """Cache an enrolled leaf SPKI keyed (operator_id, fingerprint). Idempotent
        upsert (ON CONFLICT DO UPDATE). A DB-only fast path for badge re-verify — the trust
        anchor is the off-box mirror identity record, so a forged row here is not proof."""
        if not operator_id or not spki_b64:
            return
        self._run(
            "INSERT INTO operator_cert_keys (operator_id, fingerprint, alg, signer_spki_b64) "
            "VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (operator_id, fingerprint) DO UPDATE SET "
            "  alg = EXCLUDED.alg, signer_spki_b64 = EXCLUDED.signer_spki_b64, "
            "  recorded_at = now()",
            (operator_id, (fingerprint or "").lower(), alg or "", spki_b64))

    def get_operator_spkis(self, operator_id: str) -> set[str]:
        """Every enrolled leaf SPKI cached for the operator (twins MemoryStore)."""
        rows = self._all(
            "SELECT signer_spki_b64 FROM operator_cert_keys WHERE operator_id = %s",
            (operator_id,))
        return {r["signer_spki_b64"] for r in rows if r["signer_spki_b64"]}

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
        # Kept for interface parity with MemoryStore; /healthz uses health_stats().
        return self.events_for(None)

    def health_stats(self) -> dict[str, int]:
        """Cheap row counts for /healthz — ONE round-trip of COUNT(*) subselects,
        so the 5s poll never SELECTs + materializes every findings/events/audit row
        (which the aggregates/events/audit properties would do just to len() them)."""
        rows = self._all(
            "SELECT (SELECT COUNT(*) FROM findings_agg) AS findings, "
            "       (SELECT COUNT(*) FROM event_log)    AS events, "
            "       (SELECT COUNT(*) FROM audit_chain)  AS audit")
        r = rows[0]
        return {"findings": int(r["findings"]), "events": int(r["events"]),
                "audit_len": int(r["audit"])}

    # -- retention / rollup (R4) --------------------------------------------
    # High-volume tables grow without bound. This prunes ONLY the safe-to-expire
    # transient ledger — the `idempotency` table, whose rows are replay-suppression
    # markers with no value once their window has passed. It is deliberately
    # NARROW:
    #   * NEVER the hash-chained audit tables (operator_audit, audit_chain).
    #     Deleting or rolling up rows there breaks chain verification
    #     (core.operator_audit.verify_operator_chain / the management chain), so
    #     safe archival of those is DEFERRED, not done here.
    #   * NOT event_log — it is the pull cursor's backing store; dropping aged rows
    #     would strand a lagging operator mid-cursor.
    #   * NOT command_log — it is a deduped cross-operator aggregate, not transient.
    # Not auto-wired: no background deleter is started here. CP invokes this
    # explicitly (a maintenance route / operator-run sweep) when it wants a prune.
    def prune_expired(self, retention_days: int = 30) -> int:
        """Delete `idempotency` rows older than `retention_days`; return the row
        count removed. A non-positive window is rejected so this can never become a
        prune-everything footgun. Autocommit pooled op — atomic on its own."""
        if retention_days <= 0:
            raise ValueError("retention_days must be >= 1")
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM idempotency "
                    "WHERE created_at < now() - make_interval(days => %s)",
                    (retention_days,))
                return int(cur.rowcount)
