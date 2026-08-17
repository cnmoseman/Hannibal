"""Command Post FastAPI app — thin wiring over `core/`.

Endpoints
  POST /v1/push  — operators push a data-only batch of findings.
  GET  /v1/pull  — cursor-paged, append-only event feed (offline-first sync).
  GET  /         — live aggregate dashboard.

The push path is the whole story: reject untrusted certs, authorize the
engagement, short-circuit idempotent replays, merge/dedupe via
`core.fingerprint.merge`, hash-chain an audit entry, persist, return the delta.
Every hard decision lives in `core/`; this file only routes and marshals.

By default the app runs on an in-memory `MemoryStore` (the P0 walking skeleton,
zero infra). Set DATABASE_URL to swap in `PgStore` from db.py — same shape,
Postgres-durable — with the push handler unchanged.
"""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.concurrency import run_in_threadpool

from core import assignments as assignments_mod
from core import assets as assets_mod
from core import audit_chain as audit
from core import certs
from core import cursor as cursor_mod
from core import enrollment
from core import idempotency as idem
from core import leads
from core import metrics as metrics_mod
from core import operator_audit as operator_audit_mod
from core.fingerprint import Finding, compute_fingerprint, merge

from . import config, dashboard, mtls
from .signer_client import SignerClient, SignerError

_log = logging.getLogger(__name__)

# Severity ordering for list responses (highest first); unknown bands sort last.
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# Assignment vocab.
_TARGET_TYPES = {"host", "ip", "cve", "asset"}
_ASSIGN_STATUSES = {"assigned", "in_progress", "done"}
# Statuses an OPERATOR may set on their own item: they can advance (or reopen) but
# never move it back to 'assigned' (only the lead's create sets that).
_OPERATOR_STATUSES = {"in_progress", "done"}


# --------------------------------------------------------------------------- #
# In-memory store (P0). Holds exactly what core/ produces; no logic of its own.
# --------------------------------------------------------------------------- #
class Event:
    """One append-only row of the event log; `.seq` drives cursor paging."""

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


class MemoryStore:
    def __init__(self, trusted: set[str] | None = None,
                 rbac: dict[str, set[str]] | None = None) -> None:
        self.aggregates: dict[tuple, Any] = {}
        self.events: list[Event] = []
        self.audit: list[audit.AuditEntry] = []
        self.ledger = idem.IdempotencyLedger()
        self.commands: dict[tuple, dict] = {}
        # Per-operator audit chains: (engagement_id, operator_id) -> ordered rows
        # (each carries its seq + prev/entry hashes). PgStore twins this over the
        # operator_audit table.
        self.operator_audit: dict[tuple, list[dict]] = {}
        self._seq = 0
        # Live trust state. The push/pull/promote handlers consult these on EVERY
        # request (not a frozen app.state snapshot), so a runtime add_operator /
        # revoke_fingerprint takes effect immediately. The PgStore twin implements
        # the same FOUR-METHOD contract (is_trusted_fingerprint / is_enrolled /
        # add_operator / revoke_fingerprint) over operator_certs +
        # engagement_enrollment; PgStore additionally has an operator-level 'status'
        # column reserved for whole-operator revoke (an endpoint-level feature that
        # neither store exposes yet).
        self._trusted: set[str] = {(fp or "").lower() for fp in (trusted or set())}
        self._rbac: dict[str, set[str]] = {
            op: set(engs) for op, engs in (rbac or {}).items()
        }
        # One-time enrollment tokens, keyed by sha256 hash (never the plaintext).
        self._tokens: dict[str, dict] = {}
        # Named lead accounts: username -> password_hash (salted PBKDF2).
        self._leads: dict[str, str] = {}
        # operator_id -> {fingerprints}, so a revoke can untrust all of an
        # operator's certs (PgStore does this via the operator_certs table).
        self._operator_fps: dict[str, set[str]] = {}
        # Assignments (lead -> operator work items). PgStore twins via the
        # assignments table.
        self._assignments: list[dict] = []
        self._assignment_seq = 0

    # -- trust store (live-read; delegates trust logic to the pure core.certs) --
    def is_trusted_fingerprint(self, fingerprint: str) -> bool:
        return certs.is_trusted((fingerprint or "").lower(), self._trusted)

    def is_enrolled(self, operator_id: str, engagement_id: str) -> bool:
        return certs.authorize(operator_id, engagement_id, self._rbac)

    def add_operator(self, operator_id: str, fingerprint: str,
                     engagements: list[str] | None = None,
                     display_name: str = "") -> None:
        """Enroll a cert + its engagements into the live trust set (seam for the
        lead's 'Add operator' flow; here it just mutates the in-memory state)."""
        fp = (fingerprint or "").lower()
        if fp:
            self._trusted.add(fp)
            if operator_id:
                self._operator_fps.setdefault(operator_id, set()).add(fp)
        if operator_id:
            self._rbac.setdefault(operator_id, set()).update(engagements or [])

    def operator_exists(self, operator_id: str) -> bool:
        """True if the operator is known (enrolled). PgStore checks the operators
        table; here it is any operator with RBAC or a recorded cert."""
        return operator_id in self._rbac or operator_id in self._operator_fps

    def grant_engagement(self, operator_id: str, engagement_id: str) -> bool:
        """Add an engagement to an operator's RBAC (lead action). True on success."""
        if not operator_id or not engagement_id:
            return False
        self._rbac.setdefault(operator_id, set()).add(engagement_id)
        return True

    def revoke_operator(self, operator_id: str) -> bool:
        """Fully revoke an operator: untrust every cert of theirs and drop all their
        engagement access. True if the operator was known."""
        known = operator_id in self._operator_fps or operator_id in self._rbac
        for fp in self._operator_fps.pop(operator_id, set()):
            self._trusted.discard(fp)
        self._rbac.pop(operator_id, None)
        return known

    # -- assignments (lead directs -> operator sees) ------------------------
    def create_assignment(self, engagement_id: str, operator_id: str, target_type: str,
                          target_value: str, note: str = "", assigned_by: str = "") -> dict:
        self._assignment_seq += 1
        a = {"id": self._assignment_seq, "engagement_id": engagement_id,
             "operator_id": operator_id, "target_type": target_type,
             "target_value": target_value, "note": note, "status": "assigned",
             "assigned_by": assigned_by}
        self._assignments.append(a)
        return dict(a)

    def list_assignments(self, engagement_id: str | None = None,
                         operator_id: str | None = None) -> list[dict]:
        out = [dict(a) for a in self._assignments
               if (engagement_id is None or a["engagement_id"] == engagement_id)
               and (operator_id is None or a["operator_id"] == operator_id)]
        out.sort(key=lambda a: a["id"])
        return out

    def update_assignment_status(self, assignment_id: int, operator_id: str,
                                 status: str) -> dict | None:
        """Status-only update, scoped to the OWNING operator (they can advance their
        own work but never reassign or touch someone else's). None if not theirs."""
        for a in self._assignments:
            if a["id"] == assignment_id and a["operator_id"] == operator_id:
                a["status"] = status
                return dict(a)
        return None

    def advance_assignments(self, assignment_ids: list[int], operator_id: str) -> list[int]:
        """Auto-advance on push: flip the operator's OWN 'assigned' items in
        `assignment_ids` to 'in_progress' as a set, returning the ids that actually
        moved. Items not theirs, already in_progress/done, or absent are skipped
        (never reopened)."""
        want = set(assignment_ids)
        moved: list[int] = []
        for a in self._assignments:
            if (a["id"] in want and a["operator_id"] == operator_id
                    and a["status"] == "assigned"):
                a["status"] = "in_progress"
                moved.append(a["id"])
        return moved

    def revoke_fingerprint(self, fingerprint: str) -> bool:
        """Drop a fingerprint from trust. Returns True if it was present."""
        fp = (fingerprint or "").lower()
        if fp in self._trusted:
            self._trusted.discard(fp)
            return True
        return False

    # -- enrollment tokens (one-time join tokens; PgStore twins the same contract) --
    def create_enrollment_token(self, token_hash: str, operator_id: str,
                                engagements: list[str] | None = None,
                                expires_at: str = "", created_by: str = "") -> None:
        self._tokens[token_hash] = {
            "token_hash": token_hash, "operator_id": operator_id,
            "engagements": list(engagements or []), "expires_at": expires_at,
            "used_at": None, "created_by": created_by,
        }

    def find_enrollment_token(self, token_hash: str) -> dict | None:
        rec = self._tokens.get(token_hash)
        return dict(rec) if rec else None

    def mark_enrollment_token_used(self, token_hash: str, used_at: str) -> bool:
        """Atomically claim an UNUSED token. Returns True iff this caller claimed it
        (the single-use guard against a double redeem)."""
        rec = self._tokens.get(token_hash)
        if rec is None or rec["used_at"] is not None:
            return False
        rec["used_at"] = used_at
        return True

    def release_enrollment_token(self, token_hash: str) -> None:
        """Undo a claim so a token can be retried after a downstream (signer) failure."""
        rec = self._tokens.get(token_hash)
        if rec is not None:
            rec["used_at"] = None

    # -- named lead accounts + operator roster (PgStore twins the same contract) --
    def find_lead(self, username: str) -> dict | None:
        h = self._leads.get(username)
        return {"username": username, "password_hash": h} if h else None

    def create_lead(self, username: str, password_hash: str) -> bool:
        """Create a lead; returns False if the username already exists (no overwrite)."""
        if not username or username in self._leads:
            return False
        self._leads[username] = password_hash
        return True

    def list_operators(self) -> list[dict]:
        """Roster for the admin view: each known operator with its engagements.
        Derived from live trust/RBAC state (MemoryStore has no status column, so
        every listed operator is 'active')."""
        out = [{"id": op, "status": "active", "engagements": sorted(engs)}
               for op, engs in self._rbac.items()]
        out.sort(key=lambda r: r["id"])
        return out

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def append_event(self, ts: str, operator_id: str, engagement_id: str,
                     kind: str, payload: dict) -> Event:
        ev = Event(self.next_seq(), ts, operator_id, engagement_id, kind, payload)
        self.events.append(ev)
        return ev

    def events_for(self, engagement_id: str | None) -> list[Event]:
        if engagement_id:
            return [e for e in self.events if e.engagement_id == engagement_id]
        return list(self.events)

    # -- P1 read/triage queries (mirrored by PgStore) -----------------------
    def list_findings(self, engagement_id: str | None = None,
                      severity: str | None = None,
                      promoted: bool | None = None) -> list[Any]:
        out = list(self.aggregates.values())
        if engagement_id is not None:
            out = [a for a in out if a.engagement_id == engagement_id]
        if severity is not None:
            out = [a for a in out if (a.severity or "").lower() == severity.lower()]
        if promoted is not None:
            out = [a for a in out if bool(a.promoted) is promoted]
        out.sort(key=lambda a: (_SEV_RANK.get((a.severity or "").lower(), 99),
                                a.engagement_id, a.fingerprint))
        return out

    def get_finding(self, engagement_id: str, fingerprint: str) -> Any | None:
        # Keyed on the full identity (engagement_id, fingerprint) — the same string
        # can exist under two engagements, so a bare-fingerprint lookup would leak
        # across the engagement boundary. aggregates is already keyed this way.
        return self.aggregates.get((engagement_id, fingerprint))

    def set_promoted(self, engagement_id: str, fingerprint: str,
                     promoted: bool) -> Any | None:
        a = self.get_finding(engagement_id, fingerprint)
        if a is None:
            return None
        a.promoted = promoted
        return a

    def add_commands(self, rows: list[dict]) -> int:
        for r in rows:
            key = (r["engagement_id"], r["fingerprint"])
            existing = self.commands.get(key)
            if existing:
                existing["reported_by"] = sorted(
                    set(existing.get("reported_by") or []) | set(r.get("reported_by") or []))
            else:
                self.commands[key] = dict(r)
        return len(rows)

    def commands_for(self, engagement_id: str) -> list[dict]:
        out = [dict(v) for k, v in self.commands.items() if k[0] == engagement_id]
        out.sort(key=lambda c: c.get("ts") or "")
        return out

    # -- P3 per-operator audit log (append-only, hash-chained per operator) ----
    def operator_audit_chain(self, engagement_id: str,
                             operator_id: str) -> list[audit.AuditEntry]:
        """The operator's current chain as AuditEntry list, so a fresh ingest links
        onto the tip (core.audit_chain.append reads len()/[-1])."""
        rows = self.operator_audit.get((engagement_id, operator_id)) or []
        return operator_audit_mod.rows_to_chain(rows)

    def operator_audit_fingerprints(self, engagement_id: str,
                                    operator_id: str) -> set[str]:
        """The dedup keys already stored for this operator+engagement."""
        rows = self.operator_audit.get((engagement_id, operator_id)) or []
        return {r["fingerprint"] for r in rows}

    def add_operator_audit(self, rows: list[dict]) -> int:
        """Append pre-chained rows (append-only). A row whose fingerprint is already
        stored for its operator is skipped — the chain is immutable once written. The
        per-key seen-set is built once (not rescanned per row), so a batch is O(n+m)."""
        added = 0
        seen_by_key: dict[tuple, set] = {}
        for r in rows:
            key = (r["engagement_id"], r["operator_id"])
            bucket = self.operator_audit.setdefault(key, [])
            seen = seen_by_key.get(key)
            if seen is None:
                seen = {x["fingerprint"] for x in bucket}
                seen_by_key[key] = seen
            if r["fingerprint"] in seen:
                continue
            bucket.append(dict(r))
            seen.add(r["fingerprint"])
            added += 1
        return added

    def operator_audit_for(self, engagement_id: str) -> list[dict]:
        """Every stored audit row for the engagement, across operators."""
        out: list[dict] = []
        for (eng, _op), rows in self.operator_audit.items():
            if eng == engagement_id:
                out.extend(dict(r) for r in rows)
        return out

    def audit_engagements(self) -> set[str]:
        """Engagement ids that have synced audit entries (maybe with no findings yet),
        so the metrics picker can surface an engagement whose only activity so far is a
        synced command log."""
        return {eng for (eng, _op) in self.operator_audit}


# --------------------------------------------------------------------------- #
# Store factory. All env reads (trust/RBAC, DSN, viewer auth) live in config.py.
# --------------------------------------------------------------------------- #
def _make_store() -> Any:
    """PgStore when DATABASE_URL is set (Postgres durability), else MemoryStore.
    The db import stays lazy so the pure-core suite imports without psycopg."""
    dsn = config.database_url()
    if dsn:
        from .db import PgStore

        # PgStore owns trust in the DB (operator_certs / engagement_enrollment).
        # Bootstrap it from trust.json on FIRST boot (empty DB) so a cert-init'd
        # deployment keeps working; seed_operators is a no-op once the DB is
        # populated, so it never resurrects a later runtime revoke.
        store = PgStore(dsn)
        # Bring an existing pgdata volume up to date BEFORE anything reads/writes the
        # schema: initdb only runs the SQL on a fresh volume, so a new migration would
        # otherwise be missing on an upgraded stack. Idempotent, so a fresh volume is
        # a no-op. Fail-fast (uncaught): a half-migrated schema must not serve traffic.
        applied = store.apply_migrations()
        if applied:
            _log.info("applied %d schema migration(s): %s", len(applied), ", ".join(applied))
        roster = config.resolve_operators()
        if roster:
            store.seed_operators(roster)
        return store
    # In-memory: seed the live trust set from the same trust.json / env source.
    trusted, rbac = config.resolve_trust()
    return MemoryStore(trusted=trusted, rbac=rbac)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clamp_future(ts: str, skew_seconds: int = 300) -> str:
    """Guard against last_seen poisoning: a client-supplied timestamp implausibly
    in the future (e.g. "9999-12-31...") would win freshest-wins forever and block
    every real update. Clamp anything beyond now+skew — and any unparseable value —
    back to now. A small skew tolerates honest client-clock drift."""
    from core.fingerprint import parse_instant
    now = datetime.now(timezone.utc)
    inst = parse_instant(ts)
    if inst is None or inst > now + timedelta(seconds=skew_seconds):
        return now.isoformat()
    return ts


def _opt_int(v: Any) -> int | None:
    """Coerce a wire exit_code to Optional[int]. MemoryStore would accept any JSON
    scalar, but the PgStore INTEGER column rejects a str/float — so an uncoerced
    "0"/0.5 succeeds on one store and 500s on the other. Normalizing here keeps the
    two stores in agreement and stabilizes the hashed payload. bool is treated as
    absent (an exit_code is never a boolean)."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _finding_from_dict(engagement_id: str, operator_id: str, d: dict) -> Finding:
    """Marshal one wire-dict into a core Finding.

    engagement_id and operator_id are the CERT-AUTHENTICATED, RBAC-authorized
    request values and are stamped here unconditionally: a finding may NOT claim a
    different operator (forged attribution / reported_by) or engagement (per-finding
    RBAC bypass). Only descriptive fields come from the wire.
    """
    fp = d.get("fingerprint")
    if not isinstance(fp, str) or not fp:
        raise KeyError("fingerprint")  # missing OR explicit null/empty -> 400, not 500
    # `x or default` (not get-with-default) so an explicit JSON null still coerces to
    # a valid value — findings_agg's text columns are NOT NULL and a None would raise
    # an IntegrityError (unhandled 500) on the Postgres path.
    # `data` MUST be an object: a wire list/scalar would later break every `.get()` on
    # it (metrics coverage, assignment auto-advance). Coerce non-dict to {} at the
    # boundary so downstream readers can trust the shape.
    data = d.get("data")
    if not isinstance(data, dict):
        data = {}
    return Finding(
        engagement_id=engagement_id,
        fingerprint=fp,
        source=d.get("source") or "",
        severity=d.get("severity") or "unknown",
        title=d.get("title") or "",
        asset=d.get("asset") or "",
        operator_id=operator_id,
        last_seen=_clamp_future(d.get("last_seen") or _now()),
        data=data,
    )


def _agg_to_dict(a: Any) -> dict:
    """JSON-able view of an AggFinding for the read API (reported_by set -> sorted list)."""
    return {
        "engagement_id": a.engagement_id,
        "fingerprint": a.fingerprint,
        "source": a.source,
        "severity": a.severity,
        "title": a.title,
        "asset": a.asset,
        "reported_by": sorted(a.reported_by),
        "first_seen": a.first_seen,
        "last_seen": a.last_seen,
        "promoted": bool(a.promoted),
        "data": a.data,
    }


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def create_app() -> FastAPI:
    app = FastAPI(title="Hannibal Command Post", version="0.1.0")
    store = _make_store()
    viewer = config.viewer_auth()

    # Trust/RBAC now live IN the store and are read live per request; there is no
    # app.state trust snapshot to go stale between an add/revoke and the next call.
    app.state.store = store
    app.state.viewer = viewer
    # The CSR-signer sidecar client. On app.state so tests can inject a fake.
    app.state.signer = SignerClient(config.signer_url(), config.signer_token())

    # Shared secret proving a request came through the mTLS terminator (nginx injects
    # X-CP-Proxy-Auth). When set, forwarded client-cert identity headers are trusted
    # ONLY on requests that carry it — so a request that reached the plain-HTTP :8000
    # door directly cannot spoof an operator by forging X-SSL-Client-* headers.
    _proxy_secret = config.proxy_secret()

    # Fail closed on weak secrets in production; loudly warn in dev so a default never
    # slips to prod unnoticed.
    config.assert_secure_config()
    _weak = config.insecure_config_problems()
    if _weak and not config.production_mode():
        _log.warning("Command Post running with blank/default secrets: %s — fine for "
                     "local dev, but set them before exposing this.", ", ".join(_weak))

    def _client_identity(request: Request) -> tuple[dict[str, str], str | None]:
        """mtls.client_identity, gated on the proxy secret. With a secret configured,
        a request missing/mismatching X-CP-Proxy-Auth yields NO identity ({} , None) —
        it did not come through nginx, so its cert headers are untrusted. Blank secret
        (tests / no-proxy dev) falls through to the raw extractor unchanged."""
        if _proxy_secret:
            presented = request.headers.get("x-cp-proxy-auth") or ""
            # Compare as bytes so a non-ASCII forged header value is a clean mismatch,
            # never a TypeError->500 (compare_digest rejects non-ASCII str).
            if not secrets.compare_digest(presented.encode("utf-8", "ignore"),
                                          _proxy_secret.encode("utf-8")):
                return {}, None
        return mtls.client_identity(request)

    # Bootstrap the initial named lead from env on first boot (no-op if the
    # username already exists or no password is configured), so a fresh deployment
    # has someone who can create operators.
    _lead_user, _lead_pass = config.lead_bootstrap()
    if _lead_pass and store.find_lead(_lead_user) is None:
        store.create_lead(_lead_user, leads.hash_password(_lead_pass))

    # HTTP Basic gate for the human/viewer surface (dashboard + read APIs). The
    # operator write surface (push/pull/promote) is mTLS-only and does NOT use this.
    _basic = HTTPBasic(auto_error=False)

    def require_lead(creds: HTTPBasicCredentials | None = Depends(_basic)) -> str:
        """HTTP Basic against NAMED lead accounts (not the shared viewer cred). The
        returned username stamps the audit's created_by, so management actions are
        attributable to a person."""
        if creds is not None:
            rec = store.find_lead(creds.username)
            if rec and leads.verify_password(creds.password, rec["password_hash"]):
                return creds.username
        raise HTTPException(status_code=401, detail="lead auth required",
                            headers={"WWW-Authenticate": "Basic"})

    # Short in-process cache of verified LEAD creds so the dashboard's 8s poll does
    # not re-run 600k-iteration PBKDF2 on every request. Keyed on a hash of the
    # presented creds; only SUCCESSFUL verifications are cached (wrong creds never
    # populate it), TTL 60s. Closure-local => per-app-instance (test isolation).
    _lead_cache: dict[str, float] = {}

    def _lead_ok(username: str, password: str) -> bool:
        key = hashlib.sha256(f"{username}\x00{password}".encode()).hexdigest()
        now = time.monotonic()
        if _lead_cache.get(key, 0.0) > now:
            return True
        rec = store.find_lead(username)
        ok = bool(rec and leads.verify_password(password, rec["password_hash"]))
        if ok:
            _lead_cache[key] = now + 60.0
        return ok

    def require_viewer(creds: HTTPBasicCredentials | None = Depends(_basic)) -> str:
        # ONE account by default: the LEAD credential gates everything (dashboard + read APIs +
        # admin), so the human logs in exactly ONCE — same realm as require_lead, no re-prompt.
        # An optional separate read-only viewer cred is still honored WHEN configured (tests /
        # legacy). Critically, when no viewer cred is set the read surface requires the lead cred
        # — it is NOT open — so a production deploy on the single lead account has no anon-read hole.
        if viewer.enabled and creds is not None and \
                secrets.compare_digest(creds.username.encode(), viewer.user.encode()) and \
                secrets.compare_digest(creds.password.encode(), viewer.password.encode()):
            return creds.username
        if creds is not None and _lead_ok(creds.username, creds.password):
            return creds.username
        raise HTTPException(status_code=401, detail="lead auth required",
                            headers={"WWW-Authenticate": "Basic"})

    def _operator(request: Request, engagement_id: str | None) -> tuple[str, JSONResponse | None]:
        """Resolve + authorize the mTLS operator for a write. Returns
        (operator_id, error_response); error_response is None when authorized."""
        subject, fingerprint = _client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return "", JSONResponse({"error": "untrusted client certificate"}, 403)
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return "", JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403)
        if not engagement_id:
            return operator_id, JSONResponse({"error": "engagement_id required"}, 400)
        if not store.is_enrolled(operator_id, engagement_id):
            return operator_id, JSONResponse(
                {"error": f"{operator_id} not enrolled in {engagement_id}"}, 403)
        return operator_id, None

    @app.post("/v1/push")
    async def push(request: Request) -> JSONResponse:
        # 1. Transport identity → app-layer trust decision (core.certs).
        subject, fingerprint = _client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return JSONResponse({"error": "untrusted client certificate"}, 403)

        # A malformed or non-object body is a clean 400, not an unhandled 500 (matches
        # the /v1/enroll and /admin/* validation) — body.get() below assumes a dict.
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")

        # Identity is bound to the client certificate — NEVER taken from the body.
        # A body operator_id that disagrees with the cert is a spoofing attempt.
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403
            )
        claimed = body.get("operator_id")
        if claimed is not None and claimed != operator_id:
            return JSONResponse(
                {"error": "operator_id in body does not match client certificate"}, 403
            )
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)

        # 2. Engagement-scoped RBAC.
        if not store.is_enrolled(operator_id, engagement_id):
            return JSONResponse(
                {"error": f"{operator_id} not enrolled in {engagement_id}"}, 403
            )

        raw_findings = body.get("findings") or []
        try:
            findings = [
                _finding_from_dict(engagement_id, operator_id, f)
                for f in raw_findings
            ]
        except KeyError as exc:
            return JSONResponse({"error": f"finding missing {exc}"}, 400)

        # 3. Idempotency: header key wins; else derive deterministically.
        key = request.headers.get("idempotency-key") or idem.idempotency_key(
            operator_id, engagement_id, findings
        )

        # 4. Merge/dedupe across operators (freshest-wins + reported_by union). Computed
        # BEFORE the replay decision so that decision can consult CURRENT state: `merge`
        # is a pure copy-on-write over store.aggregates, so this never applies anything
        # on its own.
        # BACKLOG (F4, concurrency): this read (store.aggregates) → merge → write (line below)
        # is NOT atomic and holds no per-engagement lock, and the PgStore upsert splits
        # last_seen=GREATEST(...) from data/data_operator=EXCLUDED.* . Under two truly concurrent
        # pushes to the same fingerprint the winner's fresher last_seen can persist while the
        # loser's older data/data_operator overwrite it — a state merge itself never produces (it
        # self-heals on the next fresher scan). Fine for a single/serialized writer; before heavy
        # concurrent multi-operator pushing, guard with a per-engagement lock or a transactional
        # read-modify-write. Surfaced by the 2026-08-13 multi-operator merge review.
        new_map, delta = merge(store.aggregates, findings)

        # A seen idempotency key is only a genuine network RETRY when re-merging the
        # batch changes nothing NOW. The key is content+timestamp-derived, so an exact
        # host-edit REVERT (same content and last_seen as an earlier push) collides with
        # that earlier push's key even though the stored aggregate has diverged in
        # between. Short-circuiting on the key alone would strand that intermediate state
        # forever — the bug where an operator-added CVE could never be removed. Gate on
        # delta["changed"]: a true retry yields no change (safe replay); a revert yields a
        # real change and must flow through to apply. Freshest-wins is untouched — a
        # strictly-older revert still no-ops in merge itself and is correctly a replay.
        if store.ledger.seen(key) and not delta.get("changed"):
            stored = store.ledger.result_for(key) or {}
            return JSONResponse({**stored, "idempotent_replay": True}, 200)

        store.aggregates = new_map

        # 5. Append-only event log for pull-sync — one row per finding the merge
        # ACTUALLY changed (new or updated), NOT one per finding in the batch. A
        # partial-change sync (most findings byte-identical to what's already stored)
        # must not emit an event for every unchanged finding, or /v1/pull consumers
        # replay duplicates and event_log grows O(batch) on every re-push. merge hands
        # back delta["changed"] as the authoritative set of changed fingerprints; map
        # each back to its pushed Finding for the event payload.
        ts = _now()
        by_fp = {f.fingerprint: f for f in findings}
        for fp in delta.get("changed", []):
            f = by_fp.get(fp)
            if f is None:
                continue
            store.append_event(ts, f.operator_id, f.engagement_id, "finding", {
                "fingerprint": f.fingerprint, "source": f.source,
                "severity": f.severity, "title": f.title, "asset": f.asset,
                "last_seen": f.last_seen,
            })

        # 6. Tamper-evident audit entry (off-box, hash-chained).
        audit.append(store.audit, ts, operator_id, "push", {
            "engagement_id": engagement_id,
            "idempotency_key": key,
            "delta": delta,
        })

        # 6b. Auto-advance the operator's OWN assignments this batch touches: a fresh
        # finding on an assigned target moves it 'assigned' -> 'in_progress' (one
        # guarded, set-based UPDATE), so the coverage view tracks real work with no
        # manual step. `advanced` is what THIS push moved: it runs only on first
        # application (an idempotent replay returned above), and the guard means a
        # target already in_progress/done contributes nothing. Best-effort — a failure
        # here (or in the secondary audit write) must never fail the findings push, and
        # the advance is already durable, so it is logged, not swallowed.
        advanced: list[int] = []
        try:
            assets, cves = assignments_mod.touched_targets(findings)
            if assets or cves:
                mine = store.list_assignments(engagement_id=engagement_id,
                                              operator_id=operator_id)
                to_advance = assignments_mod.assignments_to_advance(mine, assets, cves)
                advanced = store.advance_assignments(to_advance, operator_id)
                if advanced:
                    audit.append(store.audit, ts, operator_id, "assignment_advance", {
                        "engagement_id": engagement_id, "assignment_ids": advanced,
                    })
        except Exception:
            _log.exception("auto-advance of assignments failed for %s in %s",
                           operator_id, engagement_id)

        # 7. Record idempotent result and return the delta.
        result = {
            "delta": delta,
            "engagement_id": engagement_id,
            "advanced_assignments": advanced,
            "cursor": cursor_mod.encode_cursor(store._seq),
        }
        store.ledger.record(key, result)
        return JSONResponse(result, 200)

    @app.get("/v1/pull")
    async def pull(request: Request, cursor: str | None = None,
                   engagement_id: str | None = None, limit: int = 100) -> JSONResponse:
        # Reads are engagement-scoped too: without this an operator could pull the
        # event log of an engagement it is not enrolled in. Same trust + identity +
        # enrollment gate as a write, via the shared _operator helper (one source of
        # truth for the authorization ladder).
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err

        limit = max(1, min(int(limit), 1000))
        events = sorted(store.events_for(engagement_id), key=lambda e: e.seq)
        try:
            rows, next_cursor = cursor_mod.page(events, cursor, limit)
        except ValueError:
            return JSONResponse({"error": "malformed cursor"}, 400)
        return JSONResponse({
            "events": [e.as_dict() for e in rows],
            "next_cursor": next_cursor,
            "count": len(rows),
        })

    # -- enrollment: the ONE pre-cert endpoint (token-gated, no mTLS) --------
    @app.post("/v1/enroll")
    async def enroll(request: Request) -> JSONResponse:
        """Redeem a one-time join token for a signed operator cert.

        No client certificate is required (the operator has none yet) — the token
        IS the credential. Flow: validate + atomically claim the token, hand the CSR
        to the signer sidecar (which enforces CN/SAN and holds the CA credential),
        record the returned cert's fingerprint in the live trust store, return
        {cert, ca}. The operator_id and engagements come from the TOKEN, never the
        request body, so an operator can only enroll as the identity the lead
        assigned. A signer failure releases the token so it can be retried.
        """
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        token = body.get("token")
        csr = body.get("csr")
        if not isinstance(token, str) or not token or not isinstance(csr, str) or not csr:
            return JSONResponse({"error": "token and csr required"}, 400)

        token_hash = enrollment.hash_token(token)
        rec = store.find_enrollment_token(token_hash)
        now = _now()
        # Opaque 403 for every not-redeemable case (unknown/expired/used) — never
        # tell an enroller WHICH token state it hit.
        if rec is None:
            return JSONResponse({"error": "invalid or expired token"}, 403)
        state = enrollment.TokenState(rec["token_hash"], rec["expires_at"], rec["used_at"])
        ok, _reason = enrollment.redeemable(state, token, now)
        if not ok:
            return JSONResponse({"error": "invalid or expired token"}, 403)

        # Atomically claim BEFORE signing so two concurrent redeems can't both mint.
        if not store.mark_enrollment_token_used(token_hash, now):
            return JSONResponse({"error": "invalid or expired token"}, 403)

        operator_id = rec["operator_id"]
        engagements = rec["engagements"]
        try:
            # SignerClient.sign is a blocking HTTP call; run it off the event loop
            # so a slow/hung signer can't stall every other Command Post request
            # (the app runs --workers 1).
            signed = await run_in_threadpool(
                request.app.state.signer.sign, csr, operator_id)
        except SignerError:
            store.release_enrollment_token(token_hash)  # let the operator retry
            return JSONResponse({"error": "enrollment signing failed"}, 502)

        fingerprint = mtls._fingerprint_from_pem(signed.cert_pem)
        if not fingerprint:
            store.release_enrollment_token(token_hash)
            return JSONResponse({"error": "signer returned an unusable certificate"}, 502)

        # Trust the freshly-issued cert + enroll the operator's engagements, live.
        # add_operator is the durable, security-critical write and runs in ONE
        # transaction (PgStore), so on failure NOTHING is committed: RELEASE the token
        # so it is not burned with nothing to show for it and let the operator retry.
        try:
            store.add_operator(operator_id, fingerprint, engagements)
        except Exception:
            store.release_enrollment_token(token_hash)
            return JSONResponse({"error": "enrollment could not be recorded"}, 500)
        # The cert is durably trusted from here on. A failure of the SECONDARY audit
        # write must NOT un-enroll the operator or withhold the cert — otherwise a
        # retry would mint a second trusted cert under a new fingerprint while the
        # first stays trusted-but-undelivered. Record it best-effort (the enrollment
        # itself is already durable in operator_certs) and still return the leaf.
        try:
            audit.append(store.audit, now, operator_id, "enroll", {
                "engagements": engagements,
                "fingerprint": fingerprint,
            })
        except Exception:
            # Don't fail the enrollment (the cert is already durable), but never drop
            # this silently: a missing entry in the tamper-evident chain must be visible
            # to operators/monitoring so the gap can be reconciled.
            _log.exception(
                "enroll succeeded but the audit-chain write failed for operator %s "
                "(fingerprint %s); enrollment is durable but this event is unrecorded",
                operator_id, fingerprint)
        return JSONResponse(
            {"cert": signed.cert_pem, "ca": signed.ca_pem, "operator_id": operator_id}, 200)

    # -- admin: operator management (named lead auth) -----------------------
    @app.post("/admin/operators")
    async def create_operator(request: Request,
                              lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead invites an operator: mints a one-time join token for {operator_id,
        engagements}. The plaintext token is returned ONCE (only its hash is stored)
        for the lead to hand off; the operator redeems it at /v1/enroll."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        operator_id = body.get("operator_id")
        engagements = body.get("engagements") or []
        if not certs.valid_operator_id(operator_id):
            return JSONResponse({"error": "valid operator_id required"}, 400)
        if not isinstance(engagements, list) or not all(
                isinstance(e, str) and e for e in engagements):
            return JSONResponse({"error": "engagements must be a list of ids"}, 400)
        try:
            ttl = int(body.get("ttl_seconds") or enrollment.DEFAULT_TTL_SECONDS)
        except (TypeError, ValueError):
            return JSONResponse({"error": "ttl_seconds must be an integer"}, 400)
        ttl = max(60, min(ttl, 7 * 24 * 3600))  # 1 min .. 7 days

        plaintext, token_hash = enrollment.generate_token()
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
        store.create_enrollment_token(token_hash, operator_id, engagements,
                                      expires_at, created_by=lead)
        audit.append(store.audit, _now(), lead, "issue_token", {
            "operator_id": operator_id, "engagements": engagements,
        })
        # token shown ONCE — it is not stored in plaintext and cannot be re-fetched.
        return JSONResponse({
            "operator_id": operator_id, "engagements": engagements,
            "token": plaintext, "expires_at": expires_at,
        }, 201)

    @app.get("/admin/operators")
    async def list_operators_admin(lead: str = Depends(require_lead)) -> JSONResponse:
        return JSONResponse({"operators": store.list_operators()})

    @app.post("/admin/operators/{operator_id}/grant")
    async def grant_engagement(operator_id: str, request: Request,
                               lead: str = Depends(require_lead)) -> JSONResponse:
        """Grant an existing operator access to another engagement (no re-enrollment,
        no new cert). Fills the 'add an operator to a new engagement' gap."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        engagement_id = (body or {}).get("engagement_id") if isinstance(body, dict) else None
        # Validate the path operator_id (charset-safe: also blocks a stored id that
        # would break out of the dashboard's onclick handlers).
        if not certs.valid_operator_id(operator_id):
            return JSONResponse({"error": "invalid operator_id"}, 400)
        if not isinstance(engagement_id, str) or not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        # Grant only to a KNOWN operator — otherwise MemoryStore invents a phantom
        # RBAC-only operator and PgStore's FK insert 500s.
        if not store.operator_exists(operator_id):
            return JSONResponse({"error": "operator not found"}, 404)
        store.grant_engagement(operator_id, engagement_id)
        audit.append(store.audit, _now(), lead, "grant_engagement", {
            "operator_id": operator_id, "engagement_id": engagement_id,
        })
        return JSONResponse({"operator_id": operator_id, "engagement_id": engagement_id,
                             "granted": True})

    @app.post("/admin/operators/{operator_id}/revoke")
    async def revoke_operator(operator_id: str,
                              lead: str = Depends(require_lead)) -> JSONResponse:
        """Fully revoke an operator: untrust their certs + drop engagement access,
        live. Their pushes stop being accepted on the next request."""
        if not certs.valid_operator_id(operator_id):
            return JSONResponse({"error": "invalid operator_id"}, 400)
        revoked = store.revoke_operator(operator_id)
        if not revoked:
            return JSONResponse({"error": "operator not found"}, 404)
        audit.append(store.audit, _now(), lead, "revoke_operator", {
            "operator_id": operator_id,
        })
        return JSONResponse({"operator_id": operator_id, "revoked": True})

    # -- admin: assignments (lead directs an operator to a target) ----------
    @app.post("/admin/assignments")
    async def create_assignment(request: Request,
                                lead: str = Depends(require_lead)) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        operator_id = body.get("operator_id")
        engagement_id = body.get("engagement_id")
        target_type = body.get("target_type")
        target_value = body.get("target_value")
        note = body.get("note") or ""
        if not certs.valid_operator_id(operator_id):
            return JSONResponse({"error": "valid operator_id required"}, 400)
        if not isinstance(engagement_id, str) or not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        if target_type not in _TARGET_TYPES:
            return JSONResponse(
                {"error": f"target_type must be one of {sorted(_TARGET_TYPES)}"}, 400)
        if not isinstance(target_value, str) or not target_value.strip():
            return JSONResponse({"error": "target_value required"}, 400)
        # The operator must be enrolled in the engagement, or the work is
        # un-completable (their push/promote for it would 403). Make the lead grant
        # it first rather than assign into a dead engagement.
        if not store.is_enrolled(operator_id, engagement_id):
            return JSONResponse(
                {"error": f"{operator_id} is not enrolled in {engagement_id}; "
                          "grant the engagement first"}, 409)
        a = store.create_assignment(engagement_id, operator_id, target_type,
                                    target_value.strip(), str(note)[:2000],
                                    assigned_by=lead)
        audit.append(store.audit, _now(), lead, "assign", {
            "operator_id": operator_id, "engagement_id": engagement_id,
            "target_type": target_type, "target_value": target_value.strip(),
        })
        return JSONResponse(a, 201)

    @app.get("/admin/assignments")
    async def list_assignments_admin(engagement_id: str | None = None,
                                     operator_id: str | None = None,
                                     lead: str = Depends(require_lead)) -> JSONResponse:
        rows = store.list_assignments(engagement_id=engagement_id, operator_id=operator_id)
        # The deconfliction map always spans ALL operators (never the operator_id
        # filter) — a collision is only visible when both sides of it are present. When
        # there is no operator filter (the dashboard's default load), `rows` already IS
        # that full set, so reuse it instead of a second identical query.
        team = rows if operator_id is None else store.list_assignments(engagement_id=engagement_id)
        return JSONResponse({"assignments": rows,
                             "deconfliction": assignments_mod.deconfliction(team)})

    @app.get("/admin/assignments/export")
    async def export_assignments(engagement_id: str | None = None,
                                 format: str = "csv",
                                 lead: str = Depends(require_lead)) -> Response:
        """Report-ready export of the deconfliction map (who's on what, collisions
        first) for a lead to drop into an engagement writeup. CSV only for now. Always
        spans ALL operators for the engagement — a collision needs both sides present —
        exactly like the /admin/assignments map it mirrors."""
        if format != "csv":
            return JSONResponse({"error": "unsupported format", "supported": ["csv"]}, 400)
        rows = store.list_assignments(engagement_id=engagement_id)
        body = assignments_mod.deconfliction_csv(assignments_mod.deconfliction(rows))
        # engagement_id is lead-supplied and lands in a response header; keep only a
        # filename-safe slug so it can never smuggle CRLF/quotes into Content-Disposition.
        slug = re.sub(r"[^A-Za-z0-9._-]", "_", engagement_id) if engagement_id else "all"
        return Response(content=body, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition":
                                 f'attachment; filename="deconfliction-{slug}.csv"'})

    @app.get("/admin/assets")
    async def list_assets(engagement_id: str | None = None,
                          lead: str = Depends(require_lead)) -> JSONResponse:
        """Per-asset triage grid for a lead: every asset with its worst severity,
        finding count, tech tags, CVEs/KEV, priority score, and assigned operators —
        the data the grid searches/filters and multi-selects to bulk-assign. Optional
        engagement filter; spans all operators (assignments annotate, never gate)."""
        findings = [_agg_to_dict(a)
                    for a in store.list_findings(engagement_id=engagement_id)]
        assignments = store.list_assignments(engagement_id=engagement_id)
        return JSONResponse({"assets": assets_mod.asset_grid(findings, assignments)})

    @app.get("/admin/assets/detail")
    async def asset_detail_view(asset: str, engagement_id: str | None = None,
                                lead: str = Depends(require_lead)) -> JSONResponse:
        """Everything the CP holds about ONE asset — its summary plus every finding on it
        with the pushed enrichment (endpoint, description, remediation, evidence, CVSS…):
        the CP-side equivalent of the HC Active host panel. 404 if the asset is unknown."""
        findings = [_agg_to_dict(a)
                    for a in store.list_findings(engagement_id=engagement_id)]
        assignments = store.list_assignments(engagement_id=engagement_id)
        detail = assets_mod.asset_detail(findings, asset, assignments)
        if detail is None:
            return JSONResponse({"error": "no findings for that asset"}, 404)
        return JSONResponse(detail)

    # -- operator assignments (mTLS, scoped to the calling operator) --------
    def _cert_operator(request: Request) -> tuple[str, JSONResponse | None]:
        """Resolve the mTLS operator for a self-scoped read/patch (trust + identity,
        no engagement gate). Returns (operator_id, error)."""
        subject, fingerprint = _client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return "", JSONResponse({"error": "untrusted client certificate"}, 403)
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return "", JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403)
        return operator_id, None

    @app.get("/v1/assignments")
    async def my_assignments(request: Request,
                             engagement_id: str | None = None) -> JSONResponse:
        """An operator's OWN assignments (never anyone else's). Optional engagement
        filter. Identity is the client cert, so 'mine' needs no operator param."""
        operator_id, err = _cert_operator(request)
        if err is not None:
            return err
        return JSONResponse({"assignments": store.list_assignments(
            engagement_id=engagement_id, operator_id=operator_id)})

    @app.get("/v1/assignments/team")
    async def team_assignments(request: Request,
                               engagement_id: str | None = None) -> JSONResponse:
        """Read-only deconfliction map for an engagement the caller is enrolled in: ALL
        operators' assignments grouped by target, collisions flagged, so an operator can
        see who is on what and not double-work a target. Enrollment-gated exactly like
        /v1/pull (the shared _operator gate) — the team map is visible only for
        engagements the caller is in, and it is read-only."""
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        rows = store.list_assignments(engagement_id=engagement_id)
        return JSONResponse({"engagement_id": engagement_id,
                             "targets": assignments_mod.deconfliction(rows)})

    @app.patch("/v1/assignments/{assignment_id}")
    async def update_my_assignment(assignment_id: str, request: Request) -> JSONResponse:
        """Advance an assignment's status. Status-only, and only on the caller's OWN
        assignments (the store scopes the update to operator_id)."""
        operator_id, err = _cert_operator(request)
        if err is not None:
            return err
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        status = (body or {}).get("status") if isinstance(body, dict) else None
        if status not in _OPERATOR_STATUSES:
            return JSONResponse(
                {"error": f"status must be one of {sorted(_OPERATOR_STATUSES)}"}, 400)
        try:
            aid = int(assignment_id)
        except (TypeError, ValueError):
            return JSONResponse({"error": "assignment id must be an integer"}, 400)
        updated = store.update_assignment_status(aid, operator_id, status)
        if updated is None:
            return JSONResponse({"error": "assignment not found"}, 404)
        return JSONResponse(updated)

    # -- P1 read API (viewer Basic auth) ------------------------------------
    @app.get("/v1/findings")
    async def list_findings(engagement_id: str | None = None,
                            severity: str | None = None,
                            promoted: bool | None = None,
                            _viewer: str = Depends(require_viewer)) -> JSONResponse:
        rows = store.list_findings(engagement_id=engagement_id, severity=severity,
                                   promoted=promoted)
        return JSONResponse({"findings": [_agg_to_dict(a) for a in rows],
                             "count": len(rows)})

    @app.get("/v1/findings/{fingerprint}")
    async def get_finding(fingerprint: str, engagement_id: str | None = None,
                          _viewer: str = Depends(require_viewer)) -> JSONResponse:
        # engagement_id is REQUIRED: (engagement_id, fingerprint) is the identity;
        # a bare fingerprint is not unique across engagements.
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        a = store.get_finding(engagement_id, fingerprint)
        if a is None:
            return JSONResponse({"error": "finding not found"}, 404)
        return JSONResponse(_agg_to_dict(a))

    # -- P1 promote (operator write: mTLS, RBAC on the caller-named engagement) ----
    @app.post("/v1/findings/{fingerprint}/promote")
    async def promote(fingerprint: str, request: Request,
                      engagement_id: str | None = None,
                      promoted: bool = True) -> JSONResponse:
        # Authorize on the engagement the caller names, THEN act only on that
        # engagement's row — never on every engagement sharing the fingerprint.
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        target = store.get_finding(engagement_id, fingerprint)
        if target is None:
            return JSONResponse({"error": "finding not found"}, 404)
        updated = store.set_promoted(engagement_id, fingerprint, bool(promoted))
        return JSONResponse(_agg_to_dict(updated))

    # -- P2 command log (operator write: mTLS + RBAC) -----------------------
    @app.post("/v1/activity")
    async def activity(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        rows = []
        for c in (body.get("commands") or []):
            ts = c.get("ts") or _now()
            agent = c.get("agent_name") or ""
            cmd = c.get("command") or ""
            tgt = c.get("target") or ""
            ec = c.get("exit_code")
            # Deduped per command so two operators syncing the same audit log collapse.
            fp = compute_fingerprint(engagement_id, "command", ts, agent, cmd, tgt)
            rows.append({
                "engagement_id": engagement_id, "fingerprint": fp, "ts": ts,
                "agent_name": agent, "command": cmd, "target": tgt, "exit_code": ec,
                "blocked": bool(c.get("blocked")) or (ec is not None and ec != 0),
                "reported_by": [operator_id],
            })
        store.add_commands(rows)
        return JSONResponse({"engagement_id": engagement_id, "accepted": len(rows)}, 200)

    # -- P3 per-operator audit log (operator write: mTLS + RBAC) ------------
    @app.post("/v1/audit")
    async def ingest_audit(request: Request) -> JSONResponse:
        """Ingest one operator's local Hannibal audit_log entries into a per-operator,
        hash-chained, append-only store. Identity is the client cert (never the body);
        entries chain in arrival order and dedup per (operator, content+event_type), so
        a retry or a second push is harmless."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        # Build onto the operator's current chain tip; guard dedup within the batch too.
        chain = store.operator_audit_chain(engagement_id, operator_id)
        seen = store.operator_audit_fingerprints(engagement_id, operator_id)
        new_rows: list[dict] = []
        for e in (body.get("entries") or []):
            if not isinstance(e, dict):
                continue
            row = {
                "ts": e.get("ts") or "",
                "event_type": str(e.get("event_type") or ""),
                "agent_name": e.get("agent_name") or "",
                "command": e.get("command") or "",
                "target": e.get("target") or "",
                "output": e.get("output") or "",
                "source_ip": e.get("source_ip") or "",
                "exit_code": _opt_int(e.get("exit_code")),
            }
            fp = operator_audit_mod.entry_fingerprint(engagement_id, row)
            if fp in seen:
                continue  # replay / duplicate — the chain is immutable once written
            seen.add(fp)
            ae = operator_audit_mod.append_entry(chain, operator_id, row)
            new_rows.append({
                **row, "engagement_id": engagement_id, "operator_id": operator_id,
                "fingerprint": fp, "seq": ae.seq, "payload_hash": ae.payload_hash,
                "prev_hash": ae.prev_hash, "entry_hash": ae.entry_hash,
            })
        accepted = store.add_operator_audit(new_rows)
        return JSONResponse({"engagement_id": engagement_id, "accepted": accepted}, 200)

    @app.get("/v1/audit")
    async def read_audit(engagement_id: str | None = None,
                         _viewer: str = Depends(require_viewer)) -> JSONResponse:
        """Consolidated per-operator audit view for the lead: every operator's chain,
        each with a recomputed verified flag (True / False=tampered / None=empty)."""
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        rows = store.operator_audit_for(engagement_id)
        groups: dict[str, list[dict]] = {}
        for r in rows:
            groups.setdefault(r["operator_id"], []).append(r)
        operators = []
        for op in sorted(groups):
            grp = sorted(groups[op], key=lambda r: r["seq"])
            operators.append({
                "operator": op,
                "count": len(grp),
                "verified": operator_audit_mod.verify_operator_chain(grp),
                # `output` is stored (part of the full tamper-evident record) but NOT
                # shipped in this list view — it can be large (full tool stdout) and the
                # dashboard does not render it. A future per-entry detail view can fetch it.
                "entries": [{
                    "seq": r["seq"], "ts": r.get("ts") or "",
                    "event_type": r.get("event_type") or "",
                    "agent_name": r.get("agent_name") or "",
                    "command": r.get("command") or "",
                    "target": r.get("target") or "",
                    "source_ip": r.get("source_ip") or "",
                    "exit_code": r.get("exit_code"),
                    "entry_hash": r.get("entry_hash") or "",
                } for r in grp],
            })
        return JSONResponse({"engagement_id": engagement_id, "operators": operators})

    # -- P2 metrics (viewer Basic auth) — the ops-dashboard data source ------
    @app.get("/v1/metrics")
    async def get_metrics(engagement_id: str | None = None,
                          _viewer: str = Depends(require_viewer)) -> JSONResponse:
        if not engagement_id:
            # No engagement selected -> the picker list (id + finding count).
            counts: dict[str, int] = {}
            for a in store.list_findings():
                counts[a.engagement_id] = counts.get(a.engagement_id, 0) + 1
            # Surface engagements whose only activity so far is a synced audit log (no
            # findings yet), so the Audit tab is reachable early in an engagement.
            for eng in store.audit_engagements():
                counts.setdefault(eng, 0)
            engs = sorted(({"id": e, "findings": n} for e, n in counts.items()),
                          key=lambda r: (-r["findings"], r["id"]))
            return JSONResponse({"engagements": engs})
        findings = [_agg_to_dict(a) for a in store.list_findings(engagement_id=engagement_id)]
        commands = store.commands_for(engagement_id)
        assignments = store.list_assignments(engagement_id=engagement_id)
        try:
            audit_ok = audit.verify_chain(store.audit)
        except Exception:
            audit_ok = None
        return JSONResponse(metrics_mod.compute_metrics(
            findings, commands, assignments=assignments,
            engagement_id=engagement_id, audit_ok=audit_ok))

    @app.get("/", response_class=HTMLResponse)
    async def index(_viewer: str = Depends(require_viewer)) -> HTMLResponse:
        return HTMLResponse(dashboard.render(store.aggregates.values()))

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({
            "status": "ok",
            "findings": len(store.aggregates),
            "events": len(store.events),
            "audit_len": len(store.audit),
        })

    return app


app = create_app()
