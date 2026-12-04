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
import asyncio
import logging
from contextlib import asynccontextmanager, nullcontext
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.concurrency import run_in_threadpool

from core import assignments as assignments_mod
from core import assets as assets_mod
from core import audit_chain as audit
from core import audit_sig
from core.audit_mirror import MirrorUnreachable
from core import certs
from core import cursor as cursor_mod
from core import enrollment
from core import idempotency as idem
from core import leads
from core import metrics as metrics_mod
from core import operator_audit as operator_audit_mod
from core import presence as presence_mod
from core.fingerprint import Finding, compute_fingerprint, merge, _derive_withdrawn

from . import config, dashboard, mtls
from .signer_client import SignerClient, SignerError

_log = logging.getLogger(__name__)

# Severity ordering for list responses (highest first); unknown bands sort last.
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# Assignment vocab.
_TARGET_TYPES = {"host", "ip", "cve", "asset"}
_ASSIGN_STATUSES = {"assigned", "in_progress", "done", "declined"}
# Statuses an OPERATOR may set on their own item: they can advance/reopen or DECLINE, but
# never move it back to 'assigned' (only the lead's create/reassign or an admin edit sets that).
_OPERATOR_STATUSES = {"in_progress", "done", "declined"}
# Assignment priority a lead sets (default 'normal'); lead-only, an operator can never change it.
_PRIORITIES = {"low", "normal", "high", "urgent"}
# Engagement sync mode a lead sets per engagement (LEAD WINS). 'manual' = neither auto-push nor
# auto-pull; the operator uses the manual push/pull buttons. Default when unset is 'auto'.
_SYNC_MODES = {"auto", "manual"}

# Upper bound on a Phase-2 tip-signature's base64 length. A P-256 ECDSA signature is
# ~72 bytes (~100 b64 chars) and an RSA-4096 one ~512 bytes (~684 b64 chars); this cap
# leaves generous headroom while rejecting a hostile multi-megabyte "signature" BEFORE it
# is base64-decoded (a cheap DoS guard on an unauthenticated-shaped field).
_MAX_TIP_SIG_B64 = 4096
_MAX_TIP_SIG_ALG = 64  # advisory scheme label; real algs are short (e.g. "ecdsa-p256-sha256")

# Per-field cap on operator-pushed string fields (S5). A trust-passing operator can push
# arbitrary descriptive text (finding title/asset/source, command/target, engagement name…);
# unbounded it both grows rows without limit and widens the stored-XSS surface the dashboard
# renders. A few KB is far more than any legitimate one-line field needs.
_MAX_FIELD_LEN = 4096

# L1: request-shape caps so one client can't exhaust memory or unbounded-grow a table.
# _MAX_BODY_BYTES rejects an over-large body (413) via a Content-Length middleware BEFORE it is
# parsed; the per-batch item caps reject an absurd findings/entries count (413, 400 only for a
# vs. any real full-log resync but tight enough to bound a hostile client's blast radius. (nginx
# also caps body size upstream; these are the app-level belt-and-suspenders for a request that
# reaches the app door directly, e.g. a chunked body that carries no Content-Length.)
_MAX_BODY_BYTES = 32 * 1024 * 1024      # 32 MiB
_MAX_FINDINGS_PER_PUSH = 20000
_MAX_AUDIT_ENTRIES = 50000
# Per-entry cap on the command OUTPUT shipped to the audit list view. The full output stays in the
# store and under the hash chain; this only bounds the DISPLAY copy so one huge stdout (e.g. nmap
# -p-) can't bloat the /v1/audit response. The dashboard notes when an entry was truncated.
_AUDIT_OUTPUT_DISPLAY_CAP = 8000


def _bounded_field(value: Any, field: str, max_len: int = _MAX_FIELD_LEN) -> str:
    """Coerce an operator-pushed DISPLAY field to a safe stored form (S5): stringify a scalar,
    strip C0 control chars (keep tab/newline/CR), then truncate to `max_len`. It SANITIZES and
    NEVER raises — rejecting would 400 the whole batch and, because a client re-pushes its full
    log every sync, could permanently wedge that operator's push on one over-long or
    control-bearing field. Use ONLY for non-hash-chained display fields (findings, engagement
    metadata); the hash-chained audit/command entries are stored VERBATIM so their chain- and
    signature-verification stays intact. `field` is retained for call-site readability."""
    if value is None:
        return ""
    s = value if isinstance(value, str) else str(value)
    if any(ord(ch) < 0x20 and ch not in "\t\n\r" for ch in s):
        s = "".join(ch for ch in s if ord(ch) >= 0x20 or ch in "\t\n\r")
    return s[:max_len]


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


def _mirror_enqueue_management(store: Any, entry: audit.AuditEntry) -> None:
    """Best-effort management-chain mirror enqueue. NEVER raises: a mirror problem must
    not fail the push/enroll/grant/revoke write that just persisted the DB row."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_management(entry)
    except Exception:
        _log.exception("audit mirror enqueue (management) failed")


def _mirror_enqueue_operator(store: Any, row: dict) -> None:
    """Best-effort per-operator-chain mirror enqueue for one ACTUALLY-inserted row."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_operator(row)
    except Exception:
        _log.exception("audit mirror enqueue (operator) failed")


def _mirror_enqueue_signature(store: Any, rec: dict) -> None:
    """Best-effort mirror enqueue for one Phase-2 signed-tip record. NEVER raises: a
    mirror problem must not fail the /v1/audit push whose entries + signature are already
    persisted."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_signature(rec)
    except Exception:
        _log.exception("audit mirror enqueue (signature) failed")


def _mirror_enqueue_identity(store: Any, rec: dict) -> None:
    """Best-effort mirror publish of one enrolled operator IDENTITY (the trusted
    operator->key anchor). NEVER raises: a mirror problem must not fail enroll or a push."""
    m = getattr(store, "mirror", None)
    if m is None:
        return
    try:
        m.enqueue_identity(rec)
    except Exception:
        _log.exception("audit mirror enqueue (identity) failed")


def _record_operator_identity(store: Any, operator_id: str, fingerprint: str,
                              alg: str, spki_b64: str, leaf_pem: str = "",
                              chain_pem: str = "") -> None:
    """Anchor an operator's leaf key at a trust-gated moment (enroll / first signed push):
    cache it in the DB (fast path) AND publish it to the immutable off-box mirror (the trust
    ROOT the badge re-verify anchors to). The mirror record carries the LEAF PEM (+ its CA
    chain) so re-verify can chain it to the pinned step-ca root before trusting the key — a
    bare SPKI is not CA-provable. Both writes are best-effort — a failure must never fail the
    surrounding enroll or push (the cert/enrollment is already durable)."""
    if not operator_id or not spki_b64:
        return
    try:
        store.save_operator_spki(operator_id, fingerprint, alg, spki_b64)
    except Exception:
        _log.exception("operator SPKI cache write failed for %s", operator_id)
    _mirror_enqueue_identity(store, {
        "operator_id": operator_id, "fingerprint": fingerprint,
        "alg": alg, "spki_b64": spki_b64,
        "leaf_pem": leaf_pem or "", "chain_pem": chain_pem or "",
    })


class _MirrorAuditList(list):
    """MemoryStore's management-chain list — the in-memory twin of PgStore._AuditList.

    core.audit_chain.append(store.audit, ...) reads len()/[-1] to link the chain then
    calls .append(entry); this subclass ALSO enqueues the just-appended entry to the
    off-box mirror (best-effort, never raises), so the single management write choke
    point covers both stores symmetrically without editing the shared core.audit_chain.
    """

    def __init__(self, store: "MemoryStore") -> None:
        super().__init__()
        self._store = store

    def append(self, entry: audit.AuditEntry) -> None:  # type: ignore[override]
        super().append(entry)
        _mirror_enqueue_management(self._store, entry)


class MemoryStore:
    def __init__(self, trusted: set[str] | None = None,
                 rbac: dict[str, set[str]] | None = None) -> None:
        self.aggregates: dict[tuple, Any] = {}
        self.events: list[Event] = []
        # Off-box audit mirror sink; wired by create_app after the sink is built. None
        # (default) means mirroring is disabled — the store behaves exactly as before.
        self.mirror: Any = None
        self.audit: list[audit.AuditEntry] = _MirrorAuditList(self)
        self.ledger = idem.IdempotencyLedger()
        self.commands: dict[tuple, dict] = {}
        # Per-operator audit chains: (engagement_id, operator_id) -> ordered rows
        # (each carries its seq + prev/entry hashes). PgStore twins this over the
        # operator_audit table.
        self.operator_audit: dict[tuple, list[dict]] = {}
        # Phase-2 batch-tip signatures: (engagement_id, operator_id, seq) -> sig row.
        # PgStore twins this over the operator_tip_sig table (migration 009).
        self.operator_tip_sig: dict[tuple, dict] = {}
        # Phase-2 enrolled operator->key ANCHOR cache: operator_id -> {fingerprint -> spki}.
        # The fast-path fallback for badge re-verify when the off-box mirror is
        # unreachable/unconfigured. PgStore twins this over operator_cert_keys (migration 010).
        self._operator_spkis: dict[str, dict[str, str]] = {}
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
        # Engagement metadata (HC -> CP): engagement_id -> {name, engagement_type,
        # phase}. PgStore twins this over the engagements table (migration 011).
        self._engagements: dict[str, dict] = {}
        # Operator presence (ITEM 9): (operator_id, engagement_id) -> {operator_id,
        # engagement_id, last_seen, last_activity, source_ip}. Server-stamped last_seen.
        # PgStore twins this over the operator_presence table (migration 013).
        self._presence: dict[tuple, dict] = {}
        # Engagement sync policy (LEAD WINS): (engagement_id, operator_id) -> {engagement_id,
        # operator_id, mode, set_by, updated_at}. operator_id='' is the engagement-wide row.
        # PgStore twins this over the engagement_sync_policy table (migration 014).
        self._sync_policies: dict[tuple, dict] = {}
        # Box-wide settings KV (key -> {key, value, set_by, updated_at}). Lead-set runtime config
        # (the notifier today). PgStore twins this over cp_settings (migration 015).
        self._settings: dict[str, dict] = {}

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

    # -- operator presence (ITEM 9; PgStore twins over operator_presence) ------
    def touch_presence(self, operator_id: str, engagement_id: str, activity: str,
                       source_ip: str = "") -> None:
        """Server-stamped liveness upsert keyed on (operator_id, engagement_id). last_seen is
        set to _now() HERE — never client-supplied — so a beacon/body can't poison freshness."""
        self._presence[(operator_id, engagement_id or "")] = {
            "operator_id": operator_id, "engagement_id": engagement_id or "",
            "last_seen": _now(), "last_activity": activity or "", "source_ip": source_ip or "",
        }

    def list_presence(self, engagement_id: str | None = None) -> list[dict]:
        out = [dict(v) for (op, eng), v in self._presence.items()
               if engagement_id is None or eng == engagement_id]
        out.sort(key=lambda r: (r["operator_id"], r["engagement_id"]))
        return out

    # -- assignments (lead directs -> operator sees) ------------------------
    def create_assignment(self, engagement_id: str, operator_id: str, target_type: str,
                          target_value: str, note: str = "", assigned_by: str = "",
                          priority: str = "normal") -> dict:
        self._assignment_seq += 1
        a = {"id": self._assignment_seq, "engagement_id": engagement_id,
             "operator_id": operator_id, "target_type": target_type,
             "target_value": target_value, "note": note, "status": "assigned",
             "assigned_by": assigned_by, "priority": priority or "normal",
             "decline_reason": "", "reassigned_from": ""}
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
                                 status: str, reason: str = "") -> dict | None:
        """Status-only update, scoped to the OWNING operator (they can advance/decline their
        own work but never reassign or touch someone else's). A 'declined' status records the
        operator's decline_reason. None if not theirs."""
        for a in self._assignments:
            if a["id"] == assignment_id and a["operator_id"] == operator_id:
                a["status"] = status
                if status == "declined":
                    a["decline_reason"] = reason or ""
                return dict(a)
        return None

    def reassign_assignment(self, assignment_id: int, new_operator_id: str,
                            by: str = "") -> dict | None:
        """Lead reassigns an item to a different operator: record reassigned_from = the OLD
        owner, move it to new_operator_id, reset to 'assigned' and clear any decline_reason so
        the new owner starts fresh. None if the id is unknown."""
        for a in self._assignments:
            if a["id"] == assignment_id:
                a["reassigned_from"] = a["operator_id"]
                a["operator_id"] = new_operator_id
                a["status"] = "assigned"
                a["decline_reason"] = ""
                return dict(a)
        return None

    def update_assignment_admin(self, assignment_id: int, *, priority: str | None = None,
                                note: str | None = None, status: str | None = None,
                                by: str = "") -> dict | None:
        """Lead partial edit: only the non-None fields are written; the lead may set ANY status
        (including reopening a declined item to 'assigned'). None if nothing to change or the id
        is unknown."""
        if priority is None and note is None and status is None:
            return None
        for a in self._assignments:
            if a["id"] == assignment_id:
                if priority is not None:
                    a["priority"] = priority
                if note is not None:
                    a["note"] = note
                if status is not None:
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

    def update_lead(self, username: str, *, new_username: str | None = None,
                    new_password_hash: str | None = None) -> bool:
        """Rename a lead and/or set its password. False if the lead is missing, there is
        nothing to change, or the new username is taken by a DIFFERENT account. Twins
        PgStore.update_lead (which returns False on an empty SET)."""
        if username not in self._leads:
            return False
        renaming = bool(new_username and new_username != username)
        if not renaming and new_password_hash is None:
            return False  # nothing to change
        if renaming and new_username in self._leads:
            return False
        h = new_password_hash if new_password_hash is not None else self._leads[username]
        target = new_username if renaming else username
        if renaming:
            del self._leads[username]
        self._leads[target] = h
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

    def health_stats(self) -> dict[str, int]:
        """Cheap row counts for /healthz. In-memory here; the PgStore twin uses
        COUNT(*) so the 5s poll never materializes the full tables just to len() them."""
        return {
            "findings": len(self.aggregates),
            "events": len(self.events),
            "audit_len": len(self.audit),
        }

    # -- aggregates: batch-scoped read/write for the push hot path (ITEM 8) ----
    def aggregates_subset(self, keys: Iterable[tuple[str, str]]) -> dict[tuple, Any]:
        """Batch-scoped read of the aggregate rows whose (engagement_id, fingerprint) keys are
        in `keys` — the input core.fingerprint.merge needs on the push hot path, replacing a full
        `self.aggregates` scan (ITEM 8; twins PgStore.aggregates_subset). Uses ONLY __contains__/
        __getitem__ — never .values()/.items()/iteration — so a caller (or a test) that forbids a
        full-table scan of store.aggregates still works."""
        return {k: self.aggregates[k] for k in keys if k in self.aggregates}

    def write_aggregates(self, aggs: Iterable[Any]) -> None:
        """Write back ONLY the merge-changed rows (O(changed); twins PgStore.write_aggregates).
        Uses ONLY __setitem__ on self.aggregates — never a wholesale replacement — so the dict
        object the handler/tests hold onto is preserved."""
        for agg in aggs:
            self.aggregates[(agg.engagement_id, agg.fingerprint)] = agg

    # -- P1 read/triage queries (mirrored by PgStore) -----------------------
    def list_findings(self, engagement_id: str | None = None,
                      severity: str | None = None,
                      promoted: bool | None = None,
                      include_withdrawn: bool = False) -> list[Any]:
        out = list(self.aggregates.values())
        if engagement_id is not None:
            out = [a for a in out if a.engagement_id == engagement_id]
        if severity is not None:
            out = [a for a in out if (a.severity or "").lower() == severity.lower()]
        if promoted is not None:
            out = [a for a in out if bool(a.promoted) is promoted]
        # THE hiding chokepoint (mirrors PgStore): withdrawn findings drop from every lead
        # surface at once, since findings list/count, assets, and metrics all funnel through here.
        if not include_withdrawn:
            out = [a for a in out if not a.withdrawn]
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

    def set_lead_withdrawn(self, engagement_id: str, fingerprint: str,
                           on: bool, by: str = "", reason: str = "") -> Any | None:
        a = self.get_finding(engagement_id, fingerprint)
        if a is None:
            return None
        a.lead_withdrawn = bool(on)
        a.withdrawn_reason = reason
        a.withdrawn_at = _now()
        a.withdrawn = _derive_withdrawn(a)   # re-derive: restore un-hides if operators still assert
        return a

    def add_commands(self, rows: list[dict]) -> int:
        for r in rows:
            key = (r["engagement_id"], r["fingerprint"])
            existing = self.commands.get(key)
            if existing:
                existing["reported_by"] = sorted(
                    set(existing.get("reported_by") or []) | set(r.get("reported_by") or []))
                # Backfill output once (a row first pushed by an older client); never overwrite.
                if not existing.get("output") and r.get("output"):
                    existing["output"] = r["output"]
                    existing["output_full_len"] = r.get("output_full_len") or len(r["output"])
            else:
                self.commands[key] = dict(r)
        return len(rows)

    def commands_for(self, engagement_id: str, with_output: bool = False) -> list[dict]:
        """The engagement's command log, oldest first. Output is left out unless asked for: the
        grid and the metrics poll never need it, only one asset's detail does (PgStore twin)."""
        out = [dict(v) for k, v in self.commands.items() if k[0] == engagement_id]
        for c in out:
            if with_output:
                c["output"] = c.get("output") or ""
                c["output_full_len"] = c.get("output_full_len") or 0
            else:
                c.pop("output", None)
                c.pop("output_full_len", None)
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
            # Mirror ONLY rows actually inserted (skipped duplicates would give the
            # mirror a seq the DB lacks -> a false truncation signal).
            _mirror_enqueue_operator(self, r)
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

    # -- engagement metadata (HC -> CP; PgStore twins over the engagements table) --
    def upsert_engagement(self, engagement_id: str, name: str = "",
                          engagement_type: str = "", phase: str = "") -> None:
        """Store (or refresh) one engagement's HC-pushed metadata, keyed by id. HC owns the
        data and overwrites on every sync, so this is an idempotent upsert — a re-push of the
        same values just replaces the dict."""
        if not engagement_id:
            return
        # Preserve the lead-owned `archived` flag: HC owns name/type/phase and re-pushes them
        # every sync, but must never clear a lead's archive decision (sticky, like lead_withdrawn).
        prev = self._engagements.get(engagement_id, {})
        self._engagements[engagement_id] = {
            "name": name or "", "engagement_type": engagement_type or "",
            "phase": phase or "",
            "archived": prev.get("archived", False),
            "archived_by": prev.get("archived_by", ""),
            "archived_at": prev.get("archived_at", ""),
        }

    def list_engagements(self) -> dict[str, dict]:
        """All engagement metadata, keyed by id -> {name, engagement_type, phase}. The
        metrics picker attaches this to each entry (empty strings when an id has no row).
        The lead-owned `archived` flag is intentionally NOT exposed here (see
        archived_engagements) so this stays a pure name/type/phase view, twinning PgStore."""
        return {eid: {"name": m.get("name", ""),
                      "engagement_type": m.get("engagement_type", ""),
                      "phase": m.get("phase", "")}
                for eid, m in self._engagements.items()}

    def archived_engagements(self) -> set[str]:
        """Ids a lead has archived — hidden from the active picker/metrics roster (gap #2)."""
        return {eid for eid, m in self._engagements.items() if m.get("archived")}

    def archive_engagement(self, engagement_id: str, on: bool, by: str = "") -> bool:
        """Lead archives / unarchives a whole engagement (e.g. one deleted on HC). Creates a
        metadata row if the engagement had none, so an id with only findings can still be hidden."""
        if not engagement_id:
            return False
        m = self._engagements.setdefault(
            engagement_id, {"name": "", "engagement_type": "", "phase": ""})
        m["archived"] = bool(on)
        m["archived_by"] = by if on else ""
        m["archived_at"] = _now() if on else ""
        return True

    # -- engagement sync policy (LEAD WINS; PgStore twins over engagement_sync_policy) --
    def set_engagement_sync_policy(self, engagement_id: str, mode: str, *,
                                   operator_id: str = "", set_by: str = "") -> dict:
        """Lead sets the authoritative sync mode for an engagement. operator_id='' is the
        engagement-wide row (the only one written today). Idempotent upsert keyed on
        (engagement_id, operator_id) — a re-set of the same values just refreshes set_by/updated_at."""
        row = {"engagement_id": engagement_id, "operator_id": operator_id or "",
               "mode": mode, "set_by": set_by or "", "updated_at": _now()}
        self._sync_policies[(engagement_id, operator_id or "")] = row
        return dict(row)

    def get_engagement_sync_policy(self, engagement_id: str,
                                   operator_id: str = "") -> dict | None:
        """Resolve the effective policy: a (engagement_id, operator_id) row if operator_id is
        given and one exists, else the engagement-wide (engagement_id, '') row, else None."""
        if operator_id:
            row = self._sync_policies.get((engagement_id, operator_id))
            if row is not None:
                return dict(row)
        row = self._sync_policies.get((engagement_id, ""))
        return dict(row) if row is not None else None

    def list_engagement_sync_policies(self) -> list[dict]:
        """All stored sync policies (dashboard roster)."""
        out = [dict(v) for v in self._sync_policies.values()]
        out.sort(key=lambda r: (r["engagement_id"], r["operator_id"]))
        return out

    # -- box-wide settings KV (PgStore twins over cp_settings; migration 015) --------
    def get_setting(self, key: str) -> dict | None:
        """One settings row {key, value(dict), set_by, updated_at} or None when unset."""
        row = self._settings.get(key)
        if row is None:
            return None
        out = dict(row)
        out["value"] = dict(out["value"])
        return out

    def set_setting(self, key: str, value: dict, *, set_by: str = "") -> dict:
        """Idempotent upsert of one settings row; a re-set refreshes value/set_by/updated_at."""
        row = {"key": key, "value": dict(value), "set_by": set_by or "", "updated_at": _now()}
        self._settings[key] = row
        out = dict(row)
        out["value"] = dict(out["value"])
        return out

    def delete_setting(self, key: str) -> bool:
        """Remove a settings row (revert that key to its env default). True if one was removed."""
        return self._settings.pop(key, None) is not None

    # -- Phase-2 batch-tip signatures (append/upsert; PgStore twins over the table) --
    def save_tip_signature(self, engagement_id: str, operator_id: str, seq: int,
                           entry_hash: str, alg: str, sig_b64: str,
                           signer_spki_b64: str) -> None:
        """Persist (or refresh) the verified signature for one operator's batch tip,
        bound to (engagement, operator, seq). Keyed like the PgStore PRIMARY KEY, so a
        re-push of the same full-log tip is an idempotent overwrite, never a duplicate."""
        self.operator_tip_sig[(engagement_id, operator_id, int(seq))] = {
            "engagement_id": engagement_id, "operator_id": operator_id, "seq": int(seq),
            "entry_hash": entry_hash, "alg": alg or "", "sig_b64": sig_b64,
            "signer_spki_b64": signer_spki_b64 or "",
            "received_at": datetime.now(timezone.utc).isoformat(),
        }

    def get_tip_signatures(self, engagement_id: str,
                           operator_id: str | None = None) -> list[dict]:
        """Stored tip signatures for an engagement (optionally one operator), seq-ordered
        per operator — the badge re-verify input."""
        out = [dict(v) for (e, o, _s), v in self.operator_tip_sig.items()
               if e == engagement_id and (operator_id is None or o == operator_id)]
        out.sort(key=lambda r: (r["operator_id"], r["seq"]))
        return out

    def signed_high_water_mark(self, engagement_id: str, operator_id: str) -> int:
        """Highest seq this operator has EVER had a stored signature for, or -1 when it has
        never signed. -1 (not 0) is the never-signed sentinel because the chain seq is
        0-based, so seq 0 is a real signed tip. A current tip with no signature while this
        is >= 0 is a downgrade."""
        seqs = [s for (e, o, s) in self.operator_tip_sig
                if e == engagement_id and o == operator_id]
        return max(seqs) if seqs else -1

    # -- Phase-2 enrolled operator->key anchor cache (twins PgStore) ---------------
    def save_operator_spki(self, operator_id: str, fingerprint: str, alg: str,
                           spki_b64: str) -> None:
        """Cache an enrolled leaf SPKI, keyed by (operator, fingerprint). Idempotent: a
        re-enroll / re-push of the same cert overwrites the same key, never duplicates. Only
        a fast-path fallback for badge re-verify — the trust anchor is the off-box mirror."""
        if not operator_id or not spki_b64:
            return
        self._operator_spkis.setdefault(operator_id, {})[
            (fingerprint or "").lower()] = spki_b64

    def get_operator_spkis(self, operator_id: str) -> set[str]:
        """Every enrolled leaf SPKI cached for the operator (across cert rotations). The DB
        fallback the badge re-verify uses when the off-box mirror is unreachable."""
        return set(self._operator_spkis.get(operator_id, {}).values())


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


def _make_mirror() -> Any:
    """Build the off-box audit mirror sink from config, or None when disabled (the
    default, so existing deployments/tests are untouched). The S3 driver import stays
    lazy (inside S3Backend.__init__) so the pure-core suite imports without boto3."""
    from core import audit_mirror as mirror_mod

    mc = config.mirror_config()
    if not mc.enabled:
        return None
    if mc.backend == "s3":
        from .s3_sink import S3Backend

        backend: Any = S3Backend(mc.bucket, prefix=mc.prefix, region=mc.region)
        synchronous = False  # network PUT must not sit in the request path
    else:
        backend = mirror_mod.LocalWormBackend(mc.local_dir)
        synchronous = True   # local FS flush is fast + deterministic
    import os

    spool = mirror_mod.MirrorSpool(os.path.join(mc.spool_dir, "audit-mirror.jsonl"))
    return mirror_mod.MirrorSink(backend, spool, synchronous=synchronous,
                                 stepca_roots=config.load_stepca_roots())


def _make_dek() -> Any:
    """Load the blob-encryption DEK ONCE at boot, or None when the feature is off (the default,
    so existing deployments/tests are untouched — crypto then pass-throughs). Raises DEKError if
    encryption is enabled but the key is missing/wrong size (fail closed, never silent plaintext)."""
    from . import dek_client

    return dek_client.load()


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
    if len(fp) > _MAX_FIELD_LEN:  # S5: cap the (operator-pushed) fingerprint too
        raise ValueError(f"fingerprint exceeds max length {_MAX_FIELD_LEN}")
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
        source=_bounded_field(d.get("source"), "source"),
        severity=_bounded_field(d.get("severity"), "severity") or "unknown",
        title=_bounded_field(d.get("title"), "title"),
        asset=_bounded_field(d.get("asset"), "asset"),
        operator_id=operator_id,
        last_seen=_clamp_future(d.get("last_seen") or _now()),
        data=data,
        # Retraction signal (gap #1). Identity (engagement_id, operator_id) stays cert-stamped
        # and is NEVER read from the body, so operator A can never withdraw operator B's assertion.
        withdrawn=bool(d.get("withdrawn")),
        withdrawn_reason=_bounded_field(d.get("withdrawn_reason"), "withdrawn_reason"),
        status_updated_at=str(d.get("status_updated_at") or ""),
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
        "withdrawn": bool(a.withdrawn),
        "withdrawn_by": sorted(a.withdrawn_by),
        "lead_withdrawn": bool(a.lead_withdrawn),
        "withdrawn_reason": a.withdrawn_reason,
        "data": a.data,
    }


def _validate_tip_sig(tip_sig: Any, leaf_pem: str | None, trusted_fp: str,
                      engagement_id: str, operator_id: str,
                      raw_entries: list) -> tuple[dict | None, str | None]:
    """Verify a PRESENT batch tip_sig (D1/D2). Returns (signed_record, error): on success
    signed_record carries {engagement_id, operator_id, seq, entry_hash, alg, sig_b64,
    signer_spki_b64} to persist + mirror and error is None; on ANY failure error is a 400
    message and signed_record is None (the caller then rejects and stores nothing).

    The verifying key is the mTLS-PRESENTED leaf ONLY — never a key from the body. D1
    additionally asserts that leaf is byte-for-byte the cert whose sha256 passed the trust
    gate, so the key is bound to what trust authorized. The tip is RECOMPUTED server-side
    from the body entries (a body-supplied seq/entry_hash is never trusted)."""
    # D2: shape + bounds + emptiness BEFORE any base64 decode.
    if not isinstance(tip_sig, dict):
        return None, "tip_sig must be an object"
    sig_b64 = tip_sig.get("sig_b64")
    alg = tip_sig.get("alg")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return None, "tip_sig.sig_b64 required"
    if len(sig_b64) > _MAX_TIP_SIG_B64:
        return None, "tip_sig.sig_b64 too large"
    if alg is not None and not isinstance(alg, str):
        return None, "tip_sig.alg must be a string"
    # alg is ADVISORY only (the verifier auto-detects the scheme from the key), but it is
    # stored verbatim in TEXT columns + mirrored off-box, so cap it so a trust-passing
    # client cannot bloat storage with a multi-megabyte label.
    if alg is not None and len(alg) > _MAX_TIP_SIG_ALG:
        return None, "tip_sig.alg too large"
    # The verifying key is the presenting leaf. A proxy that forwarded only a fingerprint
    # (no PEM) cannot supply one, so a signature claim cannot be checked -> reject it.
    if not leaf_pem:
        return None, "tip signature requires a presented client certificate"
    # D1 defense-in-depth: the leaf we verify against MUST be the exact cert whose sha256
    # passed the trust gate — never a different key than the one trust authorized.
    leaf_fp = mtls._fingerprint_from_pem(leaf_pem)
    if not leaf_fp or leaf_fp != (trusted_fp or "").lower():
        return None, "presented certificate does not match the trusted fingerprint"
    # Recompute the tip SERVER-SIDE from the body entries (never trust a body seq/hash). A
    # signature over an empty batch commits to nothing and is meaningless.
    # INVARIANT: the client pushes the FULL cumulative log each time (append-only, stable
    # order), and storage dedups by fingerprint, so this from-empty replay of raw_entries
    # yields the SAME (seq, entry_hash) tip the store's continued chain lands on — which is
    # what the badge later re-verifies against (rows_to_chain(grp)[-1]). A client that ever
    # sent a partial/reordered batch would break that equality and self-flag as invalid.
    tip = operator_audit_mod.compute_tip(engagement_id, operator_id, raw_entries)
    if tip is None:
        return None, "tip signature present but batch has no entries"
    message = audit_sig.canonical_tip_message(
        engagement_id, operator_id, tip.seq, tip.entry_hash)
    leaf_bytes = leaf_pem.encode("utf-8")
    if not audit_sig.verify_tip_with_cert_pem(leaf_bytes, message, sig_b64):
        return None, "tip signature verification failed"
    try:
        _spki_alg, spki_b64 = audit_sig.leaf_spki_b64(leaf_bytes)
    except Exception:
        return None, "could not extract signer public key from the presented certificate"
    return {
        "engagement_id": engagement_id, "operator_id": operator_id,
        "seq": int(tip.seq), "entry_hash": tip.entry_hash,
        "alg": alg or _spki_alg, "sig_b64": sig_b64, "signer_spki_b64": spki_b64,
        # The fingerprint that passed the trust gate (== leaf_fp), so the ingest path can
        # anchor this leaf's key as a trusted identity (fingerprint -> SPKI is 1:1).
        "fingerprint": leaf_fp,
        # The presented leaf PEM, so the identity anchor written off-box carries a
        # CA-chainable cert (not just a bare SPKI) for the badge re-verify.
        "leaf_pem": leaf_pem,
    }, None


def _trusted_spkis(store: Any, mirror: Any, operator_id: str) -> tuple[set[str], str]:
    """(spkis, provenance) trusted to re-verify ``operator_id``'s tip signatures.

    provenance == "mirror": the SPKIs are the off-box, CA-chained identity anchors (S3
    Object-Lock immutable + chained to the pinned step-ca root). A signature that verifies
    against them is origin-proven end to end -> the badge may read a green "signed".

    provenance == "local": the mirror is UNCONFIGURED or UNREACHABLE, so the only anchor
    left is the attacker-writable DB cache (operator_cert_keys). A signature that verifies
    against it can be shown only as a CAUTIONED "signed_local", never a green "signed".

    A REACHABLE mirror that simply holds no CA-valid identity for the operator returns
    ("mirror", empty) — we deliberately do NOT fall back to the DB cache, so a forged
    operator_cert_keys row can never anchor a green verdict (that was the core forgery)."""
    if mirror is not None:
        try:
            return mirror.trusted_spkis(operator_id), "mirror"
        except MirrorUnreachable:
            pass  # unreachable -> cautioned DB-cache fallback below
        except Exception:
            pass
    try:
        return set(store.get_operator_spkis(operator_id) or set()), "local"
    except Exception:
        return set(), "local"


def _tip_signature_at(store: Any, mirror: Any, engagement_id: str, operator_id: str,
                      seq: int) -> dict | None:
    """The signature record for the operator's CURRENT tip seq. DB is the fast path; the
    off-box mirror (earliest-version) is consulted too so a DB-STRIPPED-but-mirrored
    signature still re-verifies (H2). Returns None when neither source has one at ``seq``."""
    for s in store.get_tip_signatures(engagement_id, operator_id):
        if int(s["seq"]) == seq:
            return s
    if mirror is not None:
        try:
            for s in mirror.mirror_tip_signatures(engagement_id, operator_id):
                if int(s.get("seq", -1)) == seq:
                    return s
        except Exception:
            pass
    return None


def _operator_signed_state(store: Any, mirror: Any, engagement_id: str, operator_id: str,
                           grp: list[dict]) -> tuple[str, int | None]:
    """The Phase-2 SIGNED dimension for one operator's stored chain (H1/H2 + anti-downgrade).
    ``grp`` is the operator's stored rows, seq-ordered and NON-EMPTY. Returns
    (signed_state, signed_seq):
      * "signed"       — a signature covers the CURRENT tip (exact seq+entry_hash) and
                         re-verifies against the off-box, CA-chained MIRROR anchor: origin
                         proven end to end against a store-write attacker.
      * "signed_local" — the signature verifies but no OFF-BOX CA-chained anchor confirmed it:
                         either it matched only the DB cache (mirror unconfigured/unreachable),
                         or no anchor was available yet (identity not yet flushed off-box) and
                         it matched its own stored key. Verified, but NOT proven against a
                         store-write attacker. Cautioned amber, never green; upgrades to
                         "signed" once the off-box anchor lands.
      * "invalid"      — the chain no longer recomputes, the signature does not cover the
                         current tip, OR a TRUSTED anchor exists but the signature verifies
                         against none of it (an attacker-substituted key at the tip).
      * "degraded"     — no signature at the current tip, but the operator HAS signed before
                         (DB or mirror HWM >= 0): a silent strip / an advance-without-signing.
      * "unsigned"     — the operator has never signed (rollout compatibility).

    H1: the verifying key is the TRUSTED (off-box-anchored, CA-chained) SPKI, NEVER the SPKI
    carried in the signature row nor a bare DB-cache key — an attacker inserting a self-
    consistent row with their own (non-step-ca) key fails CA chaining and reads invalid.
    H2: ever_signed and the signature both consult the immutable mirror, so a DB strip cannot
    silently downgrade a signer to 'unsigned'."""
    tip = operator_audit_mod.rows_to_chain(grp)[-1]
    trusted, provenance = _trusted_spkis(store, mirror, operator_id)
    # Anti-downgrade HWM off BOTH the DB and the immutable mirror: a DB strip can't lower it.
    db_hwm = store.signed_high_water_mark(engagement_id, operator_id)
    mir_hwm = -1
    if mirror is not None:
        try:
            mir_hwm = mirror.mirror_signed_high_water_mark(engagement_id, operator_id)
        except Exception:
            mir_hwm = -1
    ever_signed = db_hwm >= 0 or mir_hwm >= 0
    sig = _tip_signature_at(store, mirror, engagement_id, operator_id, int(tip.seq))
    if sig is None:
        # No signature at the current tip: a downgrade if the operator ever signed
        # (DB OR mirror), otherwise plain unsigned (rollout).
        return ("degraded", None) if ever_signed else ("unsigned", None)
    # A signature is on record for the current tip seq. It is "signed" ONLY when the chain
    # still recomputes cleanly (an in-place field edit leaves the stored entry_hash stale, so
    # guard on verify_operator_chain), the signature covers this exact tip, AND it verifies
    # against a TRUSTED enrolled key (not the row's own SPKI). Anything else is invalid.
    chain_ok = operator_audit_mod.verify_operator_chain(grp) is True
    # A broken chain, or a signature that does not cover the CURRENT tip, is a genuine problem.
    if not (chain_ok and sig.get("entry_hash") == tip.entry_hash):
        return "invalid", int(tip.seq)
    message = audit_sig.canonical_tip_message(
        engagement_id, operator_id, tip.seq, tip.entry_hash)
    sig_b64 = sig.get("sig_b64") or ""
    # Anchored verification: a match against the trusted set. Green "signed" ONLY when that
    # set is the off-box, CA-chained mirror anchor; a DB-cache match (mirror unconfigured/
    # unreachable) is the cautioned "signed_local".
    if trusted and any(audit_sig.verify_tip_with_spki_b64(spki, message, sig_b64)
                       for spki in trusted):
        return ("signed" if provenance == "mirror" else "signed_local"), int(tip.seq)
    if trusted:
        # A trusted anchor EXISTS but the signature verifies against NONE of it: an attacker
        # substituted their own key at the tip. This is the real forgery signal -> invalid.
        return "invalid", int(tip.seq)
    # No trusted anchor available AT ALL — the identity object is not yet flushed off-box
    # (prod S3 is async), the mirror is unreachable, or no CA is pinned. We cannot PROVE
    # origin, but an internally-valid signature over this exact tip is NOT a proven forgery
    # either, so it must never read the red "invalid" tamper alarm (which would fire on every
    # honest signer during the pre-flush window). Report the cautioned "signed_local": the
    # row's own SPKI is attacker-writable, so this is explicitly a not-off-box-proven verdict,
    # and it upgrades to green "signed" once the identity anchor lands off-box.
    own_spki = sig.get("signer_spki_b64") or ""
    if own_spki and audit_sig.verify_tip_with_spki_b64(own_spki, message, sig_b64):
        return "signed_local", int(tip.seq)
    return "invalid", int(tip.seq)


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
# -- periodic maintenance sweep (drives the app lifespan) -----------------------------------
# Prune aged idempotency dedup rows so that table can't grow unbounded on a long-running server.
# Runs shortly AFTER startup (not interval-first) so a box that redeploys/restarts more often than
# the interval — deploys are `git reset --hard && docker compose up` — still prunes at least once
# per boot; then once a day. Best-effort, single-worker (--workers 1). Only PgStore prunes;
# MemoryStore (tests/dev) is skipped. It only ever DELETEs from `idempotency`, never the audit chains.
_PRUNE_INTERVAL_SECS = 24 * 60 * 60     # daily thereafter
_PRUNE_STARTUP_DELAY_SECS = 60          # let the app settle, then prune once per boot
_PRUNE_RETENTION_DAYS = 30


async def _maintenance_sweep(app: FastAPI) -> None:
    delay = _PRUNE_STARTUP_DELAY_SECS   # first sweep soon after boot…
    while True:
        try:
            await asyncio.sleep(delay)
            delay = _PRUNE_INTERVAL_SECS   # …then daily
            prune = getattr(app.state.store, "prune_expired", None)
            if prune is None:
                continue
            deleted = await asyncio.to_thread(prune, _PRUNE_RETENTION_DAYS)  # sync + pooled
            if deleted:
                _log.info("maintenance sweep pruned %d expired idempotency row(s)", deleted)
        except asyncio.CancelledError:
            break
        except Exception:   # a sweep failure must never take the server down
            _log.exception("maintenance sweep failed (continuing)")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    # Forward-compatible lifespan (not the deprecated @app.on_event): start the sweep on startup,
    # cancel it on shutdown. store is on app.state by the time the app is served.
    app.state._maintenance_task = asyncio.create_task(_maintenance_sweep(app))
    # OPTIONAL server-push notifier drain (ITEM 9c). Started only when a backend is configured, so
    # an unconfigured deploy (and every test) runs no extra task.
    notifier = getattr(app.state, "notifier", None)
    app.state._notifier_task = (
        asyncio.create_task(notifier.run())
        if notifier is not None and notifier.enabled else None)
    try:
        yield
    finally:
        tasks = [app.state._maintenance_task, app.state._notifier_task]
        for task in tasks:
            if task is not None:
                task.cancel()
        for task in tasks:
            if task is None:
                continue
            try:
                await task
            except asyncio.CancelledError:
                pass


def create_app() -> FastAPI:
    app = FastAPI(title="Hannibal Command Post", version="0.1.0", lifespan=_lifespan)

    # Security headers on EVERY response (S4). The dashboard is inline-JS by design — an
    # inline bootstrap <script> plus inline onclick handlers — and inlines its <style>
    # (including self-hosted @font-face fonts as data: URIs), so script/style must keep
    # 'unsafe-inline' (dropping it would break the dashboard entirely; stored-XSS is contained
    # by the dashboard's output-escaping, not by CSP). Fonts are self-hosted (no Google Fonts
    # CDN), so font-src needs 'self' + data: and no external host. The hard win here is
    # frame-ancestors 'none' (+ X-Frame-Options: DENY): the CP dashboard must never be framed.
    # img-src allows same-origin/data/https so host screenshots still render. nosniff +
    # no-referrer round out the baseline.
    _CSP = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self' data:; "
        "img-src 'self' data: https:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    # NOTE: middlewares are added inner-first — the LAST registered runs OUTERMOST. Register the
    # body-size cap FIRST (inner) and the security headers LAST (outer) so an early 413/400 from
    # the cap still gets the S4 headers wrapped on unwind.
    @app.middleware("http")
    async def _body_size_cap(request: Request, call_next):
        # L1: reject an over-large body EARLY. A declared Content-Length over the cap is a clean
        # 413 before any handler reads or parses it; a malformed Content-Length is a 400. A chunked
        # body with no Content-Length slips this check (nginx caps that upstream), but the per-batch
        # item caps in the push/audit handlers still bound how much of it is ever processed.
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                too_big = int(cl) > _MAX_BODY_BYTES
            except ValueError:
                return JSONResponse({"error": "invalid Content-Length"}, 400)
            if too_big:
                return JSONResponse({"error": "request body too large"}, 413)
        return await call_next(request)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        # setdefault so a handler that intentionally sets one of these is never clobbered.
        response.headers.setdefault("Content-Security-Policy", _CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    store = _make_store()
    viewer = config.viewer_auth()

    # Trust/RBAC now live IN the store and are read live per request; there is no
    # app.state trust snapshot to go stale between an add/revoke and the next call.
    app.state.store = store
    app.state.viewer = viewer
    # Off-box audit mirror (None when unconfigured). Attaching it to the store activates
    # the write-choke-point enqueue hooks in BOTH MemoryStore and PgStore.
    mirror = _make_mirror()
    app.state.mirror = mirror
    store.mirror = mirror
    # Blob-encryption DEK (None when the feature is off). Read once here and cached on the store;
    # PgStore's read/write anchors pass it to crypto.wrap_*/unwrap_*. Harmless on MemoryStore.
    store._dek = _make_dek()
    if mirror is not None:
        # Drain any records left in the durable spool by a previous run: a crash/restart
        # after enqueue but before the async flush landed would otherwise leave a scope
        # reading LOCAL_ONLY (DB ahead of mirror) — and its just-pushed tail truncatable-
        # without-detection — until the next push happens to trigger a flush. Best-effort;
        # a still-unreachable backend just re-spools and the badge stays LOCAL_ONLY (honest).
        try:
            mirror.flush()
        except Exception:
            _log.exception("startup mirror spool flush failed")
    # The CSR-signer sidecar client. On app.state so tests can inject a fake.
    app.state.signer = SignerClient(config.signer_url(), config.signer_token())

    # OPTIONAL server-push notifier (ITEM 9c), default OFF. Disabled == emit() is a cheap no-op
    # and the lifespan starts no drain task, so an unconfigured deploy and every test are unaffected.
    # A lead-set config stored in cp_settings ('notifier') WINS over the COMMAND_POST_NOTIFY_* env
    # default, so the dashboard can turn it on/off live (see PUT /v1/settings/notifier) without a
    # container restart; a missing row falls back to env.
    from .notifier import Notifier, build_notifier

    def _stored_notifier_cfg():
        """Effective boot config: the stored cp_settings row if present, else env (None)."""
        try:
            row = store.get_setting("notifier")
        except Exception:
            _log.debug("notifier settings read failed; falling back to env", exc_info=True)
            row = None
        if row and isinstance(row.get("value"), dict):
            return config.notifier_config_from_dict(row["value"])
        return None

    app.state.notifier = build_notifier(_stored_notifier_cfg())
    app.state._notifier_task = None  # set by the lifespan (boot) and _apply_notifier (runtime)

    async def _apply_notifier(cfg) -> None:
        """Hot-swap the running notifier to `cfg`: install the new Notifier, cancel the old drain
        task, and (re)start the drain task iff the new config is enabled. Called from the PUT/DELETE
        handlers so a lead's change takes effect with no container restart. The new queue is armed
        BEFORE the old task is cancelled and any events still queued on the old notifier are carried
        over, so the swap window drops as little as possible (delivery is best-effort regardless)."""
        old = getattr(app.state, "notifier", None)
        n = Notifier(cfg)
        n._q = asyncio.Queue()          # arm now so emit() works during the swap (see Notifier.run)
        app.state.notifier = n          # publish the new notifier before tearing down the old task
        old_q = getattr(old, "_q", None) if old is not None else None
        if old_q is not None:
            try:
                while True:
                    n._q.put_nowait(old_q.get_nowait())
            except asyncio.QueueEmpty:
                pass
            except Exception:            # never let a carry-over hiccup block the swap
                _log.debug("notifier queue carry-over skipped", exc_info=True)
        task = getattr(app.state, "_notifier_task", None)
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:            # a drain that died for another reason must not block the swap
                _log.debug("old notifier task ended with error", exc_info=True)
        app.state._notifier_task = (
            asyncio.create_task(n.run()) if n.enabled else None)
        _log.info("notifier reloaded (enabled=%s)", n.enabled)

    def _emit_notify(event: str, payload: dict) -> None:
        """Best-effort notifier fan-out — never raises, never blocks the request path."""
        n = getattr(app.state, "notifier", None)
        if n is None:
            return
        try:
            n.emit(event, payload)
        except Exception:
            _log.debug("notifier emit failed", exc_info=True)

    # Presence tunables (ITEM 9): the online/idle window + the per-request write throttle.
    _presence_cfg = config.presence_config()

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

    # Failed-attempt limiter for the PBKDF2 lead-auth path. Keyed on (username,
    # client-IP): an unauthenticated attacker gets a bounded number of guesses per
    # window before we short-circuit BEFORE the expensive PBKDF2 verify (both a
    # brute-force brake and a CPU/DoS brake). In-process, closure-local (per
    # app-instance => test isolation) and lock-guarded for thread safety.
    _LOCKOUT_THRESHOLD = 5      # failures within the window before lockout
    _LOCKOUT_WINDOW = 300.0     # sliding window / lockout duration, seconds
    _LOCKOUT_MAX_KEYS = 4096    # hard cap on tracked keys — bounds memory (see _auth_record_fail)
    _lockout_lock = threading.Lock()
    _lockout_fails: dict[str, list[float]] = {}

    def _client_ip(request: Request | None) -> str:
        if request is None:
            return "-"
        xff = request.headers.get("x-forwarded-for")
        if xff:
            # Trust ONLY the hop our own reverse proxy appended — the RIGHTMOST value — never
            # the client-controlled leftmost one. Otherwise an unauthenticated attacker rotates
            # X-Forwarded-For to mint a fresh lockout key per guess and defeats both the
            # brute-force and PBKDF2-DoS brakes. (nginx appends the real peer via
            # $proxy_add_x_forwarded_for; CP always sits behind that mTLS front door.)
            hops = [p.strip() for p in xff.split(",") if p.strip()]
            if hops:
                return hops[-1]
        return request.client.host if request.client else "-"

    def _lockout_key(username: str, request: Request | None) -> str:
        return f"{username}\x00{_client_ip(request)}"

    def _auth_locked(key: str) -> bool:
        """True when this (username, IP) has hit the failure threshold inside the
        window. Prunes aged-out failures so the lock clears itself after the window."""
        now = time.monotonic()
        with _lockout_lock:
            fails = [t for t in _lockout_fails.get(key, []) if t > now - _LOCKOUT_WINDOW]
            if fails:
                _lockout_fails[key] = fails
            else:
                _lockout_fails.pop(key, None)
            return len(fails) >= _LOCKOUT_THRESHOLD

    def _auth_record_fail(key: str) -> None:
        now = time.monotonic()
        with _lockout_lock:
            fails = [t for t in _lockout_fails.get(key, []) if t > now - _LOCKOUT_WINDOW]
            fails.append(now)
            _lockout_fails[key] = fails
            # Bound memory: if the table has grown large, evict every key whose failures
            # have all aged out of the window. With the IP now taken from the trusted proxy
            # hop the key space is already bounded, so this is belt-and-suspenders.
            if len(_lockout_fails) > _LOCKOUT_MAX_KEYS:
                cutoff = now - _LOCKOUT_WINDOW
                for k in [k for k, v in _lockout_fails.items()
                          if not any(t > cutoff for t in v)]:
                    _lockout_fails.pop(k, None)

    def _auth_record_success(key: str) -> None:
        with _lockout_lock:
            _lockout_fails.pop(key, None)

    # Per-(engagement, operator) ingest lock for the operator-audit chain. That chain is built
    # read-tip -> assign seq -> INSERT (the /v1/audit handler below). Now that the DB is a
    # connection pool and FastAPI runs sync store calls on a threadpool, two concurrent
    # same-(eng,op) pushes could read the same tip, compute the same seq and collide on the
    # audit PK — the race the old process-global DB lock used to mask. Serialize just that
    # section per (eng,op), so distinct operators still ingest concurrently. Single-process
    # (--workers 1) is fully covered; a multi-worker deploy additionally needs a DB advisory
    # lock spanning read-tip+insert (documented in db.add_operator_audit).
    _audit_ingest_locks: dict[tuple, threading.Lock] = {}
    _audit_ingest_registry_lock = threading.Lock()

    def _audit_ingest_lock(engagement_id: str, operator_id: str) -> threading.Lock:
        key = (engagement_id, operator_id)
        with _audit_ingest_registry_lock:
            lk = _audit_ingest_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                _audit_ingest_locks[key] = lk
            return lk

    def _db_ingest_lock(engagement_id: str, operator_id: str):
        """Cross-WORKER companion to _audit_ingest_lock. The in-process lock above only serializes
        threads within one worker; a Postgres store additionally takes a session-level advisory
        lock so the read-tip -> seq -> INSERT section serializes across worker PROCESSES too (the
        multi-worker half of R1). The in-memory store is single-process and needs nothing."""
        adv = getattr(store, "advisory_lock", None)
        return adv(engagement_id, operator_id) if adv is not None else nullcontext()

    def _db_management_lock():
        """Cross-WORKER lock for the SINGLE global management audit chain (M10). The management
        chain's seq is app-assigned (= len(chain)), so with >1 worker two concurrent management
        writes read the same tip, compute the same seq and collide on the audit_chain PK. PgStore
        takes a session advisory lock around read-tip -> seq -> INSERT; MemoryStore is single-
        process and needs nothing. All management appends funnel through _append_management_audit."""
        adv = getattr(store, "management_advisory_lock", None)
        return adv() if adv is not None else nullcontext()

    def _append_management_audit(ts: str, operator_id: str, action: str, payload: dict):
        """The ONE chokepoint for management audit-chain appends, held under the cross-worker
        management lock (M10) so the app-assigned seq is serialized across workers. Returns the
        appended entry. Runs lock-free on MemoryStore (nullcontext)."""
        with _db_management_lock():
            chain = store.audit   # PgStore: one fresh read-tip under the lock; MemoryStore: the list
            return audit.append(chain, ts, operator_id, action, payload)

    def _db_push_lock(engagement_id: str):
        """Per-engagement cross-worker lock for the push aggregates read-modify-write (M12).
        PgStore serializes aggregates_subset -> merge -> write_aggregates for one engagement so
        two concurrent same-fingerprint pushes can't tear a fresher last_seen against older
        data/data_operator; MemoryStore is single-process (nullcontext)."""
        adv = getattr(store, "engagement_push_lock", None)
        return adv(engagement_id) if adv is not None else nullcontext()

    # -- presence write chokepoint (ITEM 9) ---------------------------------
    # Throttle presence DB writes per (operator, engagement) so a busy operator does not write
    # a row on every request — mirrors the lockout limiter (in-process, lock-guarded, closure-
    # local for test isolation). The touch is best-effort and NEVER raises: a presence failure
    # must not fail a push/pull. A key seen for the FIRST time this process is a real join, which
    # (when configured) fires the notifier operator_join event.
    _presence_last: dict[tuple, float] = {}
    _presence_lock = threading.Lock()

    def _mark_seen(operator_id: str, engagement_id: str, activity: str,
                   request: Request | None) -> None:
        if not operator_id:
            return
        key = (operator_id, engagement_id or "")
        now = time.monotonic()
        with _presence_lock:
            last = _presence_last.get(key)
            if last is not None and now - last < _presence_cfg.write_min_secs:
                return
            first = last is None
            _presence_last[key] = now
        try:
            store.touch_presence(operator_id, engagement_id or "", activity,
                                 source_ip=_client_ip(request))
        except Exception:
            _log.exception("presence touch failed for %s in %s", operator_id, engagement_id)
            return
        if first:
            _emit_notify("operator_join",
                         {"operator_id": operator_id, "engagement_id": engagement_id or ""})

    def require_lead(request: Request,
                     creds: HTTPBasicCredentials | None = Depends(_basic)) -> str:
        """HTTP Basic against NAMED lead accounts (not the shared viewer cred). The
        returned username stamps the audit's created_by, so management actions are
        attributable to a person."""
        if creds is not None:
            key = _lockout_key(creds.username, request)
            # Locked out => generic failure WITHOUT running PBKDF2 (brute-force + DoS brake).
            if not _auth_locked(key):
                rec = store.find_lead(creds.username)
                if rec and leads.verify_password(creds.password, rec["password_hash"]):
                    _auth_record_success(key)
                    return creds.username
                _auth_record_fail(key)
        raise HTTPException(status_code=401, detail="lead auth required",
                            headers={"WWW-Authenticate": "Basic"})

    # Short in-process cache of verified LEAD creds so the dashboard's 8s poll does
    # not re-run 600k-iteration PBKDF2 on every request. Keyed on a hash of the
    # presented creds; only SUCCESSFUL verifications are cached (wrong creds never
    # populate it), TTL 60s. Closure-local => per-app-instance (test isolation).
    _lead_cache: dict[str, float] = {}

    def _lead_ok(username: str, password: str, request: Request | None = None) -> bool:
        key = hashlib.sha256(f"{username}\x00{password}".encode()).hexdigest()
        now = time.monotonic()
        if _lead_cache.get(key, 0.0) > now:
            return True
        lkey = _lockout_key(username, request)
        # Short-circuit BEFORE PBKDF2 while locked out (brute-force + DoS brake).
        if _auth_locked(lkey):
            return False
        rec = store.find_lead(username)
        ok = bool(rec and leads.verify_password(password, rec["password_hash"]))
        if ok:
            _lead_cache[key] = now + 60.0
            _auth_record_success(lkey)
        else:
            _auth_record_fail(lkey)
        return ok

    def require_viewer(request: Request,
                       creds: HTTPBasicCredentials | None = Depends(_basic)) -> str:
        # ONE account by default: the LEAD credential gates everything (dashboard + read APIs +
        # admin), so the human logs in exactly ONCE — same realm as require_lead, no re-prompt.
        # An optional separate read-only viewer cred is still honored WHEN configured (tests /
        # legacy). Critically, when no viewer cred is set the read surface requires the lead cred
        # — it is NOT open — so a production deploy on the single lead account has no anon-read hole.
        if viewer.enabled and creds is not None and \
                secrets.compare_digest(creds.username.encode(), viewer.user.encode()) and \
                secrets.compare_digest(creds.password.encode(), viewer.password.encode()):
            return creds.username
        if creds is not None and _lead_ok(creds.username, creds.password, request):
            return creds.username
        raise HTTPException(status_code=401, detail="lead auth required",
                            headers={"WWW-Authenticate": "Basic"})

    def _is_lead(creds: HTTPBasicCredentials | None,
                 request: Request | None = None) -> bool:
        """True only when creds authenticate a NAMED lead — NOT the optional shared read-only
        viewer cred. Short-circuits a match on the viewer cred so probing a lead-only surface
        as the viewer never records a lead-auth failure toward the lockout. Used to gate the
        engagement roster (S8): a plain viewer must not enumerate every engagement id."""
        if creds is None:
            return False
        if viewer.enabled and \
                secrets.compare_digest(creds.username.encode(), viewer.user.encode()) and \
                secrets.compare_digest(creds.password.encode(), viewer.password.encode()):
            return False
        return _lead_ok(creds.username, creds.password, request)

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
        _mark_seen(operator_id, engagement_id, "activity", request)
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

        # Presence: an authenticated, enrolled push marks the operator live (ITEM 9). Best-effort
        # and throttled — never fails the push (the push inlines the trust+enroll gate, so it does
        # not go through the shared _operator helper that marks presence for pull/team reads).
        _mark_seen(operator_id, engagement_id, "push", request)

        raw_findings = body.get("findings") or []
        # L1: a batch must be a bounded list. A non-list is a clean 400 (not a 500 downstream);
        # an absurd count is rejected before the merge so one request can't unbounded-grow the
        # tables or exhaust memory.
        if not isinstance(raw_findings, list):
            return JSONResponse({"error": "findings must be a list"}, 400)
        if len(raw_findings) > _MAX_FINDINGS_PER_PUSH:
            return JSONResponse({"error": "too many findings in one push"}, 413)
        try:
            findings = [
                _finding_from_dict(engagement_id, operator_id, f)
                for f in raw_findings
            ]
        except KeyError as exc:
            return JSONResponse({"error": f"finding missing {exc}"}, 400)
        except ValueError as exc:  # S5: over-length / control-char field
            return JSONResponse({"error": str(exc)}, 400)

        # 3. Idempotency: header key wins; else derive deterministically.
        key = request.headers.get("idempotency-key") or idem.idempotency_key(
            operator_id, engagement_id, findings
        )
        # M9: the replay LEDGER key is NAMESPACED by (operator, engagement). A client-supplied
        # Idempotency-Key is otherwise a GLOBAL ledger address, so an empty-batch replay carrying
        # another party's key returned that party's cached result — a cross-engagement info leak.
        # Namespacing makes a colliding header key resolve to THIS caller's own slot only. The
        # audit payload below keeps the raw client `key` (what the client actually sent).
        # HASH the composed key: the \x00 namespace separators (and any NUL a client slips into
        # the Idempotency-Key header) cannot be stored in a Postgres text column — an unhashed
        # ledger_key raises `DataError: text fields cannot contain NUL` and 500s EVERY push on the
        # PgStore. sha256 preserves the collision-resistant (operator, engagement) namespacing while
        # yielding a NUL-free hex key that is identical across MemoryStore and PgStore.
        ledger_key = hashlib.sha256(
            f"{operator_id}\x00{engagement_id}\x00{key}".encode()
        ).hexdigest()

        # 4. Merge/dedupe across operators (freshest-wins + reported_by union). Computed
        # BEFORE the replay decision so that decision can consult CURRENT state: `merge`
        # is a pure copy-on-write over store.aggregates, so this never applies anything
        # on its own.
        # M12: the read (store.aggregates_subset) → merge → write below is a read-modify-write.
        # The PgStore upsert splits last_seen=GREATEST(...) from data/data_operator=EXCLUDED.*, so
        # two truly concurrent pushes to the same fingerprint could persist one push's fresher
        # last_seen while the other's older data/data_operator overwrites it — a tear a state merge
        # itself never produces. _db_push_lock takes a per-engagement Postgres advisory lock across
        # the whole RMW so same-engagement pushes serialize (across worker PROCESSES too); distinct
        # engagements never wait on each other. MemoryStore is single-process (nullcontext) and the
        # sync RMW can't interleave on its event loop, so it is unchanged.
        # ITEM 8: read is BATCH-SCOPED — only the rows this batch's (engagement_id, fingerprint)
        # keys touch, not the whole table. merge is batch-local (clones `existing`, mutates only
        # agg_key(f)), so a subset restricted to the batch keys is identical input for those keys
        # and every other row is untouched — O(batch) read + O(changed) write, not O(table).
        batch_keys = {(engagement_id, f.fingerprint) for f in findings}
        with _db_push_lock(engagement_id):
            existing = store.aggregates_subset(batch_keys)
            new_map, delta = merge(existing, findings)

            # A seen idempotency key is only a genuine network RETRY when re-merging the
            # batch changes nothing NOW. The key is content+timestamp-derived, so an exact
            # host-edit REVERT (same content and last_seen as an earlier push) collides with
            # that earlier push's key even though the stored aggregate has diverged in
            # between. Short-circuiting on the key alone would strand that intermediate state
            # forever — the bug where an operator-added CVE could never be removed. Gate on
            # delta["changed"]: a true retry yields no change (safe replay); a revert yields a
            # real change and must flow through to apply. Freshest-wins is untouched — a
            # strictly-older revert still no-ops in merge itself and is correctly a replay. The
            # ledger read/write uses the (operator, engagement)-namespaced ledger_key (M9).
            if store.ledger.seen(ledger_key) and not delta.get("changed"):
                stored = store.ledger.result_for(ledger_key) or {}
                return JSONResponse({**stored, "idempotent_replay": True}, 200)

            # ITEM 8: write back ONLY the rows the merge actually changed (O(changed)), not the
            # whole map. delta["changed"] is the authoritative set of new/mutated fingerprints and
            # each maps to a key via the single validated engagement_id (all findings share it).
            store.write_aggregates(
                new_map[(engagement_id, fp)] for fp in delta.get("changed", [])
            )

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
            kind = "finding_withdrawn" if f.withdrawn else "finding"
            store.append_event(ts, f.operator_id, f.engagement_id, kind, {
                "fingerprint": f.fingerprint, "source": f.source,
                "severity": f.severity, "title": f.title, "asset": f.asset,
                "last_seen": f.last_seen, "withdrawn": bool(f.withdrawn),
            })

        # Optional server-push notifications (ITEM 9c) — no-op unless a backend is configured.
        # Fire on genuinely-new findings and on any KEV among the changed set.
        changed_set = set(delta.get("changed", []))
        if delta.get("new"):
            _emit_notify("findings", {"engagement_id": engagement_id,
                                      "operator_id": operator_id, "new": delta["new"]})
        if changed_set and any((f.data or {}).get("kev") and f.fingerprint in changed_set
                               for f in findings):
            _emit_notify("kev", {"engagement_id": engagement_id, "operator_id": operator_id})

        # 6. Tamper-evident audit entry (off-box, hash-chained). M10: appended under the cross-
        # worker management lock so the app-assigned seq can't collide at --workers>1.
        _append_management_audit(ts, operator_id, "push", {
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
                    _append_management_audit(ts, operator_id, "assignment_advance", {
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
        store.ledger.record(ledger_key, result)   # M9: namespaced ledger key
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
        # Anchor the enrolled operator->key binding (H1 trust root): mirror the leaf SPKI
        # off-box (immutable) + cache it in the DB, so the badge re-verify can bind a later
        # tip signature to THIS enrolled key rather than the tamperable signature-row SPKI.
        # Best-effort — a mirror/cache hiccup must never fail an enrollment whose cert is
        # already durable, and it never withholds the leaf.
        try:
            _spki_alg, _spki_b64 = audit_sig.leaf_spki_b64(signed.cert_pem.encode("utf-8"))
            # The signer JUST issued this leaf via step-ca and returned its CA chain, so the
            # off-box anchor carries a cert that provably chains to the pinned step-ca root.
            _record_operator_identity(
                store, operator_id, fingerprint, _spki_alg, _spki_b64,
                leaf_pem=signed.cert_pem, chain_pem=signed.ca_pem)
        except Exception:
            _log.exception("enroll identity-anchor write failed for operator %s "
                           "(fingerprint %s)", operator_id, fingerprint)
        # The cert is durably trusted from here on. A failure of the SECONDARY audit
        # write must NOT un-enroll the operator or withhold the cert — otherwise a
        # retry would mint a second trusted cert under a new fingerprint while the
        # first stays trusted-but-undelivered. Record it best-effort (the enrollment
        # itself is already durable in operator_certs) and still return the leaf.
        try:
            _append_management_audit(now, operator_id, "enroll", {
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
    _LEAD_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

    @app.post("/admin/account")
    async def update_lead_account(request: Request,
                                  lead: str = Depends(require_lead)) -> JSONResponse:
        """Change the authenticated lead's OWN username and/or password. Requires the
        current password (re-verified here, not just the Basic session). At least one of
        new_username / new_password must be supplied. A successful change invalidates the
        current Basic credentials, so the browser re-prompts with the new ones."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        current = body.get("current_password") or ""
        new_username = (body.get("new_username") or "").strip()
        new_password = body.get("new_password") or ""
        if new_username == lead:
            new_username = ""   # typing your own current username is not a rename
        # Re-verify the CURRENT password against this lead before any change.
        rec = store.find_lead(lead)
        if not rec or not leads.verify_password(current, rec["password_hash"]):
            return JSONResponse({"error": "current password is incorrect"}, 403)
        if not new_username and not new_password:
            return JSONResponse({"error": "nothing to change"}, 400)
        if new_username:
            if not _LEAD_USER_RE.match(new_username):
                return JSONResponse(
                    {"error": "username must be 1-64 chars of A-Z a-z 0-9 . _ -"}, 400)
            if new_username != lead and store.find_lead(new_username):
                return JSONResponse({"error": "username already taken"}, 409)
        new_hash = None
        if new_password:
            if len(new_password) < 14:
                return JSONResponse(
                    {"error": "new password must be at least 14 characters"}, 400)
            new_hash = leads.hash_password(new_password)
        ok = store.update_lead(lead, new_username=(new_username or None),
                               new_password_hash=new_hash)
        if not ok:
            return JSONResponse({"error": "update failed (username may be taken)"}, 409)
        # Record the change in the append-only management chain (never the secret itself),
        # and drop the 60s lead-cache so the OLD credentials stop authenticating at once.
        _append_management_audit(_now(), lead, "lead_account_update", {
            "renamed_to": new_username or None, "password_changed": bool(new_hash),
        })
        _lead_cache.clear()
        return JSONResponse({"ok": True, "username": new_username or lead,
                             "renamed": bool(new_username)})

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
        _append_management_audit(_now(), lead, "issue_token", {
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
        _append_management_audit(_now(), lead, "grant_engagement", {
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
        _append_management_audit(_now(), lead, "revoke_operator", {
            "operator_id": operator_id,
        })
        return JSONResponse({"operator_id": operator_id, "revoked": True})

    # -- admin: maintenance (lead runs the retention prune on demand) --------
    @app.post("/admin/maintenance/prune")
    async def prune_idempotency(request: Request,
                                lead: str = Depends(require_lead)) -> JSONResponse:
        """Run the idempotency-ledger prune the daily sweep runs on its own (audit
        R4/S6), on demand. Deletes `idempotency` dedup rows older than `retention_days`
        (default 30) so a long-running server's transient ledger can't grow unbounded —
        and NEVER the hash-chained audit tables, the pull-cursor event_log, or the
        command_log aggregate (see PgStore.prune_expired). Lets a lead reclaim the table
        without waiting for the daily tick or a redeploy."""
        # Body is OPTIONAL: an absent / empty / non-JSON body means "use the default
        # window", so a bare POST just works.
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        raw = body.get("retention_days", _PRUNE_RETENTION_DAYS)
        try:
            retention_days = int(raw)
        except (TypeError, ValueError):
            return JSONResponse({"error": "retention_days must be an integer"}, 400)
        # Reject a non-positive window here (a clean 400) rather than letting
        # prune_expired raise ValueError -> 500: it must never be a prune-everything footgun.
        if retention_days < 1:
            return JSONResponse({"error": "retention_days must be >= 1"}, 400)

        prune = getattr(store, "prune_expired", None)
        if prune is None:
            # MemoryStore (tests/dev) keeps no idempotency ledger to prune — report that
            # honestly rather than pretending 0 rows aged out of a table that isn't there.
            return JSONResponse({"pruned": 0, "supported": False,
                                 "retention_days": retention_days})
        # Sync + pooled DB op — keep it off the event loop exactly like the daily sweep.
        deleted = int(await asyncio.to_thread(prune, retention_days))
        _append_management_audit(_now(), lead, "prune_idempotency", {
            "retention_days": retention_days, "pruned": deleted,
        })
        return JSONResponse({"pruned": deleted, "supported": True,
                             "retention_days": retention_days})

    # -- admin: lead-facing finding withdrawal (gap #2) ---------------------
    @app.post("/admin/findings/{fingerprint}/withdraw")
    async def lead_withdraw_finding(fingerprint: str, request: Request,
                                    lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead hides a finding: a sticky, lead-owned withdrawal an operator re-push can never
        clear (the counterpart to the operator-only mTLS /v1/findings/{fp}/promote). Recorded as
        an appended FACT — event_log + hash-chained audit, never a delete — with a distinct action
        string + named-lead actor so a lead hide can never be laundered in the chain as an
        operator's own retraction. Body {engagement_id, reason?}."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")
        if not isinstance(engagement_id, str) or not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        reason = _bounded_field(body.get("reason"), "reason")
        if store.get_finding(engagement_id, fingerprint) is None:
            return JSONResponse({"error": "finding not found"}, 404)
        updated = store.set_lead_withdrawn(engagement_id, fingerprint, True, by=lead, reason=reason)
        ts = _now()
        store.append_event(ts, lead, engagement_id, "finding_withdrawn", {
            "fingerprint": fingerprint, "lead_withdrawn": True, "reason": reason,
        })
        _append_management_audit(ts, lead, "lead_withdraw_finding", {
            "engagement_id": engagement_id, "fingerprint": fingerprint, "reason": reason,
        })
        return JSONResponse(_agg_to_dict(updated))

    @app.post("/admin/findings/{fingerprint}/restore")
    async def lead_restore_finding(fingerprint: str, request: Request,
                                   lead: str = Depends(require_lead)) -> JSONResponse:
        """Undo a lead withdrawal. Clears the sticky lead flag; `withdrawn` re-derives from the
        operator sets, so a finding operators still assert reappears while one they had all
        retracted stays hidden. Body {engagement_id}."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")
        if not isinstance(engagement_id, str) or not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        if store.get_finding(engagement_id, fingerprint) is None:
            return JSONResponse({"error": "finding not found"}, 404)
        updated = store.set_lead_withdrawn(engagement_id, fingerprint, False, by=lead, reason="")
        ts = _now()
        store.append_event(ts, lead, engagement_id, "finding", {
            "fingerprint": fingerprint, "lead_withdrawn": False,
        })
        _append_management_audit(ts, lead, "lead_restore_finding", {
            "engagement_id": engagement_id, "fingerprint": fingerprint,
        })
        return JSONResponse(_agg_to_dict(updated))

    # -- admin: engagement archive (gap #2: the deleted-HC-engagement case) --
    @app.post("/admin/engagements/{engagement_id}/archive")
    async def lead_archive_engagement(engagement_id: str,
                                      lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead archives a whole engagement — e.g. one deleted on HC that would otherwise persist
        on the CP forever. Hides its card + findings + assets from the active picker/metrics;
        nothing is deleted, and it stays reachable via a 'show archived' view (?include_archived).
        Recorded as an appended FACT (event_log + hash-chained audit), never a delete."""
        store.archive_engagement(engagement_id, True, by=lead)
        ts = _now()
        store.append_event(ts, lead, engagement_id, "engagement_archived", {"archived": True})
        _append_management_audit(ts, lead, "lead_archive_engagement",
                     {"engagement_id": engagement_id})
        return JSONResponse({"engagement_id": engagement_id, "archived": True})

    @app.post("/admin/engagements/{engagement_id}/unarchive")
    async def lead_unarchive_engagement(engagement_id: str,
                                        lead: str = Depends(require_lead)) -> JSONResponse:
        """Undo an archive — the engagement returns to the active roster."""
        store.archive_engagement(engagement_id, False, by=lead)
        ts = _now()
        store.append_event(ts, lead, engagement_id, "engagement_unarchived", {"archived": False})
        _append_management_audit(ts, lead, "lead_unarchive_engagement",
                     {"engagement_id": engagement_id})
        return JSONResponse({"engagement_id": engagement_id, "archived": False})

    # -- admin: engagement sync policy (LEAD WINS) --------------------------
    @app.post("/admin/engagements/{engagement_id}/sync-policy")
    async def lead_set_sync_policy(engagement_id: str, request: Request,
                                   lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead sets the authoritative per-engagement sync mode ('auto'|'manual') that applies to
        every enrolled operator (engagement-wide, operator_id=''). LEAD WINS: this overrides an
        operator's local auto_sync default; the operator keeps a hard local kill-switch
        (command_post.enabled=false / env). Body {"mode": "auto"|"manual"}. Recorded as an
        appended management-audit FACT + notifier fan-out, exactly like POST /admin/assignments."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        mode = body.get("mode")
        if mode not in _SYNC_MODES:
            return JSONResponse(
                {"error": f"mode must be one of {sorted(_SYNC_MODES)}"}, 400)
        policy = store.set_engagement_sync_policy(engagement_id, mode, set_by=lead)
        _append_management_audit(_now(), lead, "set_sync_policy", {
            "engagement_id": engagement_id, "mode": mode,
        })
        _emit_notify("sync_policy", {"engagement_id": engagement_id, "mode": mode,
                                     "set_by": lead})
        return JSONResponse(policy)

    @app.get("/admin/engagements/{engagement_id}/sync-policy")
    async def lead_get_sync_policy(engagement_id: str,
                                   lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead reads the engagement-wide sync policy for the dashboard control. Defaults to
        'auto' (unset) so a never-configured engagement renders a sane current value."""
        policy = store.get_engagement_sync_policy(engagement_id)
        if policy is None:
            return JSONResponse({"engagement_id": engagement_id, "mode": "auto",
                                 "set_by": "", "updated_at": None})
        return JSONResponse(policy)

    # -- admin: notifier settings (lead configures server-push alerts LIVE) ----------
    # The lead configures the notifier (webhook/Slack/SMTP + event set) from the dashboard; the
    # config persists in cp_settings and hot-reloads with NO container restart (unlike encryption/
    # mirror, which are boot-wired). The read API NEVER echoes the SMTP password back — it exposes
    # only a `smtp_password_set` boolean.
    def _notifier_public(cfg, row) -> dict:
        return {
            "enabled": cfg.enabled,
            "webhook_url": cfg.webhook_url,
            "slack_url": cfg.slack_url,
            "smtp_host": cfg.smtp_host,
            "smtp_port": cfg.smtp_port,
            "smtp_user": cfg.smtp_user,
            "smtp_from": cfg.smtp_from,
            "smtp_to": cfg.smtp_to,
            "smtp_password_set": bool(cfg.smtp_password),
            "events": sorted(cfg.events),
            # Offer the default choices PLUS any event already subscribed (e.g. a custom event set
            # via COMMAND_POST_NOTIFY_EVENTS) so a save never silently drops an extra subscription.
            "event_choices": sorted(set(config.notify_event_choices()) | set(cfg.events)),
            "source": "stored" if row else "env",
            "set_by": (row or {}).get("set_by", ""),
            "updated_at": (row or {}).get("updated_at"),
        }

    def _merge_notifier(existing: dict, body: dict) -> dict:
        """Build the new stored value from the existing one + the PUT body. Non-secret fields are
        overwritten when present in the body; the SMTP password is KEPT unless the body sends a new
        non-empty one (so a blank field in the UI never wipes it) or `smtp_password_clear: true`."""
        out: dict = {}
        for k in ("webhook_url", "slack_url", "smtp_host", "smtp_port",
                  "smtp_user", "smtp_from", "smtp_to", "events"):
            if k in body:
                out[k] = body[k]
            elif k in existing:
                out[k] = existing[k]
        pw = existing.get("smtp_password", "")
        if body.get("smtp_password"):
            pw = body["smtp_password"]
        if body.get("smtp_password_clear"):
            pw = ""
        out["smtp_password"] = pw
        return out

    @app.get("/v1/settings/notifier")
    async def get_notifier_settings(lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead reads the effective notifier config for the dashboard form (password masked)."""
        row = store.get_setting("notifier")
        return JSONResponse(_notifier_public(app.state.notifier._cfg, row))

    @app.put("/v1/settings/notifier")
    async def put_notifier_settings(request: Request,
                                    lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead saves the notifier config. Persists to cp_settings, hot-reloads the running
        notifier (no restart), and audits the change. Body is a partial: omitted fields keep their
        stored value; a blank smtp_password keeps the existing one (send smtp_password_clear:true
        to wipe). Rejects a non-http(s) webhook/Slack URL (SSRF hardening)."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        for k in ("webhook_url", "slack_url"):
            v = str(body.get(k, "") or "").strip()
            if v:
                scheme = urlsplit(v).scheme.lower()
                if scheme not in ("http", "https"):
                    return JSONResponse(
                        {"error": f"{k} must be an http(s) URL"}, 400)
        # Serialize the read-modify-write under the cross-worker management lock (M10): the merge
        # reads the existing row (to preserve the SMTP password) and writes it back, so two
        # concurrent saves under >1 worker could otherwise lose an update. MemoryStore is
        # single-process (nullcontext), so tests are unaffected.
        with _db_management_lock():
            existing_row = store.get_setting("notifier")
            existing_val = existing_row["value"] if existing_row and isinstance(
                existing_row.get("value"), dict) else {}
            new_val = _merge_notifier(existing_val, body)
            cfg = config.notifier_config_from_dict(new_val)
            # Re-canonicalize what we persist so the store holds the same shape the config resolves
            # to (trimmed strings, coerced port, cleaned event set) rather than raw body echoes.
            canonical = {
                "webhook_url": cfg.webhook_url, "slack_url": cfg.slack_url,
                "smtp_host": cfg.smtp_host, "smtp_port": cfg.smtp_port,
                "smtp_user": cfg.smtp_user, "smtp_password": cfg.smtp_password,
                "smtp_from": cfg.smtp_from, "smtp_to": cfg.smtp_to,
                "events": sorted(cfg.events),
            }
            row = store.set_setting("notifier", canonical, set_by=lead)
        await _apply_notifier(cfg)
        _append_management_audit(_now(), lead, "set_notifier_settings", {
            "enabled": cfg.enabled, "events": sorted(cfg.events),
            "backends": [b for b, on in (("webhook", bool(cfg.webhook_url)),
                                         ("slack", bool(cfg.slack_url)),
                                         ("email", bool(cfg.smtp_host and cfg.smtp_to))) if on],
        })
        return JSONResponse(_notifier_public(app.state.notifier._cfg, row))

    @app.post("/v1/settings/notifier/test")
    async def test_notifier_settings(request: Request,
                                     lead: str = Depends(require_lead)) -> JSONResponse:
        """Send a test alert to every configured backend and report per-backend success. When the
        body carries form values, tests THOSE (merged over the stored config so a blank password
        reuses the saved one) — so a lead can verify edits before saving; otherwise tests the
        running config. 400 when nothing is configured to test."""
        try:
            body = await request.json()
        except Exception:
            body = None
        if isinstance(body, dict) and body:
            existing_row = store.get_setting("notifier")
            existing_val = existing_row["value"] if existing_row and isinstance(
                existing_row.get("value"), dict) else {}
            n = Notifier(config.notifier_config_from_dict(_merge_notifier(existing_val, body)))
        else:
            n = app.state.notifier
        if not n.enabled:
            return JSONResponse({"ok": False, "error": "notifier not configured"}, 400)
        results = await run_in_threadpool(n.probe)
        ok = bool(results) and all(r["ok"] for r in results)
        _append_management_audit(_now(), lead, "test_notifier", {"ok": ok})
        return JSONResponse({"ok": ok, "results": results})

    @app.delete("/v1/settings/notifier")
    async def delete_notifier_settings(lead: str = Depends(require_lead)) -> JSONResponse:
        """Reset the notifier to its env default: remove the stored cp_settings row and hot-reload
        from COMMAND_POST_NOTIFY_* (which is 'off' on a stock box). This is the ONLY way back to
        env once the UI has written a row — without it a stored row would shadow env forever."""
        with _db_management_lock():
            store.delete_setting("notifier")
        await _apply_notifier(config.notifier_config())
        _append_management_audit(_now(), lead, "reset_notifier_settings", {
            "enabled": app.state.notifier.enabled})
        return JSONResponse(_notifier_public(app.state.notifier._cfg, None))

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
        priority = body.get("priority") or "normal"
        if not certs.valid_operator_id(operator_id):
            return JSONResponse({"error": "valid operator_id required"}, 400)
        if not isinstance(engagement_id, str) or not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        if target_type not in _TARGET_TYPES:
            return JSONResponse(
                {"error": f"target_type must be one of {sorted(_TARGET_TYPES)}"}, 400)
        if not isinstance(target_value, str) or not target_value.strip():
            return JSONResponse({"error": "target_value required"}, 400)
        if priority not in _PRIORITIES:
            return JSONResponse(
                {"error": f"priority must be one of {sorted(_PRIORITIES)}"}, 400)
        # A revoked operator must never receive new work. Revoke can leave an orphaned
        # engagement grant behind (so is_enrolled may still be true), so gate on operator
        # STATUS as well as enrollment — otherwise a lead can assign into a dead identity
        # whose cert is tombstoned and whose every push/promote would 403.
        _op = next((o for o in store.list_operators() if o.get("id") == operator_id), None)
        if _op is not None and _op.get("status") == "revoked":
            return JSONResponse(
                {"error": f"{operator_id} is revoked; re-enroll the operator before assigning"},
                409)
        # The operator must be enrolled in the engagement, or the work is
        # un-completable (their push/promote for it would 403). Make the lead grant
        # it first rather than assign into a dead engagement.
        if not store.is_enrolled(operator_id, engagement_id):
            return JSONResponse(
                {"error": f"{operator_id} is not enrolled in {engagement_id}; "
                          "grant the engagement first"}, 409)
        a = store.create_assignment(engagement_id, operator_id, target_type,
                                    target_value.strip(), str(note)[:2000],
                                    assigned_by=lead, priority=priority)
        _append_management_audit(_now(), lead, "assign", {
            "operator_id": operator_id, "engagement_id": engagement_id,
            "target_type": target_type, "target_value": target_value.strip(),
            "priority": priority,
        })
        _emit_notify("assignment", {"kind": "assign", "id": a.get("id"),
                                    "operator_id": operator_id, "engagement_id": engagement_id,
                                    "priority": priority})
        return JSONResponse(a, 201)

    @app.post("/admin/assignments/{assignment_id}/reassign")
    async def reassign_assignment_admin(assignment_id: str, request: Request,
                                        lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead moves an assignment to a DIFFERENT operator. Runs the SAME target guards create
        does — valid id, operator not revoked, enrolled in the engagement — then records
        reassigned_from and resets the item to 'assigned'."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        new_op = body.get("operator_id")
        if not certs.valid_operator_id(new_op):
            return JSONResponse({"error": "valid operator_id required"}, 400)
        try:
            aid = int(assignment_id)
        except (TypeError, ValueError):
            return JSONResponse({"error": "assignment id must be an integer"}, 400)
        existing = next((a for a in store.list_assignments() if a["id"] == aid), None)
        if existing is None:
            return JSONResponse({"error": "assignment not found"}, 404)
        engagement_id = existing["engagement_id"]
        _op = next((o for o in store.list_operators() if o.get("id") == new_op), None)
        if _op is not None and _op.get("status") == "revoked":
            return JSONResponse(
                {"error": f"{new_op} is revoked; re-enroll the operator before assigning"}, 409)
        if not store.is_enrolled(new_op, engagement_id):
            return JSONResponse(
                {"error": f"{new_op} is not enrolled in {engagement_id}; "
                          "grant the engagement first"}, 409)
        updated = store.reassign_assignment(aid, new_op, by=lead)
        if updated is None:
            return JSONResponse({"error": "assignment not found"}, 404)
        _append_management_audit(_now(), lead, "reassign", {
            "id": aid, "from": existing["operator_id"], "to": new_op,
            "engagement_id": engagement_id,
        })
        _emit_notify("assignment", {"kind": "reassign", "id": aid,
                                    "from": existing["operator_id"], "to": new_op,
                                    "engagement_id": engagement_id})
        return JSONResponse(updated)

    @app.patch("/admin/assignments/{assignment_id}")
    async def edit_assignment_admin(assignment_id: str, request: Request,
                                    lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead partial edit of an assignment: set {priority?, note?, status?}. The lead may set
        ANY status (including reopening a declined item to 'assigned')."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        try:
            aid = int(assignment_id)
        except (TypeError, ValueError):
            return JSONResponse({"error": "assignment id must be an integer"}, 400)
        priority = body.get("priority")
        note = body.get("note")
        status = body.get("status")
        if priority is not None and priority not in _PRIORITIES:
            return JSONResponse(
                {"error": f"priority must be one of {sorted(_PRIORITIES)}"}, 400)
        if status is not None and status not in _ASSIGN_STATUSES:
            return JSONResponse(
                {"error": f"status must be one of {sorted(_ASSIGN_STATUSES)}"}, 400)
        if note is not None:
            note = str(note)[:2000]
        if priority is None and note is None and status is None:
            return JSONResponse({"error": "nothing to update"}, 400)
        updated = store.update_assignment_admin(aid, priority=priority, note=note,
                                                status=status, by=lead)
        if updated is None:
            return JSONResponse({"error": "assignment not found"}, 404)
        _append_management_audit(_now(), lead, "assignment_edit", {
            "id": aid, "priority": priority, "status": status,
        })
        return JSONResponse(updated)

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
        # Command log is per-engagement, so attribute (and synthesize command-only cards) only when
        # an engagement is selected; the all-engagements grid stays finding-only.
        commands = store.commands_for(engagement_id) if engagement_id else None
        return JSONResponse({"assets": assets_mod.asset_grid(findings, assignments, commands)})

    @app.get("/admin/assets/detail")
    async def asset_detail_view(asset: str, engagement_id: str | None = None,
                                lead: str = Depends(require_lead)) -> JSONResponse:
        """Everything the CP holds about ONE asset — its summary plus every finding on it
        with the pushed enrichment (endpoint, description, remediation, evidence, CVSS…):
        the CP-side equivalent of the HC Active host panel. 404 if the asset is unknown."""
        findings = [_agg_to_dict(a)
                    for a in store.list_findings(engagement_id=engagement_id)]
        assignments = store.list_assignments(engagement_id=engagement_id)
        # Output only here (one asset, on open), never in the grid or the 8s metrics poll.
        commands = store.commands_for(engagement_id, with_output=True) if engagement_id else None
        detail = assets_mod.asset_detail(findings, asset, assignments, commands)
        if detail is None:
            return JSONResponse({"error": "no findings or commands for that asset"}, 404)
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
        _mark_seen(operator_id, "", "activity", request)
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

    @app.get("/v1/team-findings")
    async def team_findings(request: Request,
                            engagement_id: str | None = None,
                            limit: int = 2000) -> JSONResponse:
        """Read-only cross-operator findings for an engagement the caller is enrolled in:
        the merged aggregate rows (reported_by attribution, withdrawal reasons, enrichment
        `data`) so a teammate's Hannibal can SEE what other operators found on the shared
        engagement. Enrollment-gated exactly like /v1/assignments/team and /v1/pull (the shared
        _operator ladder: trusted cert -> operator id -> is_enrolled), so it is visible only for
        engagements the caller is in, and it is read-only.

        Deliberately NOT /v1/findings/team: /v1/findings/{fingerprint} is a catch-all that would
        capture 'team' as a fingerprint. This is the mTLS operator peer of the browser-facing
        GET /v1/findings (require_viewer Basic), which stays unchanged.

        include_withdrawn=True (unlike /v1/findings, which hides them): a teammate finding the CP
        has withdrawn is carried WITH its withdrawn flag/reason so the puller can reconcile the
        retraction locally instead of resurrecting stale intel. The result is clamped to a server
        limit so a pathological engagement cannot return an unbounded body."""
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        try:
            lim = max(1, min(int(limit), 5000))
        except (TypeError, ValueError):
            lim = 2000
        rows = store.list_findings(engagement_id=engagement_id,
                                   include_withdrawn=True)[:lim]
        return JSONResponse({"engagement_id": engagement_id,
                             "findings": [_agg_to_dict(a) for a in rows],
                             "count": len(rows)})

    @app.get("/v1/sync-policy")
    async def sync_policy(request: Request,
                          engagement_id: str | None = None) -> JSONResponse:
        """The effective sync mode ('auto'|'manual') for an engagement the caller is enrolled in
        (LEAD WINS). Enrollment-gated exactly like /v1/team-findings (the shared _operator ladder:
        trusted cert -> operator id -> is_enrolled); the operator_id is resolved from the CERT, never
        a query/body param. Defaults to 'auto' (set_by='', updated_at=null) when the lead has set no
        policy, so an unset engagement behaves like today's local default until the lead overrides."""
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        policy = store.get_engagement_sync_policy(engagement_id, operator_id=operator_id)
        if policy is None:
            return JSONResponse({"engagement_id": engagement_id, "mode": "auto",
                                 "set_by": "", "updated_at": None})
        return JSONResponse({"engagement_id": engagement_id, "mode": policy["mode"],
                             "set_by": policy["set_by"], "updated_at": policy["updated_at"]})

    @app.patch("/v1/assignments/{assignment_id}")
    async def update_my_assignment(assignment_id: str, request: Request) -> JSONResponse:
        """Advance or DECLINE an assignment's status. Status-only (plus an optional decline
        `reason`), and only on the caller's OWN assignments (the store scopes to operator_id).
        An operator can never move an item back to 'assigned' (lead reassign/edit does that)."""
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
        reason = (body.get("reason") if isinstance(body, dict) else "") or ""
        try:
            aid = int(assignment_id)
        except (TypeError, ValueError):
            return JSONResponse({"error": "assignment id must be an integer"}, 400)
        updated = store.update_assignment_status(aid, operator_id, status,
                                                 reason=str(reason)[:2000])
        if updated is None:
            return JSONResponse({"error": "assignment not found"}, 404)
        if status == "declined":
            _emit_notify("assignment", {"kind": "decline", "id": aid,
                                        "operator_id": operator_id,
                                        "engagement_id": updated.get("engagement_id", "")})
        return JSONResponse(updated)

    # -- presence (ITEM 9): heartbeat + read surfaces -----------------------
    @app.post("/v1/beacon")
    async def beacon(request: Request) -> JSONResponse:
        """Lightweight liveness ping so an HC that is open but not pushing stays online. mTLS
        (trusted cert -> operator id); an optional body {engagement_id} scopes the mark to one
        engagement (enrollment-gated) — without it, a global heartbeat. last_seen is server-
        stamped, never taken from the body."""
        operator_id, err = _cert_operator(request)
        if err is not None:
            return err
        try:
            body = await request.json()
        except Exception:
            body = {}
        engagement_id = body.get("engagement_id") if isinstance(body, dict) else None
        if engagement_id:
            if not store.is_enrolled(operator_id, engagement_id):
                return JSONResponse(
                    {"error": f"{operator_id} not enrolled in {engagement_id}"}, 403)
            _mark_seen(operator_id, engagement_id, "beacon", request)
        else:
            _mark_seen(operator_id, "", "beacon", request)
        return JSONResponse({"ok": True, "server_time": _now()})

    @app.get("/v1/presence")
    async def presence_view(request: Request,
                            engagement_id: str | None = None) -> JSONResponse:
        """Live per-operator presence for an engagement the caller is enrolled in (online/idle/
        stale + last_seen). Enrollment-gated exactly like /v1/assignments/team (the shared
        _operator ladder)."""
        operator_id, err = _operator(request, engagement_id)
        if err is not None:
            return err
        ops = presence_mod.annotate(store.list_presence(engagement_id), _now(),
                                    _presence_cfg.online_secs, _presence_cfg.idle_secs)
        # A peer operator sees teammates' liveness (state/last_seen) but NOT their egress IP;
        # source_ip stays on the lead-only /admin/presence roster.
        for o in ops:
            o.pop("source_ip", None)
        return JSONResponse({"engagement_id": engagement_id, "operators": ops})

    @app.get("/admin/presence")
    async def admin_presence(engagement_id: str | None = None,
                             lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead presence roster: every enrolled operator with a live state, so even a never-seen
        operator surfaces as 'never' (roster-joined) rather than vanishing."""
        ops = presence_mod.roster_presence(
            store.list_operators(), store.list_presence(engagement_id), _now(),
            _presence_cfg.online_secs, _presence_cfg.idle_secs)
        return JSONResponse({"operators": ops})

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
        if bool(promoted) and getattr(target, "withdrawn", False):
            return JSONResponse({"error": "cannot promote a withdrawn finding"}, 409)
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
        try:
            command_entries = list(body.get("commands") or [])
        except TypeError:
            return JSONResponse({"error": "commands must be a list"}, 400)
        for c in command_entries:
            # Stored verbatim: `command`/`target` are the recorded command line (routinely
            # large, may carry control bytes) and feed compute_fingerprint. Rejecting/altering
            # them would wedge or de-sync a full-log resync — the dashboard escapes them, and
            # bulk growth is handled by retention (R4), not a per-field cap.
            ts = c.get("ts") or _now()
            agent = c.get("agent_name") or ""
            cmd = c.get("command") or ""
            tgt = c.get("target") or ""
            ec = c.get("exit_code")
            # Resolution the operator's box captured at run time: the host the command named, the IP
            # it resolved to, and the website URL (when the target carried a scheme). Metadata only —
            # NOT part of the fingerprint, so re-resolution never de-dups differently or de-syncs a
            # full-log resync. Optional on the wire (an older client omits them).
            tgt_host = c.get("target_host") or ""
            tgt_ip = c.get("target_ip") or ""
            tgt_url = c.get("target_url") or ""
            # Command OUTPUT for the asset card: str()-coerced and re-capped here whatever the
            # client sent (the wire cap is the client's; this one is ours). output_full_len is the
            # untruncated length the client saw; a missing/bogus value falls back to what arrived.
            # Metadata only, like the resolution fields — NOT part of the fingerprint.
            raw_out = c.get("output")
            out = "" if raw_out is None else str(raw_out)
            full_len = c.get("output_full_len")
            if isinstance(full_len, bool) or not isinstance(full_len, int) or full_len < len(out):
                full_len = len(out)
            full_len = min(full_len, 2**31 - 1)   # fits the INTEGER column; a bogus huge value
            #                                       must not fail (and wedge) the whole push
            # Deduped per command so two operators syncing the same audit log collapse.
            fp = compute_fingerprint(engagement_id, "command", ts, agent, cmd, tgt)
            rows.append({
                "engagement_id": engagement_id, "fingerprint": fp, "ts": ts,
                "agent_name": agent, "command": cmd, "target": tgt,
                "target_host": tgt_host, "target_ip": tgt_ip, "target_url": tgt_url, "exit_code": ec,
                "output": out[:_AUDIT_OUTPUT_DISPLAY_CAP], "output_full_len": full_len,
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

        raw_entries = body.get("entries") or []
        # L1: a bounded list only. A non-list is a clean 400; an absurd count is rejected before
        # the chained ingest so one request can't unbounded-grow operator_audit or exhaust memory.
        if not isinstance(raw_entries, list):
            return JSONResponse({"error": "entries must be a list"}, 400)
        if len(raw_entries) > _MAX_AUDIT_ENTRIES:
            return JSONResponse({"error": "too many audit entries in one request"}, 413)

        # NOTE (S5): audit entries are hash-chained AND covered by the optional Phase-2 tip
        # signature, so they are stored VERBATIM here — bounding/altering a field would break
        # chain- or signature-verification, and rejecting a batch would permanently wedge this
        # operator's full-log resync. Field bounding is applied only to non-chained DISPLAY
        # fields (findings, engagement metadata). The dashboard escapes what it renders.

        # Phase-2 (optional) batch-tip signature. VERIFY-AFTER-TRUST: only now that the
        # _operator trust+RBAC gate has passed. An ABSENT tip_sig ingests unsigned (D3,
        # rollout compat); a PRESENT-but-invalid one is a hard 4xx and NOTHING is stored
        # (D2) — a silent signature strip is the attack, so we never fall back to unsigned
        # on a bad signature. The verifying key is the mTLS-presented leaf only (D1).
        tip_sig = body.get("tip_sig")
        signed_record: dict | None = None
        if tip_sig is not None:
            _subject, fingerprint = _client_identity(request)
            leaf_pem = mtls.client_leaf_pem(request)
            signed_record, sig_err = _validate_tip_sig(
                tip_sig, leaf_pem, fingerprint or "", engagement_id, operator_id,
                raw_entries)
            if sig_err is not None:
                return JSONResponse({"error": sig_err}, 400)

        # Build onto the operator's current chain tip; guard dedup within the batch too.
        # Rows are normalized via operator_audit.normalize_row — the SAME normalization
        # compute_tip used above — so the stored chain tip is bit-for-bit the signed tip
        # (the badge can later re-verify the persisted signature against the stored chain).
        # Hold the per-(eng,op) ingest lock across read-tip -> assign seq -> INSERT so two
        # concurrent pushes for the same operator can't compute the same seq and collide. The
        # in-process lock covers threads in this worker; _db_ingest_lock adds a Postgres advisory
        # lock so the guarantee also holds across worker PROCESSES (multi-worker; R1). That whole
        # section is synchronous and, under the advisory lock, may BLOCK on another worker; run it
        # in the threadpool so a contended lock never parks THIS worker's event loop (F2). The
        # locks serialize it identically whether it runs on the loop or in a worker thread.
        def _ingest_locked() -> int:
            with _audit_ingest_lock(engagement_id, operator_id), \
                    _db_ingest_lock(engagement_id, operator_id):
                chain = store.operator_audit_chain(engagement_id, operator_id)
                seen = store.operator_audit_fingerprints(engagement_id, operator_id)
                new_rows: list[dict] = []
                for e in raw_entries:
                    if not isinstance(e, dict):
                        continue
                    row = operator_audit_mod.normalize_row(e)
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
                return store.add_operator_audit(new_rows)

        accepted = await run_in_threadpool(_ingest_locked)

        # Persist + mirror the verified signature AFTER the entries are stored (D4/D5).
        # Both are bound to the tip the signature covered; the mirror publish is best-
        # effort and never fails the push.
        signed = False
        if signed_record is not None:
            store.save_tip_signature(
                signed_record["engagement_id"], signed_record["operator_id"],
                signed_record["seq"], signed_record["entry_hash"],
                signed_record["alg"], signed_record["sig_b64"],
                signed_record["signer_spki_b64"])
            _mirror_enqueue_signature(store, signed_record)
            # Anchor this leaf's key as a trusted IDENTITY (defence-in-depth alongside
            # enroll): the leaf just passed the mTLS fingerprint-trust gate, so binding
            # fingerprint -> SPKI off-box + in the DB cache is sound, and it lets the badge
            # re-verify against a trusted key even in deployments enrolled out-of-band.
            _record_operator_identity(
                store, signed_record["operator_id"], signed_record["fingerprint"],
                signed_record["alg"], signed_record["signer_spki_b64"],
                leaf_pem=signed_record.get("leaf_pem", ""))
            signed = True
        return JSONResponse(
            {"engagement_id": engagement_id, "accepted": accepted, "signed": signed}, 200)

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
        # G2 whole-operator deletion: reconciliation is DB-driven (groups come from the DB
        # rows), so an operator whose per-operator rows were deleted DOWN TO ZERO vanishes
        # from `groups` and would never be checked — its orphaned mirror chain goes unseen
        # (deleting to 1 row IS caught by the per-chain reconcile; deleting ALL is not).
        # Union in every operator the mirror still holds a chain for; a mirror-only
        # operator reconciles against an empty DB -> TAMPERED.
        mirror_ops: set[str] = set()
        if mirror is not None:
            try:
                mirror_ops = mirror.mirror_operator_ids(engagement_id)
            except Exception:
                mirror_ops = set()
        operators = []
        for op in sorted(set(groups) | mirror_ops):
            grp = sorted(groups.get(op, []), key=lambda r: r["seq"])
            # `state` layers off-box reconciliation onto `verified` (kept for back-compat):
            # VERIFIED / TAMPERED / LOCAL_ONLY, or None when no mirror is configured (the
            # dashboard then falls back to the 2-state verified rendering).
            if grp:
                verified = operator_audit_mod.verify_operator_chain(grp)
                state = None
                if mirror is not None:
                    try:
                        state = mirror.operator_state(engagement_id, op, grp, verified)
                    except Exception:
                        state = "LOCAL_ONLY"
                # Phase-2 SIGNED dimension (independent of the off-box VERIFIED/TAMPERED/
                # LOCAL_ONLY axis): signed / unsigned / degraded / invalid, with anti-
                # downgrade. Never 500 the badge on a crypto hiccup -> fall back to unsigned.
                try:
                    signed_state, signed_seq = _operator_signed_state(
                        store, mirror, engagement_id, op, grp)
                except Exception:
                    signed_state, signed_seq = "unsigned", None
            else:
                # In the mirror but gone from the DB: no rows to crypto-verify, and the
                # mirror holds seqs the DB lacks -> TAMPERED, surfaced with count 0.
                verified = None
                signed_state, signed_seq = None, None
                try:
                    state = mirror.reconcile_operator(engagement_id, op, []).state
                except Exception:
                    state = "LOCAL_ONLY"
            operators.append({
                "operator": op,
                "count": len(grp),
                "verified": verified,
                "state": state,
                "signed": signed_state,
                "signed_seq": signed_seq,
                # `output` is part of the full tamper-evident record and the dashboard now
                # renders it (collapsed, per operator request). It can be large (full tool
                # stdout), so cap the DISPLAY copy to keep this list response bounded; the
                # untruncated output stays in the store and under the hash chain.
                "entries": [{
                    "seq": r["seq"], "ts": r.get("ts") or "",
                    "event_type": r.get("event_type") or "",
                    "agent_name": r.get("agent_name") or "",
                    "command": r.get("command") or "",
                    "target": r.get("target") or "",
                    "source_ip": r.get("source_ip") or "",
                    # str()-coerce: `output` is stored verbatim from the operator-pushed entry
                    # (normalize_row does not coerce), so a non-string output must not crash the
                    # slice/len — else that append-only, immutable row would 500 the whole view.
                    "output": str(r.get("output") or "")[:_AUDIT_OUTPUT_DISPLAY_CAP],
                    "output_full_len": len(str(r.get("output") or "")),
                    "exit_code": r.get("exit_code"),
                    "entry_hash": r.get("entry_hash") or "",
                } for r in grp],
            })
        return JSONResponse({"engagement_id": engagement_id, "operators": operators})

    # -- Engagement metadata (HC -> CP; operator write: mTLS + RBAC) --------
    @app.post("/v1/meta")
    async def push_meta(request: Request) -> JSONResponse:
        """Upsert one engagement's friendly metadata (name / type / phase) so the CP picker
        renders a name + type badge + phase badge instead of a bare id. Identity is the
        client cert (never the body); same trust + RBAC gate as /v1/push. HC owns the data
        and re-pushes it on every sync, so this is an idempotent overwrite."""
        # 1. Transport identity -> app-layer trust decision (core.certs).
        subject, fingerprint = _client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return JSONResponse({"error": "untrusted client certificate"}, 403)

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, 400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, 400)
        engagement_id = body.get("engagement_id")

        # Identity is bound to the client certificate — NEVER taken from the body. A body
        # operator_id that disagrees with the cert is a spoofing attempt.
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403)
        claimed = body.get("operator_id")
        if claimed is not None and claimed != operator_id:
            return JSONResponse(
                {"error": "operator_id in body does not match client certificate"}, 403)
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)

        # 2. Engagement-scoped RBAC — an operator may only stamp metadata for an engagement
        # they are enrolled in.
        if not store.is_enrolled(operator_id, engagement_id):
            return JSONResponse(
                {"error": f"{operator_id} not enrolled in {engagement_id}"}, 403)

        # Missing/empty fields default to '' (the picker omits any badge whose field is empty).
        # S5: sanitize+bound each operator-pushed metadata field (rendered on the picker cards).
        _name = _bounded_field(body.get("engagement_name"), "engagement_name")
        _etype = _bounded_field(body.get("engagement_type"), "engagement_type")
        _phase = _bounded_field(body.get("engagement_phase"), "engagement_phase")
        store.upsert_engagement(
            engagement_id, name=_name, engagement_type=_etype, phase=_phase)
        return JSONResponse({"engagement_id": engagement_id, "ok": True}, 200)

    # -- P2 metrics (viewer Basic auth) — the ops-dashboard data source ------
    @app.get("/v1/metrics")
    async def get_metrics(request: Request,
                          engagement_id: str | None = None,
                          include_archived: bool = False,
                          creds: HTTPBasicCredentials | None = Depends(_basic),
                          _viewer: str = Depends(require_viewer)) -> JSONResponse:
        if not engagement_id:
            # No engagement selected -> the picker list, which enumerates EVERY engagement id.
            # S8: that full roster is lead-only. A plain (shared read-only) viewer must not
            # enumerate engagements it was never handed an id for; it gets an empty roster and
            # can still read any specific engagement it is given below (scoped access).
            if not _is_lead(creds, request):
                return JSONResponse({"engagements": []})
            # Each entry carries a finding count plus HC-pushed metadata (name/type/phase).
            counts: dict[str, int] = {}
            for a in store.list_findings():
                counts[a.engagement_id] = counts.get(a.engagement_id, 0) + 1
            # Surface engagements whose only activity so far is a synced audit log (no
            # findings yet), so the Audit tab is reachable early in an engagement.
            for eng in store.audit_engagements():
                counts.setdefault(eng, 0)
            # Surface enrolled-but-empty engagements (no findings AND no audit yet, e.g.
            # Cannae): every engagement any operator is enrolled in, seeded at findings:0,
            # so the picker card shows up the moment enrollment exists.
            for op in store.list_operators():
                for eng in op.get("engagements") or []:
                    counts.setdefault(eng, 0)
            # Archived engagements (gap #2: e.g. one deleted on HC) drop from the active roster
            # unless the lead explicitly asks to see them. Direct per-engagement reads below stay
            # reachable so an archived engagement can still be inspected from a "show archived" view.
            archived = store.archived_engagements()
            if not include_archived:
                for e in archived:
                    counts.pop(e, None)
            meta = store.list_engagements()
            engs = []
            for e, n in counts.items():
                m = meta.get(e, {})
                engs.append({
                    "id": e, "findings": n,
                    "name": m.get("name", ""),
                    "engagement_type": m.get("engagement_type", ""),
                    "current_phase": m.get("phase", ""),
                    "archived": e in archived,
                })
            engs.sort(key=lambda r: (-r["findings"], r["id"]))
            return JSONResponse({"engagements": engs})
        findings = [_agg_to_dict(a) for a in store.list_findings(engagement_id=engagement_id)]
        commands = store.commands_for(engagement_id)
        assignments = store.list_assignments(engagement_id=engagement_id)
        # audit_ok stays the legacy self-consistency verdict (bool|None) for back-compat.
        # audit_state layers the off-box reconciliation on top -> VERIFIED / TAMPERED /
        # LOCAL_ONLY (None when no mirror is configured, so the badge falls back cleanly).
        db_audit = store.audit
        try:
            audit_ok = audit.verify_chain(db_audit)
        except Exception:
            audit_ok = None
        audit_state = None
        if mirror is not None:
            try:
                audit_state = mirror.management_state(db_audit, audit_ok)
            except Exception:
                audit_state = "LOCAL_ONLY"  # never 500 the badge on a mirror hiccup
        presence = presence_mod.annotate(
            store.list_presence(engagement_id), _now(),
            _presence_cfg.online_secs, _presence_cfg.idle_secs)
        return JSONResponse(metrics_mod.compute_metrics(
            findings, commands, assignments=assignments, presence=presence,
            engagement_id=engagement_id, audit_ok=audit_ok, audit_state=audit_state))

    @app.get("/", response_class=HTMLResponse)
    async def index(_viewer: str = Depends(require_viewer)) -> HTMLResponse:
        return HTMLResponse(dashboard.render())

    @app.get("/v1/whoami")
    async def whoami(request: Request) -> JSONResponse:
        """Trust-exercising identity probe for the HC's test_connection. Runs the same ladder
        _operator uses MINUS the engagement gate: verify the presented client cert is a TRUSTED
        fingerprint, derive the operator id from its subject, and report the engagements this
        operator is enrolled in. A CA-signed-but-untrusted / unenrolled cert therefore FAILS here
        (403), which is the whole point of the fix. Sits behind nginx `location /`
        (ssl_client_verify=SUCCESS) — NOT the certless /v1/enroll block."""
        subject, fingerprint = _client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return JSONResponse({"detail": "untrusted client certificate"}, 403)
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return JSONResponse(
                {"detail": "client certificate carries no operator identity"}, 403)
        enrollments = next((sorted(o.get("engagements") or [])
                            for o in store.list_operators()
                            if o.get("id") == operator_id), [])
        return JSONResponse({"operator_id": operator_id, "fingerprint": fingerprint or "",
                             "enrollments": enrollments})

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        # Minimal liveness only — do NOT expose aggregate row counts here, as
        # they disclose engagement activity volume to any caller.
        return JSONResponse({"status": "ok"})

    @app.get("/v1/health")
    async def health(request: Request,
                     lead: str = Depends(require_lead)) -> JSONResponse:
        """Lead-only, read-only, in-process operational health rollup. Reports ONLY
        signals already visible inside this process: it opens no container socket,
        starts no child job, and makes no outbound network call (no mirror flush, no
        S3 HEAD, no management_state). The DB liveness probe is a read-only SELECT 1;
        everything else is a local attribute read. It never leaks secret VALUES -
        configuration problems are reported by env-var NAME only."""
        checks: list[dict] = []

        # 1. database - postgres when a DSN is configured, else the in-memory twin.
        if config.database_url():
            db_check = {"key": "database", "label": "Database", "value": "postgres",
                        "critical": True}
            try:
                await run_in_threadpool(store._all, "SELECT 1")
                db_check["status"] = "ok"
                db_check["detail"] = "PostgreSQL reachable (SELECT 1 ok)"
            except Exception:
                db_check["status"] = "bad"
                db_check["detail"] = "PostgreSQL ping failed"
        else:
            db_check = {"key": "database", "label": "Database", "value": "in-memory",
                        "status": "ok",
                        "detail": "In-memory store (no database configured)"}
        checks.append(db_check)

        # 2. config - any app secret still blank or a known dev default? Report the
        # env-var NAMES only (insecure_config_problems never returns a secret value).
        problems = config.insecure_config_problems()
        checks.append({
            "key": "config", "label": "Configuration",
            "status": "ok" if not problems else "bad",
            "detail": ("All app secrets set to non-defaults" if not problems
                       else str(len(problems)) + " secret(s) at a blank or dev-default value"),
            "problems": problems,
            "critical": True,
        })

        # 3. encryption - at-rest blob encryption opt-in + DEK actually loaded. Marked
        # critical: with encryption ENABLED but the DEK unloaded, stored blobs cannot be
        # decrypted - a data-availability outage, not a soft degradation (see rollup).
        enc = config.blob_encryption_config()
        if not enc.enabled:
            checks.append({"key": "encryption", "label": "At-rest encryption",
                           "status": "off", "detail": "Disabled (pass-through)"})
        elif getattr(store, "_dek", None) is not None:
            checks.append({"key": "encryption", "label": "At-rest encryption",
                           "status": "ok", "detail": "Enabled, DEK loaded",
                           "critical": True})
        else:
            checks.append({"key": "encryption", "label": "At-rest encryption",
                           "status": "bad", "detail": "Enabled but DEK not loaded",
                           "critical": True})

        # 4. audit_chain - self-consistency verdict (mirrors the get_metrics pattern:
        # True -> ok, False -> bad, None / raise -> unknown). store.audit is a PROPERTY
        # that reads the ENTIRE audit_chain table, and verify_chain re-hashes every row;
        # defer BOTH off the event loop (via the lambda) so a large Postgres chain can't
        # block concurrent dashboard polls / pushes.
        try:
            v = await run_in_threadpool(lambda: audit.verify_chain(store.audit))
        except Exception:
            v = None
        if v is True:
            checks.append({"key": "audit_chain", "label": "Audit chain",
                           "status": "ok", "detail": "Hash chain verified",
                           "critical": True})
        elif v is False:
            checks.append({"key": "audit_chain", "label": "Audit chain",
                           "status": "bad", "detail": "Hash chain broken",
                           "critical": True})
        else:
            checks.append({"key": "audit_chain", "label": "Audit chain",
                           "status": "unknown", "detail": "Chain verification unavailable",
                           "critical": True})

        # 5. mirror - off-box audit mirror. Report the LOCAL spool depth only; never
        # flush() or management_state() (those reach the backend over the network).
        if mirror is None:
            checks.append({"key": "mirror", "label": "Audit mirror",
                           "status": "off", "detail": "Not configured"})
        else:
            try:
                pending = len(mirror._spool.pending())
                checks.append({"key": "mirror", "label": "Audit mirror",
                               "status": "ok", "pending": pending,
                               "detail": "Enabled, " + str(pending) + " pending"})
            except Exception:
                # A spool we can't read is a real mirror problem, not a healthy one -
                # surface it as a warning rather than a green "-1 pending".
                checks.append({"key": "mirror", "label": "Audit mirror",
                               "status": "warn", "pending": -1,
                               "detail": "Enabled, spool depth unreadable"})

        # 6. notifier - optional server-push fan-out (default off).
        notifier = getattr(request.app.state, "notifier", None)
        notifier_on = bool(notifier is not None and getattr(notifier, "enabled", False))
        checks.append({"key": "notifier", "label": "Notifier",
                       "status": "ok" if notifier_on else "off",
                       "detail": "Enabled" if notifier_on else "Disabled"})

        # 7. ca_bundle - BEST-EFFORT, in-process x509 parse of the pinned step-ca roots.
        # Never shells out. The CP is installer-driven and portable, so tolerate an older
        # `cryptography`: fall back to the naive not_valid_after when the tz-aware accessor
        # (>= 42) is absent, and on genuine failure report the exception TYPE so CA-expiry
        # monitoring degrades to a NAMED "unavailable" rather than disappearing silently.
        try:
            from cryptography import x509
            parsed = list(x509.load_pem_x509_certificates(config.load_stepca_roots()))

            def _not_after(cert):
                na = getattr(cert, "not_valid_after_utc", None)  # cryptography >= 42
                if na is not None:
                    return na
                return cert.not_valid_after.replace(tzinfo=timezone.utc)

            soonest = min(_not_after(c) for c in parsed)
            days_left = int((soonest - datetime.now(timezone.utc)).total_seconds() // 86400)
            checks.append({"key": "ca_bundle", "label": "CA bundle",
                           "status": "ok" if days_left > 30 else "warn",
                           "days_left": days_left,
                           "detail": "Pinned CA roots expire in " + str(days_left) + " day(s)"})
        except Exception as exc:
            checks.append({"key": "ca_bundle", "label": "CA bundle",
                           "status": "unknown",
                           "detail": "unavailable (" + type(exc).__name__ + ")"})

        # Rollup driven by each check's OWN declared criticality, not a separate allowlist
        # of key names (which is exactly what let a critical check be forgotten). A check
        # is "critical" when its failure means the CP cannot safely serve: DB down,
        # insecure config, a broken audit chain, or at-rest encryption enabled while the
        # DEK is unavailable (stored blobs undecryptable). Any critical check "bad" ->
        # unhealthy; otherwise any warn/bad -> degraded; else healthy.
        if any(c["status"] == "bad" and c.get("critical") for c in checks):
            overall = "unhealthy"
        elif any(c["status"] in ("warn", "bad") for c in checks):
            overall = "degraded"
        else:
            overall = "healthy"

        return JSONResponse({
            "status": overall,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "checks": checks,
            "runbook": {
                "command": "ssh ubuntu@<cp-host> 'cd command-post && make doctor'",
                "diagnose_command":
                    "ssh ubuntu@<cp-host> 'cd command-post && make doctor-check'",
                "note": ("Full self-heal (pull/rebuild/restart) - run on the CP host; "
                         "the app holds no container socket by design."),
            },
        })

    # ------------------------------------------------------------------ #
    # Report deliverables (Tier-1) — reuse HC's EXACT vendored renderers.
    #
    # The builders live under report_engine/ (vendored HC modules + shims);
    # importing ``report_engine`` puts its internal ``src`` package on
    # sys.path so the builders' unmodified ``from src... import ...`` lines
    # resolve. report_engine.adapter bridges the CP store onto the HC
    # finding-row shape via a per-request contextvar binding.
    #
    # All routes are lead-gated, read-only, and never touch Chromium (no
    # PDF on the CP request path — pdf_export is a 503 stub here). The
    # synchronous HTML build is pushed to a threadpool so it never blocks
    # the event loop; the contextvar binding is set before the await so
    # anyio copies it into the worker thread.
    #
    # Route order matters: the literal /report/sections and the two
    # /report/surus/* paths are declared BEFORE the /report/{engagement_id}
    # catch-all so the path param never swallows them.
    def _report_theme_params(params: dict) -> dict:
        """Remaining query keys after the known controls are popped are theme
        color overrides — passed straight to the builder, which sanitizes every
        value through the vendored _SAFE_THEME_VALUE (rejects url()/@import/
        expression()/javascript:/…). We do NOT pre-validate here; the builder is
        the single sanitization chokepoint, byte-identical to HC."""
        params.pop("_bust", None)   # AI-editor live-preview cache-buster; ignore
        params.pop("format", None)  # server-side PDF — unsupported on CP
        params.pop("fmt", None)
        return params

    @app.get("/report/sections")
    async def report_sections(lead: str = Depends(require_lead)) -> JSONResponse:
        """Section catalogues for the report pickers (data-independent). ``findings``
        = the client Findings/Exec section list; ``groups`` = the Technical catalogue.
        Declared before /report/{engagement_id} so the literal path wins."""
        import report_engine  # noqa: F401 — side effect: src.* on sys.path
        from src.api.routes.exec_report import exec_report_section_catalogue
        from src.api.routes.report_full import report_section_catalogue
        return JSONResponse({"findings": exec_report_section_catalogue(),
                             "groups": report_section_catalogue()})

    @app.get("/report/surus/status/{engagement_id}")
    async def report_surus_status(engagement_id: str,
                                  lead: str = Depends(require_lead)) -> JSONResponse:
        """Whether a Surus (overt offensive) pass has produced anything for this
        engagement — drives the Surus-report gating in the dashboard. True when a
        finding from a surus-* source is present. Declared before the surus render
        route so ``status`` is not swallowed by the path param."""
        import report_engine  # noqa: F401
        from report_engine import adapter

        def _status() -> bool:
            with adapter.report_context(store, engagement_id, True):
                items = adapter.map_findings(store, engagement_id)
            return any((f.get("source") or "") in adapter.SURUS_SOURCES for f in items)

        has_run = await run_in_threadpool(_status)
        return JSONResponse({"has_run": has_run})

    @app.get("/report/surus/{engagement_id}", response_class=HTMLResponse)
    async def report_surus(engagement_id: str, request: Request,
                           lead: str = Depends(require_lead)) -> HTMLResponse:
        """Standalone Surus deliverable — only the overt offensive pass's findings,
        rendered by HC's exact _build_surus_report_html. Read-only, no Chromium."""
        import report_engine  # noqa: F401
        from report_engine import adapter
        from src.api.routes.report_full import _build_surus_report_html
        params = dict(request.query_params)
        want_print = params.pop("print", "") in ("1", "true", "yes")
        redact = params.pop("redact", "1") not in ("0", "false", "no")
        theme = _report_theme_params(params)

        def _render() -> str:
            # Fetch + render together, entirely off the event loop (single --workers 1),
            # mirroring the /v1/health convention. report_context binds the contextvar in
            # this worker thread so the vendored shims resolve CP data.
            if engagement_id not in store.list_engagements():
                raise HTTPException(status_code=404, detail="Engagement not found")
            eng = adapter.build_eng(engagement_id, store)
            with adapter.report_context(store, engagement_id, redact):
                return _build_surus_report_html(eng, theme=theme,
                                                want_print=want_print, redact=redact)

        page = await run_in_threadpool(_render)
        return HTMLResponse(page)

    @app.get("/report/{engagement_id}", response_class=HTMLResponse)
    async def report_render(engagement_id: str, request: Request,
                            lead: str = Depends(require_lead)) -> HTMLResponse:
        """Technical (default) or Executive/Findings (``style=exec``) deliverable,
        rendered by HC's exact builders. Query params carry the live dashboard theme
        (sev_* + accent) so HC/CP palette parity holds; the builder sanitizes them.
        Read-only, threadpooled, no Chromium (PDF unsupported on CP)."""
        import report_engine  # noqa: F401
        from report_engine import adapter
        from src.api.routes.report_full import _build_report_html
        from src.api.routes.exec_report import _build_exec_report_html
        params = dict(request.query_params)
        want_print = params.pop("print", "") in ("1", "true", "yes")
        style = params.pop("style", "")
        classification = params.pop("classification", "Confidential")
        prepared_for = params.pop("prepared_for", "")
        report_title = params.pop("title", "")
        tz = params.pop("tz", "UTC")
        hour = params.pop("hour", "24")
        sections_param = params.pop("sections", "")
        include = ({s for s in (x.strip() for x in sections_param.split(",")) if s}
                   if sections_param else None)
        # Redact secrets before export (default ON). Popped BEFORE theme=params so it
        # is never mistaken for a theme color key. Only 0/false/no opts out to raw.
        redact = params.pop("redact", "1") not in ("0", "false", "no")
        theme = _report_theme_params(params)

        def _render() -> str:
            # Gather CP data AND render together, entirely off the event loop (single
            # --workers 1), mirroring the /v1/health convention. report_context binds the
            # contextvar in this worker thread so the vendored shims resolve CP data.
            if engagement_id not in store.list_engagements():
                raise HTTPException(status_code=404, detail="Engagement not found")
            eng = adapter.build_eng(engagement_id, store)
            with adapter.report_context(store, engagement_id, redact):
                findings = adapter.map_findings(store, engagement_id)
                if style in ("exec", "executive"):
                    return _build_exec_report_html(
                        eng, [], findings, theme=theme, want_print=want_print,
                        classification=classification, prepared_for=prepared_for,
                        report_title=report_title, overrides={}, include=include, redact=redact)
                commands = adapter.build_commands(store, engagement_id)
                return _build_report_html(
                    eng, [], findings, commands=commands, theme=theme,
                    want_print=want_print, tz=tz, hour=hour, include=include, redact=redact)

        page = await run_in_threadpool(_render)
        return HTMLResponse(page)

    return app


app = create_app()
