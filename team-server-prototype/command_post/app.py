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

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from core import audit_chain as audit
from core import certs
from core import cursor as cursor_mod
from core import idempotency as idem
from core.fingerprint import Finding, merge

from . import dashboard, mtls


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
    def __init__(self) -> None:
        self.aggregates: dict[tuple, Any] = {}
        self.events: list[Event] = []
        self.audit: list[audit.AuditEntry] = []
        self.ledger = idem.IdempotencyLedger()
        self._seq = 0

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


# --------------------------------------------------------------------------- #
# Trust / RBAC config. Seeded from env for P0; replace with db.py reads in prod.
# --------------------------------------------------------------------------- #
def _load_trust() -> tuple[set[str], dict[str, set[str]]]:
    """Return (trusted_fingerprints, rbac).

    Env format (P0 convenience):
      COMMAND_POST_TRUSTED_FPS = "fp1,fp2"
      COMMAND_POST_RBAC        = "alice:eng-1|eng-2,bob:eng-1"
    """
    fps = {
        fp.strip().lower()
        for fp in os.environ.get("COMMAND_POST_TRUSTED_FPS", "").split(",")
        if fp.strip()
    }
    rbac: dict[str, set[str]] = {}
    raw = os.environ.get("COMMAND_POST_RBAC", "")
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        op, _, engs = entry.partition(":")
        rbac[op.strip()] = {e.strip() for e in engs.split("|") if e.strip()}
    return fps, rbac


def _load_trust_file(path: str) -> tuple[set[str], dict[str, set[str]]] | None:
    """Load trust/RBAC from cert-init's /certs/trust.json — the SINGLE source of
    truth once the mTLS stack is up. Schema:
      {"operators": {"alice": {"fp": "<sha256-hex>", "engagements": ["eng-1"]}}}
    fp is `step certificate fingerprint <op>.crt` (sha256 of DER), matched
    lower-hex against the fingerprint mtls.py derives from the peer PEM.
    Returns (trusted_fps, rbac), or None if the file is absent/unreadable so the
    caller can fall back to the env loader.
    """
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    fps: set[str] = set()
    rbac: dict[str, set[str]] = {}
    for op, info in (doc.get("operators") or {}).items():
        fp = (info.get("fp") or "").strip().lower()
        if fp:
            fps.add(fp)
        rbac[op] = {e for e in (info.get("engagements") or []) if e}
    return fps, rbac


def _resolve_trust() -> tuple[set[str], dict[str, set[str]]]:
    """Prefer the trust file (mTLS deployment); else the env loader (P0/tests)."""
    path = os.environ.get("COMMAND_POST_TRUST_FILE", "/certs/trust.json")
    from_file = _load_trust_file(path)
    return from_file if from_file is not None else _load_trust()


def _make_store() -> Any:
    """PgStore when DATABASE_URL is set (Postgres durability), else MemoryStore.
    The db import stays lazy so the pure-core suite imports without psycopg."""
    dsn = os.environ.get("DATABASE_URL")
    if dsn:
        from .db import PgStore

        return PgStore(dsn)
    return MemoryStore()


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
    return Finding(
        engagement_id=engagement_id,
        fingerprint=fp,
        source=d.get("source") or "",
        severity=d.get("severity") or "unknown",
        title=d.get("title") or "",
        asset=d.get("asset") or "",
        operator_id=operator_id,
        last_seen=_clamp_future(d.get("last_seen") or _now()),
        data=d.get("data") or {},
    )


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def create_app() -> FastAPI:
    app = FastAPI(title="Hannibal Command Post", version="0.1.0")
    store = _make_store()
    trusted, rbac = _resolve_trust()

    app.state.store = store
    app.state.trusted = trusted
    app.state.rbac = rbac

    @app.post("/v1/push")
    async def push(request: Request) -> JSONResponse:
        # 1. Transport identity → app-layer trust decision (core.certs).
        subject, fingerprint = mtls.client_identity(request)
        if not certs.is_trusted(fingerprint or "", app.state.trusted):
            return JSONResponse({"error": "untrusted client certificate"}, 403)

        body = await request.json()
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
        if not certs.authorize(operator_id, engagement_id, app.state.rbac):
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
        if store.ledger.seen(key):
            stored = store.ledger.result_for(key) or {}
            return JSONResponse({**stored, "idempotent_replay": True}, 200)

        # 4. Merge/dedupe across operators (freshest-wins + reported_by union).
        new_map, delta = merge(store.aggregates, findings)
        store.aggregates = new_map

        # 5. Append-only event log (one row per finding) for pull-sync.
        ts = _now()
        for f in findings:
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

        # 7. Record idempotent result and return the delta.
        result = {
            "delta": delta,
            "engagement_id": engagement_id,
            "cursor": cursor_mod.encode_cursor(store._seq),
        }
        store.ledger.record(key, result)
        return JSONResponse(result, 200)

    @app.get("/v1/pull")
    async def pull(request: Request, cursor: str | None = None,
                   engagement_id: str | None = None, limit: int = 100) -> JSONResponse:
        # Reads are engagement-scoped too: without this an operator could pull the
        # event log of an engagement it is not enrolled in. Same gates as push.
        subject, fingerprint = mtls.client_identity(request)
        if not certs.is_trusted(fingerprint or "", app.state.trusted):
            return JSONResponse({"error": "untrusted client certificate"}, 403)
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403)
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        if not certs.authorize(operator_id, engagement_id, app.state.rbac):
            return JSONResponse(
                {"error": f"{operator_id} not enrolled in {engagement_id}"}, 403)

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

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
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
