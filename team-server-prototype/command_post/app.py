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

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from core import audit_chain as audit
from core import certs
from core import cursor as cursor_mod
from core import idempotency as idem
from core import metrics as metrics_mod
from core.fingerprint import Finding, compute_fingerprint, merge

from . import config, dashboard, mtls

# Severity ordering for list responses (highest first); unknown bands sort last.
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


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
            self._rbac.setdefault(operator_id, set()).update(engagements or [])

    def revoke_fingerprint(self, fingerprint: str) -> bool:
        """Drop a fingerprint from trust. Returns True if it was present."""
        fp = (fingerprint or "").lower()
        if fp in self._trusted:
            self._trusted.discard(fp)
            return True
        return False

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

    # HTTP Basic gate for the human/viewer surface (dashboard + read APIs). The
    # operator write surface (push/pull/promote) is mTLS-only and does NOT use this.
    _basic = HTTPBasic(auto_error=False)

    def require_viewer(creds: HTTPBasicCredentials | None = Depends(_basic)) -> str:
        if not viewer.enabled:
            return "anonymous"  # blank password => viewer auth explicitly disabled
        # Compare as bytes: secrets.compare_digest raises TypeError on a non-ASCII
        # str, which would surface as a 500 instead of a clean 401.
        ok = creds is not None and \
            secrets.compare_digest(creds.username.encode(), viewer.user.encode()) and \
            secrets.compare_digest(creds.password.encode(), viewer.password.encode())
        if not ok:
            raise HTTPException(status_code=401, detail="viewer auth required",
                                headers={"WWW-Authenticate": "Basic"})
        return creds.username

    def _operator(request: Request, engagement_id: str | None) -> tuple[str, JSONResponse | None]:
        """Resolve + authorize the mTLS operator for a write. Returns
        (operator_id, error_response); error_response is None when authorized."""
        subject, fingerprint = mtls.client_identity(request)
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
        subject, fingerprint = mtls.client_identity(request)
        if not store.is_trusted_fingerprint(fingerprint or ""):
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
        if not store.is_trusted_fingerprint(fingerprint or ""):
            return JSONResponse({"error": "untrusted client certificate"}, 403)
        operator_id = certs.operator_id_from_subject(subject)
        if not operator_id:
            return JSONResponse(
                {"error": "client certificate carries no operator identity"}, 403)
        if not engagement_id:
            return JSONResponse({"error": "engagement_id required"}, 400)
        if not store.is_enrolled(operator_id, engagement_id):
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
        body = await request.json()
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

    # -- P2 metrics (viewer Basic auth) — the ops-dashboard data source ------
    @app.get("/v1/metrics")
    async def get_metrics(engagement_id: str | None = None,
                          _viewer: str = Depends(require_viewer)) -> JSONResponse:
        if not engagement_id:
            # No engagement selected -> the picker list (id + finding count).
            counts: dict[str, int] = {}
            for a in store.list_findings():
                counts[a.engagement_id] = counts.get(a.engagement_id, 0) + 1
            engs = sorted(({"id": e, "findings": n} for e, n in counts.items()),
                          key=lambda r: (-r["findings"], r["id"]))
            return JSONResponse({"engagements": engs})
        findings = [_agg_to_dict(a) for a in store.list_findings(engagement_id=engagement_id)]
        commands = store.commands_for(engagement_id)
        try:
            audit_ok = audit.verify_chain(store.audit)
        except Exception:
            audit_ok = None
        return JSONResponse(metrics_mod.compute_metrics(
            findings, commands, engagement_id=engagement_id, audit_ok=audit_ok))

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
