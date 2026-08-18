"""mTLS transport for the operator sync agent.

`PushClient` wraps an httpx client pinned to the operator's client cert + the team CA, and speaks the
two Command Post verbs the agent needs:

  push(operator_id, engagement_id, findings) -> PushResult   POST /v1/push  (Idempotency-Key header)
  pull(engagement_id, cursor)                -> PullPage      GET  /v1/pull  (cursor-paged)

The Idempotency-Key is computed in `core.idempotency` over the SORTED fingerprints of the batch, so a
retried batch carries the same key and the server returns the stored result instead of re-applying
(the agent can retry freely on a timeout without double-counting). httpx is imported lazily inside the
methods that touch the network — importing this module never requires the wheel, which keeps the pure
test suite and the compose scaffolding dependency-free.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Iterable

from core.fingerprint import Finding
from core.idempotency import idempotency_key


@dataclass
class PushResult:
    """Outcome of a POST /v1/push. `replayed` is True when the server recognised the Idempotency-Key
    and returned a stored result without re-applying the batch."""
    idempotency_key: str
    count: int
    delta: dict = field(default_factory=dict)
    replayed: bool = False
    status_code: int = 0


@dataclass
class PullPage:
    """One cursor page from GET /v1/pull: the events after the supplied cursor and the opaque
    `next_cursor` to resume from (None when the tail is reached)."""
    events: list
    next_cursor: str | None


def _finding_to_payload(f: Finding) -> dict:
    """Wire form of a Finding — dataclass fields as JSON. `data` is passed through untouched so the
    server keeps whatever the local store attached (endpoint, category, cve_ids, …)."""
    return dataclasses.asdict(f)


class PushClient:
    """mTLS Command Post client. Cheap to construct — the underlying httpx client is built lazily on
    first network call so tests can instantiate and inspect it without httpx installed.

    cert/key/ca point at PEM files minted by step-ca. `verify` may be a CA-bundle path (default: the
    team CA) or False for local plaintext dev only.
    """

    def __init__(self, base_url: str, *, client_cert: str | None = None,
                 client_key: str | None = None, ca_cert: str | None = None,
                 verify: bool | str | None = None, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.client_cert = client_cert
        self.client_key = client_key
        self.ca_cert = ca_cert
        # Default to verifying against the team CA when one is supplied; never silently skip verify.
        self.verify: bool | str = verify if verify is not None else (ca_cert or True)
        self.timeout = timeout
        self._client = None  # lazily built httpx.Client

    # ── lifecycle ──────────────────────────────────────────────────────────────────────────────
    def _ensure_client(self):
        if self._client is None:
            import httpx  # lazy: importing this module must not require httpx

            verify = self.verify
            if self.client_cert:
                # Build the SSL context explicitly. httpx's cert=(crt,key) tuple did
                # NOT present the client leaf to nginx (the mTLS handshake sent no
                # cert -> "client sent no required SSL certificate" / 400); an
                # ssl.SSLContext with load_cert_chain does. Anchor trust to the team
                # CA bundle when verify is a path; honor verify=False for plain dev.
                import ssl
                cafile = self.verify if isinstance(self.verify, str) else None
                ctx = ssl.create_default_context(cafile=cafile)
                if self.verify is False:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                ctx.load_cert_chain(self.client_cert, self.client_key)
                verify = ctx
            self._client = httpx.Client(
                base_url=self.base_url, verify=verify, timeout=self.timeout,
                headers={"User-Agent": "hannibal-operator-agent/0"},
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "PushClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── verbs ──────────────────────────────────────────────────────────────────────────────────
    def push(self, operator_id: str, engagement_id: str,
             findings: Iterable[Finding]) -> PushResult:
        """POST one batch to /v1/push under a deterministic Idempotency-Key. Returns the server's
        delta. Safe to retry: an identical batch replays to the same key and the server no-ops."""
        batch = list(findings)
        key = idempotency_key(operator_id, engagement_id, batch)
        body = {
            "operator_id": operator_id,
            "engagement_id": engagement_id,
            "findings": [_finding_to_payload(f) for f in batch],
        }
        resp = self._ensure_client().post(
            "/v1/push", json=body, headers={"Idempotency-Key": key})
        resp.raise_for_status()
        data = resp.json() if resp.content else {}
        return PushResult(
            idempotency_key=key,
            count=len(batch),
            delta=data.get("delta", data),
            # The server signals a recognized retry with `idempotent_replay` (app.py);
            # accept `replayed` too for forward-compat. Reading only the wrong key made
            # every push look non-replayed and broke replay accounting downstream.
            replayed=bool(data.get("idempotent_replay") or data.get("replayed")),
            status_code=resp.status_code,
        )

    def push_activity(self, operator_id: str, engagement_id: str,
                      commands: list) -> int:
        """POST the local command log (Hannibal audit_log) to /v1/activity. Deduped
        server-side per command, so a retry or a second operator is harmless. Returns
        the count the server accepted."""
        if not commands:
            return 0
        resp = self._ensure_client().post("/v1/activity", json={
            "operator_id": operator_id, "engagement_id": engagement_id,
            "commands": commands})
        resp.raise_for_status()
        data = resp.json() if resp.content else {}
        return int(data.get("accepted", len(commands)))

    def push_audit(self, operator_id: str, engagement_id: str,
                   entries: list, tip_sig: dict | None = None) -> int:
        """POST the operator's full local audit_log to /v1/audit — the tamper-evident
        per-operator feed. Deduped and hash-chained server-side, so a retry or a
        second push is harmless. When ``tip_sig`` is supplied it is the operator's
        signature over the batch tip (Phase 2 origin proof); the server verifies it
        against the presenting mTLS leaf. Returns the count the server newly accepted."""
        if not entries:
            return 0
        body: dict = {"operator_id": operator_id, "engagement_id": engagement_id,
                      "entries": entries}
        if tip_sig:
            body["tip_sig"] = tip_sig
        resp = self._ensure_client().post("/v1/audit", json=body)
        resp.raise_for_status()
        data = resp.json() if resp.content else {}
        return int(data.get("accepted", len(entries)))

    def pull(self, engagement_id: str, cursor: str | None = None,
             limit: int = 500) -> PullPage:
        """GET one cursor page from /v1/pull. `cursor=None` starts from the head of the log."""
        params: dict = {"engagement_id": engagement_id, "limit": limit}
        if cursor:
            params["cursor"] = cursor
        resp = self._ensure_client().get("/v1/pull", params=params)
        resp.raise_for_status()
        data = resp.json() if resp.content else {}
        return PullPage(
            events=data.get("events", []),
            next_cursor=data.get("next_cursor"),
        )

    # ── readiness ──────────────────────────────────────────────────────────────────────────────
    def ready(self, path: str = "/healthz") -> bool:
        """One readiness probe over the SAME mTLS channel push uses. True iff the endpoint answers
        with any non-5xx status (the TLS handshake + proxy hop completed). Transport/TLS/connect
        errors return False so the caller can keep waiting for the stack to come up."""
        try:
            resp = self._ensure_client().get(path)
            return resp.status_code < 500
        except Exception:
            return False  # host not up / handshake not ready yet — retryable

    def wait_ready(self, timeout: float = 90.0, interval: float = 2.0,
                   path: str = "/healthz") -> bool:
        """Poll `ready` until it succeeds or `timeout` seconds elapse. Returns True on success."""
        import time  # lazy: importing this module must not pull anything network-ish

        deadline = time.monotonic() + timeout
        while True:
            if self.ready(path):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(interval)
