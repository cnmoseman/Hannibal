"""mTLS transport to a remote Command Post.

Ported from the prototype operator_agent/client.py. Wraps an httpx client pinned to
the operator's client cert + the team CA and speaks the verbs this CLIENT needs:
`push` (findings), `push_activity` (command log), and `healthz` (readiness). Identity
is the client cert — the Command Post derives operator_id from it, so our body
operator_id must match the cert. Network/TLS/HTTP errors are translated into a
`PushError` carrying a message fit for the UI.
"""
from __future__ import annotations

import ssl

import httpx

from src.team_server.wire import idempotency_key


class PushError(Exception):
    """A push / test call failed — the message is safe to show the operator."""


def _friendly(exc: Exception) -> str:
    """Turn a transport/HTTP exception into a short, actionable operator message."""
    if isinstance(exc, ssl.SSLError) or isinstance(exc, httpx.ConnectError):
        # Client-cert rejected, CA mismatch, wrong host, or CP down.
        return (f"Could not establish the mTLS connection: {exc}. "
                "Check the base URL, your client cert/key, and the CA path.")
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        # The app-level rejection carries a JSON body that names the operator and
        # engagement (e.g. "Hasdrubal not enrolled in Cannae") — surface it
        # so an engagement-id mismatch is obvious instead of a generic wall.
        server_msg = ""
        try:
            body = exc.response.json()
            server_msg = body.get("error") or body.get("detail") or ""
        except Exception:
            server_msg = ""
        if code == 403:
            if server_msg:
                msg = f"Command Post rejected the push (403): {server_msg}."
                # Only the enrollment case gets the engagement-id hint; other 403s
                # (e.g. body operator_id != cert) would be misled by it.
                if "enrolled" in server_msg.lower():
                    msg += (" This usually means the operator is enrolled for a different "
                            "engagement — check the engagement ID (not its display name).")
                return msg
            # No JSON body: an nginx-level cert rejection (untrusted / absent cert).
            return ("Command Post rejected the client cert (403): it is not trusted "
                    "or the operator is not enrolled for this engagement.")
        detail = server_msg or exc.response.text[:200]
        return f"Command Post returned HTTP {code}: {detail}"
    if isinstance(exc, httpx.TimeoutException):
        return "Command Post did not respond in time (timeout)."
    return f"Sync failed: {exc}"


class PushClient:
    def __init__(self, base_url: str, *, client_cert: str, client_key: str,
                 ca_cert: str | None = None, verify_tls: bool = True,
                 timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.client_cert = client_cert
        self.client_key = client_key
        self.ca_cert = ca_cert or None
        self.verify_tls = verify_tls
        self.timeout = timeout
        self._client: httpx.Client | None = None

    def _build_ssl(self) -> ssl.SSLContext:
        # Explicit SSLContext + load_cert_chain: httpx's cert=(crt,key) tuple does NOT
        # present the client leaf to nginx (the mTLS handshake sends no cert → 400).
        cafile = self.ca_cert if (self.verify_tls and self.ca_cert) else None
        ctx = ssl.create_default_context(cafile=cafile)
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(self.client_cert, self.client_key)
        return ctx

    def _ensure(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                base_url=self.base_url, verify=self._build_ssl(),
                timeout=self.timeout, headers={"User-Agent": "hannibal-client/1"},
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

    # ── verbs ────────────────────────────────────────────────────────────────
    def push(self, operator_id: str, engagement_id: str, findings: list[dict]) -> dict:
        """POST one batch to /v1/push under a deterministic Idempotency-Key. Safe to
        retry: an identical batch replays to the same key and the CP no-ops."""
        batch = list(findings)
        key = idempotency_key(operator_id, engagement_id, batch)
        body = {"operator_id": operator_id, "engagement_id": engagement_id,
                "findings": batch}
        try:
            resp = self._ensure().post("/v1/push", json=body,
                                       headers={"Idempotency-Key": key})
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return {
            "idempotency_key": key,
            "count": len(batch),
            "delta": data.get("delta", {}),
            # CP signals a recognized retry with `idempotent_replay`; accept `replayed` too.
            "replayed": bool(data.get("idempotent_replay") or data.get("replayed")),
            "status_code": resp.status_code,
        }

    def push_activity(self, operator_id: str, engagement_id: str,
                      commands: list[dict]) -> int:
        """POST the local command log to /v1/activity (deduped server-side)."""
        if not commands:
            return 0
        try:
            resp = self._ensure().post("/v1/activity", json={
                "operator_id": operator_id, "engagement_id": engagement_id,
                "commands": commands})
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return int(data.get("accepted", len(commands)))

    def push_audit(self, operator_id: str, engagement_id: str,
                   entries: list[dict], tip_sig: dict | None = None) -> int:
        """POST the operator's FULL local audit_log to /v1/audit — the tamper-evident
        per-operator feed, hash-chained + deduped server-side (a retry or a second push is
        harmless). When ``tip_sig`` is supplied it is the operator's ECDSA/RSA signature over
        the batch tip (Phase 2 origin proof); the CP verifies it against the presenting mTLS
        leaf. Returns the count the CP newly accepted."""
        if not entries:
            return 0
        body = {"operator_id": operator_id, "engagement_id": engagement_id,
                "entries": entries}
        if tip_sig:
            body["tip_sig"] = tip_sig
        try:
            resp = self._ensure().post("/v1/audit", json=body)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return int(data.get("accepted", len(entries)))

    def push_meta(self, operator_id: str, engagement_id: str, meta: dict) -> dict:
        """POST this engagement's metadata to /v1/meta so the CP switcher cards can render a
        friendly name + type/phase badges. Body carries the operator + engagement ids (the CP
        derives operator_id from the cert and must match) plus the display fields; a missing
        field defaults to '' server-side. Same 403 handling as the other verbs."""
        body = {
            "operator_id": operator_id,
            "engagement_id": engagement_id,
            "engagement_name": meta.get("engagement_name") or "",
            "engagement_type": meta.get("engagement_type") or "",
            "engagement_phase": meta.get("engagement_phase") or "",
        }
        try:
            resp = self._ensure().post("/v1/meta", json=body)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        return resp.json() if resp.content else {}

    def healthz(self, path: str = "/healthz") -> dict:
        """Probe the CP over the SAME mTLS channel push uses. Returns the healthz
        JSON on success, raises PushError otherwise."""
        try:
            resp = self._ensure().get(path)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        return resp.json() if resp.content else {}

    def whoami(self) -> dict:
        """GET /v1/whoami — the trust-exercising identity probe behind nginx's mTLS door.
        The CP runs the operator ladder (client identity -> trusted fingerprint -> operator_id)
        and returns {operator_id, fingerprint, enrollments}. Raises PushError on non-2xx, so a
        CA-signed-but-untrusted / unenrolled cert (403) is reported — unlike /healthz, this
        actually exercises the CP's trust of THIS operator's cert."""
        try:
            resp = self._ensure().get("/v1/whoami")
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        return resp.json() if resp.content else {}

    def fetch_engagement_policy(self, engagement_id: str) -> dict:
        """GET /v1/sync-policy?engagement_id= — the lead's effective sync mode for an engagement
        (the CP resolves operator_id from the cert). Returns the policy dict {engagement_id, mode,
        set_by, updated_at}. A 404 (an older CP without this route) yields {"mode": "auto"} rather
        than raising, so an older CP behaves like today (fail-open)."""
        try:
            resp = self._ensure().get("/v1/sync-policy",
                                      params={"engagement_id": engagement_id})
            if resp.status_code == 404:
                return {"mode": "auto"}
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        return resp.json() if resp.content else {"mode": "auto"}

    def pull_assignments(self, engagement_id: str | None = None) -> list[dict]:
        """GET this operator's OWN assignments (the CP scopes to the client cert, so
        no operator param is sent). Optional engagement filter."""
        params = {"engagement_id": engagement_id} if engagement_id else None
        try:
            resp = self._ensure().get("/v1/assignments", params=params)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return data.get("assignments", []) if isinstance(data, dict) else []

    def set_assignment_status(self, assignment_id: int, status: str) -> dict:
        """PATCH an assignment's status (own only; assigned|in_progress|done)."""
        try:
            resp = self._ensure().patch(f"/v1/assignments/{assignment_id}",
                                        json={"status": status})
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        return resp.json() if resp.content else {}

    def pull_deconfliction(self, engagement_id: str | None = None) -> list[dict]:
        """GET the read-only team deconfliction map: EVERY operator's assignments for
        the engagement, grouped by target with collisions flagged, so this operator can
        see who is on what and avoid double-working a target. The CP gates visibility to
        engagements the client cert is enrolled in (and requires the engagement id)."""
        params = {"engagement_id": engagement_id} if engagement_id else None
        try:
            resp = self._ensure().get("/v1/assignments/team", params=params)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return data.get("targets", []) if isinstance(data, dict) else []

    def pull_team_findings(self, engagement_id: str | None = None) -> list[dict]:
        """GET the merged cross-operator findings for an engagement this operator is enrolled
        in: EVERY operator's findings for the engagement, aggregated by (engagement, fingerprint)
        with reported_by attribution and withdrawal state, so this operator can SEE what
        teammates found. Read-only; the CP gates visibility to the client cert's enrolled
        engagements (and requires the engagement id). Mirrors pull_deconfliction — the CP peer
        is GET /v1/team-findings (mTLS), NOT the browser-facing /v1/findings (Basic)."""
        params = {"engagement_id": engagement_id} if engagement_id else None
        try:
            resp = self._ensure().get("/v1/team-findings", params=params)
            resp.raise_for_status()
        except Exception as e:
            raise PushError(_friendly(e)) from e
        data = resp.json() if resp.content else {}
        return data.get("findings", []) if isinstance(data, dict) else []
