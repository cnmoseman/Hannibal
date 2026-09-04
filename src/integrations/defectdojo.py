"""DefectDojo REST client — push Hannibal findings (as a SARIF payload) into a DefectDojo
instance's import/reimport-scan API.

Structurally modeled on src/team_server/client.py (PushClient / PushError / _friendly): one
httpx.Client pinned to the instance's Token auth, verbs that raise a friendly, operator-safe
error on any transport/HTTP failure, and no secret ever logged. This is the outbound-exfil
boundary for findings, so TLS verification is on by default (verify_tls) — only a trusted lab
instance should ever turn it off.
"""
from __future__ import annotations

import ssl

import httpx


class DefectDojoError(Exception):
    """A DefectDojo import / test call failed — the message is safe to show the operator."""


def _friendly(exc: Exception) -> str:
    """Turn a transport/HTTP exception into a short, actionable operator message.

    Mirrors team_server.client._friendly: TLS/connect problems, then HTTP status with the
    server's own error body surfaced (DefectDojo returns a JSON detail on 400/401/403), then
    timeout, then a generic fallback. Never includes the API token."""
    if isinstance(exc, ssl.SSLError) or isinstance(exc, httpx.ConnectError):
        return (f"Could not connect to DefectDojo: {exc}. "
                "Check the base URL and TLS settings.")
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        server_msg = ""
        try:
            body = exc.response.json()
            if isinstance(body, dict):
                server_msg = (body.get("detail") or body.get("message")
                              or body.get("error") or "")
                if not server_msg:
                    # DRF field errors: surface the first one so a bad product/engagement
                    # name is obvious instead of a bare 400.
                    for k, v in body.items():
                        if v:
                            server_msg = f"{k}: {v if isinstance(v, str) else v[0]}"
                            break
        except Exception:
            server_msg = ""
        if code in (401, 403):
            base = "DefectDojo rejected the request"
            return (f"{base} ({code}): {server_msg}." if server_msg
                    else f"{base} ({code}): check the API token and its permissions.")
        detail = server_msg or exc.response.text[:200]
        return f"DefectDojo returned HTTP {code}: {detail}"
    if isinstance(exc, httpx.TimeoutException):
        return "DefectDojo did not respond in time (timeout)."
    return f"DefectDojo push failed: {exc}"


class DefectDojoClient:
    def __init__(self, base_url: str, api_key: str, *, verify_tls: bool = True,
                 timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.verify_tls = verify_tls
        self.timeout = timeout
        self._client: httpx.Client | None = None

    def _verify(self):
        if self.verify_tls:
            return True
        # Explicit unverified context (lab only) — parity with team_server.client.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _ensure(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                base_url=self.base_url, verify=self._verify(), timeout=self.timeout,
                headers={"Authorization": f"Token {self.api_key}",
                         "User-Agent": "hannibal-client/1"},
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "DefectDojoClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── verbs ────────────────────────────────────────────────────────────────
    def import_scan(self, sarif_text: str, *, product_name: str, engagement_name: str,
                    reimport: bool = False, active: bool = True, verified: bool = False,
                    minimum_severity: str = "Info", close_old_findings: bool = False,
                    scan_type: str = "SARIF") -> dict:
        """POST the SARIF payload to /api/v2/import-scan/ (or /api/v2/reimport-scan/ when
        reimport=True) as multipart/form-data. auto_create_context lets DefectDojo create the
        product/engagement on first push. Returns a best-effort parsed result dict."""
        path = "/api/v2/reimport-scan/" if reimport else "/api/v2/import-scan/"
        data = {
            "scan_type": scan_type,
            "product_name": product_name,
            "engagement_name": engagement_name,
            "auto_create_context": "true",
            "active": "true" if active else "false",
            "verified": "true" if verified else "false",
            "minimum_severity": minimum_severity,
            "close_old_findings": "true" if close_old_findings else "false",
        }
        files = {"file": ("hannibal.sarif", sarif_text, "application/json")}
        try:
            resp = self._ensure().post(path, data=data, files=files)
            resp.raise_for_status()
        except Exception as e:
            raise DefectDojoError(_friendly(e)) from e
        body = resp.json() if resp.content else {}
        if not isinstance(body, dict):
            body = {}
        out = {
            "status_code": resp.status_code,
            "reimport": reimport,
            "test_id": body.get("test_id") or body.get("test"),
            "engagement_id": body.get("engagement_id") or body.get("engagement"),
        }
        # import-scan reports created/closed counts under a few possible keys — pass any through.
        for k in ("statistics", "created", "closed", "reactivated"):
            if k in body:
                out[k] = body[k]
        return out

    def test_connection(self) -> dict:
        """Validate the base URL + API token WITHOUT importing anything: a cheap read of
        /api/v2/product_types/?limit=1. Returns {"ok": True, "status_code": n} on success,
        raises DefectDojoError otherwise."""
        try:
            resp = self._ensure().get("/api/v2/product_types/", params={"limit": 1})
            resp.raise_for_status()
        except Exception as e:
            raise DefectDojoError(_friendly(e)) from e
        return {"ok": True, "status_code": resp.status_code}
