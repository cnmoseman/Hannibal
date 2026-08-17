"""Client for the internal CSR-signing sidecar.

The security backbone of enrollment: /v1/enroll NEVER holds the CA credential. It
hands the operator's CSR to the `signer` service (internal-only, no public port),
which runs step-ca issuance under a provisioner constrained to short-lived
`operator:*` client leaves, and returns the signed cert + CA chain. So a
compromise of the internet-facing Command Post cannot mint certs — it can only ask
the signer, which enforces its own CN/TTL policy and checks a shared bearer secret.

This module is the seam: a thin, testable client. The transport is injectable so
the endpoint logic is unit-tested without a network; the default transport is a
lazily-imported httpx POST (kept lazy so the pure-core suite needs nothing).
"""

from __future__ import annotations

from dataclasses import dataclass


class SignerError(Exception):
    """Any failure to obtain a signed cert — auth, transport, or bad response.

    Deliberately coarse: the endpoint maps it to a 502/500 and never leaks signer
    internals to the enrolling client.
    """


@dataclass(frozen=True)
class SignedCert:
    cert_pem: str
    ca_pem: str


class SignerClient:
    """POSTs a CSR to the signer sidecar and returns the signed leaf + CA chain."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 10.0,
                 _transport=None) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self._token = token or ""
        self._timeout = timeout
        # _transport(path, payload, token) -> (status_code, json_dict). Injected in
        # tests; None means use the real httpx transport.
        self._transport = _transport

    def sign(self, csr_pem: str, operator_id: str) -> SignedCert:
        if not csr_pem or not operator_id:
            raise SignerError("csr and operator_id are required")
        status, body = self._post("/sign", {"csr": csr_pem, "operator_id": operator_id})
        if status != 200:
            # Never surface the signer's raw error to the enrolling client.
            raise SignerError(f"signer returned {status}")
        if not isinstance(body, dict):
            raise SignerError("signer returned a non-object response")
        cert = body.get("cert")
        ca = body.get("ca")
        if not isinstance(cert, str) or not cert or not isinstance(ca, str) or not ca:
            raise SignerError("signer response missing cert/ca")
        return SignedCert(cert_pem=cert, ca_pem=ca)

    def _post(self, path: str, payload: dict) -> tuple[int, object]:
        if self._transport is not None:
            return self._transport(path, payload, self._token)
        try:
            import httpx

            resp = httpx.post(
                f"{self.base_url}{path}", json=payload,
                headers={"authorization": f"Bearer {self._token}"},
                timeout=self._timeout,
            )
        except Exception as exc:  # connection refused / DNS / timeout
            raise SignerError(f"signer transport error: {exc!r}") from exc
        try:
            body = resp.json()
        except Exception:
            body = None
        return resp.status_code, body
