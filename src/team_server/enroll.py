"""HC-side operator enrollment — "Join a Command Post".

The operator receives, out of band from their lead, a Command Post URL, their
operator id, and a one-time join token. This module generates a keypair + a
CN-only CSR (``operator:<id>``) LOCALLY — the private key never leaves the box —
redeems the token at the CP's ``POST /v1/enroll``, and returns the signed leaf +
CA chain for the caller to persist. Subsequent pushes use that cert over mTLS.

CN-only is deliberate: the CP's signer refuses a CSR carrying ANY SAN (dNS/IP/URI
are server-cert / wildcard vectors, and it even rejects a CN-echo SAN), so we add
none. The transport is injectable so the flow is unit-tested without a network.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class JoinError(Exception):
    """Enrollment could not be completed — the message is safe to show the operator."""


@dataclass(frozen=True)
class JoinResult:
    operator_id: str
    key_pem: bytes      # PKCS#8 PEM of the freshly generated private key
    cert_pem: str       # the signed operator leaf
    ca_pem: str         # the team CA chain (to verify the CP going forward)


def build_csr(operator_id: str) -> tuple[bytes, str]:
    """Generate an EC P-256 keypair and a CN-only CSR for ``operator:<id>``.

    Returns (private_key_pem, csr_pem). No SANs are added — the CP signer requires
    exactly this shape. Raises JoinError on an empty operator id.
    """
    if not operator_id:
        raise JoinError("operator id is required")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"operator:{operator_id}"),
        ]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return key_pem, csr_pem


def _post_enroll(base_url: str, payload: dict, ca_pem: str | None,
                 verify_tls: bool, transport) -> tuple[int, dict]:
    """POST the enroll payload; returns (status, json). transport is injected in
    tests. The real path verifies the CP's TLS against the provided CA PEM when
    given (the secure default). Without a CA it proceeds only when verify_tls is
    explicitly disabled, which performs NO server-certificate verification at all
    (it is NOT trust-on-first-use — there is no cert pinning); use only in a
    trusted lab."""
    if transport is not None:
        return transport(f"{base_url.rstrip('/')}/v1/enroll", payload)

    import os
    import tempfile

    import httpx

    verify: object = True
    tmp_ca_path: str | None = None
    try:
        if ca_pem:
            # Create + write inside the try so cleanup always covers it.
            fd, tmp_ca_path = tempfile.mkstemp(suffix=".pem")
            with os.fdopen(fd, "w") as fh:
                fh.write(ca_pem)
            verify = tmp_ca_path
        elif not verify_tls:
            verify = False
        resp = httpx.post(f"{base_url.rstrip('/')}/v1/enroll", json=payload,
                          verify=verify, timeout=30.0)
        try:
            body = resp.json()
        except Exception:
            body = {}
        return resp.status_code, body if isinstance(body, dict) else {}
    except httpx.HTTPError as exc:
        raise JoinError(f"Could not reach the Command Post: {exc}") from exc
    finally:
        if tmp_ca_path:
            try:
                os.unlink(tmp_ca_path)
            except OSError:
                pass


def join_command_post(base_url: str, operator_id: str, token: str, *,
                      ca_pem: str | None = None, verify_tls: bool = True,
                      transport=None) -> JoinResult:
    """Run the full join: build a CSR, redeem the token at /v1/enroll, return the
    key + signed cert + CA to persist.

    ca_pem is the team CA the lead hands over out of band; when present the CP's
    server TLS is verified against it. The CP also returns its CA, which is used as
    a fallback for the stored chain. Any non-200, or a response without a cert,
    raises JoinError with an operator-facing message.
    """
    if not base_url:
        raise JoinError("Command Post URL is required")
    if not base_url.lower().startswith("https://"):
        # The one-time token is a bearer credential; it must never cross the wire
        # in cleartext, so http:// is refused regardless of the verify_tls setting.
        raise JoinError("Command Post URL must use https:// (the join token must "
                        "not travel in cleartext)")
    if not token:
        raise JoinError("a join token is required")
    key_pem, csr_pem = build_csr(operator_id)

    status, body = _post_enroll(
        base_url, {"token": token, "csr": csr_pem}, ca_pem, verify_tls, transport)

    if status != 200:
        detail = (body or {}).get("error") or f"HTTP {status}"
        if status == 403:
            raise JoinError(f"The Command Post rejected the join token ({detail}). "
                            "Ask your lead to reissue it.")
        raise JoinError(f"Enrollment failed: {detail}")

    cert_pem = (body or {}).get("cert")
    if not cert_pem:
        raise JoinError("The Command Post returned no certificate.")
    ca_out = (body or {}).get("ca") or ca_pem or ""
    return JoinResult(
        operator_id=(body or {}).get("operator_id") or operator_id,
        key_pem=key_pem,
        cert_pem=cert_pem,
        ca_pem=ca_out,
    )
