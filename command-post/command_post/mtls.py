"""Client-certificate extraction from the ASGI scope / mTLS-terminating proxy.

The mTLS handshake itself is done by the ASGI server (uvicorn --ssl-*) or a
front proxy (nginx/envoy/step-ca). This module only *reads* what the transport
already verified and hands the app-layer identity to `core.certs`, which makes
the trust/authorization decisions.

Two supply paths, checked in order:
  1. A terminating proxy forwards the verified peer identity as request headers
     (the common production shape). See HEADER_* below.
  2. The ASGI TLS extension (PEP-style `scope["extensions"]["tls"]`) carries the
     raw PEM cert chain; we can at least derive a stable fingerprint from it.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import unquote


# Proxy header names (case-insensitive lookup via Starlette's Headers).
HEADER_FINGERPRINT = ("x-ssl-client-fingerprint", "x-client-cert-sha256",
                      "x-ssl-client-sha256")
HEADER_SUBJECT_DN = ("x-ssl-client-s-dn", "x-ssl-client-subject",
                     "x-ssl-client-dn")
HEADER_SAN = ("x-ssl-client-san", "x-ssl-client-sans")
HEADER_VERIFY = "x-ssl-client-verify"  # e.g. "SUCCESS" / "NONE" (envoy/nginx)
# nginx $ssl_client_escaped_cert: whole peer PEM, percent-escaped. We forward the
# PEM (not nginx's SHA1) so the app can derive its own sha256 to match trust.json.
HEADER_CERT_PEM = ("x-ssl-client-cert", "x-ssl-client-escaped-cert")


def parse_dn(dn: str) -> dict[str, str]:
    """Parse an RFC2253-ish DN string into a flat {RDN: value} dict.

    "CN=operator:alice,O=team,C=US" -> {"CN": "operator:alice", "O": "team", ...}
    Last-wins on duplicate RDN types. Tolerant of leading '/'-delimited DNs
    ("/CN=operator:alice/O=team") emitted by some OpenSSL-based proxies.
    """
    if not dn:
        return {}
    out: dict[str, str] = {}
    # Normalize the OpenSSL "/CN=.../O=..." form to comma-separated.
    if dn.lstrip().startswith("/") and "=" in dn:
        parts = [p for p in dn.split("/") if p]
    else:
        parts = dn.split(",")
    for part in parts:
        if "=" not in part:
            continue
        k, _, v = part.partition("=")
        k = k.strip().upper()
        v = v.strip()
        if k:
            out[k] = v
    return out


def _first_header(headers: Any, names: tuple[str, ...] | str) -> str | None:
    if isinstance(names, str):
        names = (names,)
    for n in names:
        val = headers.get(n)
        if val:
            return val
    return None


def _fingerprint_from_pem(pem: str) -> str | None:
    """sha256 (hex) over the DER of the FIRST PEM cert block only.

    Only the leaf is fingerprinted: nginx derives the trust fingerprint from the
    single leaf the client presents, and /v1/enroll must match it. If the signer
    ever returns a leaf+chain bundle, concatenating every block would yield
    sha256(leaf||chain) and silently leave the operator untrusted — so we stop at
    the first END marker.
    """
    try:
        lines: list[str] = []
        in_block = False
        for line in pem.splitlines():
            if line.startswith("-----BEGIN"):
                in_block = True
                continue
            if line.startswith("-----END"):
                break  # first block only
            if in_block and line:
                lines.append(line)
        der = base64.b64decode("".join(lines))
        if not der:
            return None
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return None


def _tls_extension(scope: dict) -> dict | None:
    ext = scope.get("extensions") or {}
    tls = ext.get("tls")
    return tls if isinstance(tls, dict) else None


def client_identity(request: Any) -> tuple[dict[str, str], str | None]:
    """Return (subject_dict, cert_fingerprint) for the calling client.

    subject_dict carries the fields `core.certs.operator_id_from_subject`
    reads: {"CN": ..., "SAN": ...}. Either may be absent. fingerprint is a
    lower-hex sha256 or None when no client cert was presented.
    """
    headers = request.headers
    subject: dict[str, str] = {}

    dn = _first_header(headers, HEADER_SUBJECT_DN)
    if dn:
        parsed = parse_dn(dn)
        cn = parsed.get("CN")
        if cn:
            subject["CN"] = cn

    san = _first_header(headers, HEADER_SAN)
    if san:
        # Proxies emit "email:alice@team" or "DNS:alice.team" or bare values;
        # strip a leading type prefix if present.
        _, _, tail = san.partition(":")
        subject["SAN"] = (tail or san).strip()

    # Fingerprint precedence is SECURITY-CRITICAL. The authoritative source is the
    # cert the TLS terminator actually verified: the whole peer PEM nginx forwards
    # percent-escaped (X-SSL-Client-Cert), or the ASGI TLS extension. We derive the
    # sha256 ourselves so it matches trust.json. The precomputed
    # X-SSL-Client-Fingerprint header is CLIENT-INJECTABLE (nginx does not set it,
    # and nginx.conf must strip it), so it is only a last-resort fallback for a
    # trusted proxy that forwards a fingerprint instead of the PEM — it must NEVER
    # override a real cert, or a client could spoof any operator's fingerprint.
    fingerprint = None
    escaped_pem = _first_header(headers, HEADER_CERT_PEM)
    if escaped_pem:
        fingerprint = _fingerprint_from_pem(unquote(escaped_pem))

    if fingerprint is None:
        tls = _tls_extension(request.scope)
        if tls:
            chain = tls.get("client_cert_chain") or []
            if chain:
                fingerprint = _fingerprint_from_pem(chain[0])

    if fingerprint is None:
        hdr = _first_header(headers, HEADER_FINGERPRINT)
        if hdr:
            fingerprint = hdr.replace(":", "").strip().lower()

    return subject, fingerprint


def client_leaf_pem(request: Any) -> str | None:
    """The presenting leaf cert as PEM text, or None when no cert PEM was forwarded.

    Same authoritative sources as the fingerprint in ``client_identity`` and in the SAME
    precedence — the whole peer PEM nginx forwards percent-escaped (X-SSL-Client-Cert), or
    the ASGI TLS extension's leaf. The precomputed X-SSL-Client-Fingerprint header carries
    NO PEM, so a proxy that forwards only a fingerprint yields None here (the caller then
    cannot verify a Phase-2 signature and rejects any batch that claims one).

    SECURITY: this is the SAME PEM whose sha256 produced the trust-checked fingerprint, so a
    public key derived from it is bound to the trust gate. Never trust a key from the request
    body — the verifying key is the mTLS-presented cert only.
    """
    escaped_pem = _first_header(request.headers, HEADER_CERT_PEM)
    if escaped_pem:
        return unquote(escaped_pem)
    tls = _tls_extension(request.scope)
    if tls:
        chain = tls.get("client_cert_chain") or []
        if chain:
            return chain[0]
    return None
