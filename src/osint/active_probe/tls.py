"""TLS / certificate inspection — a read-only handshake and a testable cert summariser."""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional

from ._common import _SAFE_HOST_RE

# ── TLS / certificate inspection ────────────────────────────────────────────

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def summarize_cert(cert, protocol: str = "", cipher: Optional[tuple] = None) -> dict:
    """Structured summary of an x509 certificate + the negotiated TLS parameters.

    Split out from the socket code so it's testable with a generated cert."""
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    def _cn(name) -> str:
        try:
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return attrs[0].value if attrs else ""
        except Exception:
            return ""

    def _org(name) -> str:
        try:
            attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            return attrs[0].value if attrs else ""
        except Exception:
            return ""

    # cryptography >= 42 exposes tz-aware *_utc; fall back for older builds.
    not_before = getattr(cert, "not_valid_before_utc", None) or \
        cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or \
        cert.not_valid_after.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        pass

    try:
        sig_algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    except Exception:
        sig_algo = ""

    issues: list[str] = []
    if days_left < 0:
        issues.append(f"certificate expired {abs(days_left)} days ago")
    elif days_left < 30:
        issues.append(f"certificate expires in {days_left} days")
    if protocol in _WEAK_PROTOCOLS:
        issues.append(f"weak TLS protocol: {protocol}")
    if sig_algo in ("md5", "sha1"):
        issues.append(f"weak signature algorithm: {sig_algo}")
    if _cn(cert.subject) and _cn(cert.subject) == _cn(cert.issuer) and _org(cert.issuer) == _org(cert.subject):
        issues.append("self-signed certificate")

    return {
        "subject_cn": _cn(cert.subject),
        "issuer_cn": _cn(cert.issuer),
        "issuer_org": _org(cert.issuer),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "expired": days_left < 0,
        "san_hosts": sorted(set(sans)),
        "signature_algorithm": sig_algo,
        "tls_protocol": protocol,
        "cipher": cipher[0] if cipher else "",
        "issues": issues,
    }


def _tls_connect(host: str, port: int, timeout: float):
    """Blocking: open a TLS socket (verification OFF so we still see bad certs) and
    return (der_bytes, protocol, cipher)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            return der, ssock.version(), ssock.cipher()


async def tls_inspect(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Inspect the target's TLS cert + negotiated parameters. Read-only handshake.

    Returns summarize_cert(...) plus the host/port, or {"error": ...} on failure."""
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return {"error": "invalid host"}
    try:
        from cryptography import x509
        loop = asyncio.get_event_loop()
        der, protocol, cipher = await asyncio.wait_for(
            loop.run_in_executor(None, _tls_connect, host, port, timeout),
            timeout=timeout + 2,
        )
        if not der:
            return {"error": "no certificate returned", "host": host, "port": port}
        cert = x509.load_der_x509_certificate(der)
        out = summarize_cert(cert, protocol, cipher)
        out["host"] = host
        out["port"] = port
        return out
    except Exception as exc:
        return {"error": str(exc)[:120], "host": host, "port": port}
