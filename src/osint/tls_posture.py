"""TLS-posture grader — how weak is a host's HTTPS configuration?

Analyzes the protocol versions, cipher suites, and certificate a host presents, and
grades it A–F. The analyzers are pure and unit-tested over already-gathered facts;
``assess()`` takes an injected ``gather`` fn so tests skip the handshake.

Emits the exact Hygiene signal keys the attack-surface scorer already understands
(``src/scoring/asset_score.py``): expired_tls, ssl3, null_anon_ciphers, rc4_des_3des,
tls10_11, cert_lt_7d/30d, self_signed, weak_rsa, cbc, unknown_cert, wildcard_cert.

CLI: ``hannibal-tlscheck <host[:port]>``.
"""
from __future__ import annotations

import argparse
import asyncio
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Awaitable, Callable, Iterable, Optional

# Penalty per signal (mirrors the scorer's Hygiene weights) — drives the letter grade.
_TLS_POINTS: dict[str, int] = {
    "expired_tls": 20, "ssl3": 18, "null_anon_ciphers": 18, "rc4_des_3des": 12,
    "tls10_11": 12, "cert_lt_7d": 12, "self_signed": 8, "weak_rsa": 8, "cbc": 6,
    "cert_lt_30d": 6, "unknown_cert": 4, "wildcard_cert": 4,
}
_DESC: dict[str, str] = {
    "expired_tls": "Certificate is expired", "ssl3": "SSLv3 supported",
    "null_anon_ciphers": "NULL / anonymous ciphers offered",
    "rc4_des_3des": "RC4 / DES / 3DES ciphers offered", "tls10_11": "TLS 1.0 / 1.1 supported",
    "cert_lt_7d": "Certificate expires in < 7 days", "self_signed": "Self-signed certificate",
    "weak_rsa": "Weak RSA key (< 2048-bit)", "cbc": "CBC-mode ciphers offered",
    "cert_lt_30d": "Certificate expires in < 30 days",
    "unknown_cert": "Untrusted certificate issuer", "wildcard_cert": "Wildcard certificate",
}

Gather = Callable[[str], Awaitable[dict]]


@dataclass(frozen=True)
class TlsPosture:
    host: str
    grade: str                 # A–F
    signals: frozenset[str]    # scorer Hygiene keys
    findings: tuple[str, ...]


# ── pure analyzers ────────────────────────────────────────────────────────────
def analyze_protocols(protocols: Iterable[str]) -> set[str]:
    """Flag deprecated protocol versions."""
    sigs: set[str] = set()
    for p in protocols or []:
        v = (p or "").upper().replace(" ", "")
        if "SSLV3" in v or v == "SSLV3.0":
            sigs.add("ssl3")
        elif "TLSV1.0" in v or "TLSV1.1" in v:
            sigs.add("tls10_11")
    return sigs


def analyze_ciphers(ciphers: Iterable[str]) -> set[str]:
    """Flag weak cipher families by name."""
    sigs: set[str] = set()
    for c in ciphers or []:
        u = (c or "").upper()
        if "NULL" in u or "ADH" in u or "AECDH" in u or "ANON" in u:
            sigs.add("null_anon_ciphers")
        if "RC4" in u or "3DES" in u or "DES-CBC3" in u or ("DES" in u and "3DES" not in u):
            sigs.add("rc4_des_3des")
        if "CBC" in u:
            sigs.add("cbc")
    return sigs


def analyze_cert(*, not_after: datetime, now: datetime, key_bits: Optional[int],
                 self_signed: bool, is_wildcard: bool, trusted: bool) -> set[str]:
    """Flag certificate weaknesses: expiry, weak key, trust, wildcard."""
    sigs: set[str] = set()
    days_left = (not_after - now).total_seconds() / 86400
    if days_left < 0:
        sigs.add("expired_tls")
    elif days_left < 7:
        sigs.update(("cert_lt_7d", "cert_lt_30d"))
    elif days_left < 30:
        sigs.add("cert_lt_30d")
    if key_bits is not None and key_bits < 2048:
        sigs.add("weak_rsa")
    if self_signed:
        sigs.add("self_signed")
    elif not trusted:
        sigs.add("unknown_cert")
    if is_wildcard:
        sigs.add("wildcard_cert")
    return sigs


def _grade(signals: set[str]) -> str:
    penalty = sum(_TLS_POINTS.get(s, 0) for s in signals)
    for cutoff, letter in ((1, "A"), (7, "B"), (13, "C"), (21, "D")):
        if penalty < cutoff:
            return letter
    return "F"


def assess_tls(facts: dict, *, now: Optional[datetime] = None) -> TlsPosture:
    """Grade a host from already-gathered TLS facts (pure)."""
    now = now or datetime.now(timezone.utc)
    signals = set()
    signals |= analyze_protocols(facts.get("protocols") or [])
    signals |= analyze_ciphers(facts.get("ciphers") or [])
    if facts.get("not_after") is not None:
        signals |= analyze_cert(
            not_after=facts["not_after"], now=now, key_bits=facts.get("key_bits"),
            self_signed=bool(facts.get("self_signed")),
            is_wildcard=bool(facts.get("is_wildcard")),
            trusted=bool(facts.get("trusted", True)))
    findings = tuple(_DESC.get(s, s) for s in sorted(signals, key=lambda k: -_TLS_POINTS.get(k, 0)))
    return TlsPosture(host=str(facts.get("host", "")), grade=_grade(signals),
                      signals=frozenset(signals), findings=findings)


# ── injected-IO assess ────────────────────────────────────────────────────────
def _cert_facts(der: bytes) -> dict:
    """Parse a DER certificate into the fields the analyzers read.

    We parse the binary form (via ``cryptography``) rather than ``ssl.getpeercert()``
    because getpeercert() returns an empty dict for an *unvalidated* peer — and this
    gatherer connects with ``CERT_NONE`` so it can inspect a host's real, possibly
    broken certificate. ``getpeercert(binary_form=True)`` returns the DER bytes
    regardless of validation. ``key_bits`` is reported only for RSA keys, since the
    scorer's ``weak_rsa`` (< 2048-bit) signal is RSA-specific — an EC key's small
    key_size must not be mistaken for a weak RSA key."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert = x509.load_der_x509_certificate(der)
    pk = cert.public_key()
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cns[0].value if cns else ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    return {
        "not_after": cert.not_valid_after_utc,
        "key_bits": pk.key_size if isinstance(pk, rsa.RSAPublicKey) else None,
        "self_signed": cert.subject == cert.issuer,
        "is_wildcard": cn.startswith("*.") or any(n.startswith("*.") for n in dns_names),
    }


async def _default_gather(host: str) -> dict:
    """Best-effort fact gathering via stdlib ssl: certificate (parsed from its binary
    form) + negotiated protocol. Deep protocol/cipher enumeration needs a dedicated
    scanner (sslscan/sslyze) and isn't attempted here — ``ciphers`` stays empty and
    ``trusted`` is left True (self-signed is still detected via subject == issuer)."""
    host, _, port_s = host.partition(":")
    port = int(port_s) if port_s.isdigit() else 443

    def _connect() -> dict:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        import socket
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                proto = ss.version()
        facts = {"protocols": [proto] if proto else [], "ciphers": [],
                 "not_after": None, "key_bits": None, "self_signed": False,
                 "is_wildcard": False, "trusted": True}
        if der:
            try:
                facts.update(_cert_facts(der))
            except Exception:
                pass
        return facts

    return await asyncio.to_thread(_connect)


async def assess(host: str, *, gather: Optional[Gather] = None,
                 now: Optional[datetime] = None) -> TlsPosture:
    """Gather a host's TLS facts and grade them. A gather failure (no TLS / handshake
    error) is reported as an F verdict rather than raising."""
    gather = gather or _default_gather
    host = (host or "").strip().lower().rstrip(".")
    try:
        facts = await gather(host)
    except Exception as exc:
        return TlsPosture(host=host, grade="F", signals=frozenset(),
                          findings=(f"No TLS / handshake failed: {str(exc)[:80]}",))
    facts.setdefault("host", host)
    return assess_tls(facts, now=now)


def render(p: TlsPosture) -> str:
    out = [f"[TLSCHECK] {p.host or '(host)'} — grade {p.grade}"]
    if p.findings:
        out.append("  Findings:")
        out.extend(f"    - {f}" for f in p.findings)
    else:
        out.append("  No TLS weaknesses detected")
    return "\n".join(out)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-tlscheck",
        description="Grade a host's TLS configuration (certificate, protocols, ciphers).")
    ap.add_argument("host", help="host or host:port (default port 443)")
    args = ap.parse_args(argv)
    print(render(asyncio.run(assess(args.host))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
