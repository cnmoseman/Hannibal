"""TLS-posture grader — pure analyzers over gathered facts + injected-IO assess."""
import asyncio
from datetime import datetime, timedelta, timezone

from src.osint.tls_posture import (
    TlsPosture,
    analyze_cert,
    analyze_ciphers,
    analyze_protocols,
    assess,
    assess_tls,
    render,
)

NOW = datetime(2026, 7, 4, tzinfo=timezone.utc)


# ── protocols ─────────────────────────────────────────────────────────────────
def test_protocols_modern_clean():
    assert analyze_protocols(["TLSv1.3", "TLSv1.2"]) == set()


def test_protocols_flag_ssl3_and_legacy_tls():
    sigs = analyze_protocols(["SSLv3", "TLSv1.0", "TLSv1.2"])
    assert sigs == {"ssl3", "tls10_11"}


def test_protocols_tls11_alone():
    assert analyze_protocols(["TLSv1.1"]) == {"tls10_11"}


# ── ciphers ───────────────────────────────────────────────────────────────────
def test_ciphers_modern_clean():
    assert analyze_ciphers(["ECDHE-RSA-AES128-GCM-SHA256"]) == set()


def test_ciphers_null_anon():
    assert "null_anon_ciphers" in analyze_ciphers(["NULL-MD5", "ADH-AES256-SHA"])


def test_ciphers_rc4_des_and_cbc():
    sigs = analyze_ciphers(["RC4-SHA", "DES-CBC3-SHA"])
    assert "rc4_des_3des" in sigs and "cbc" in sigs


# ── certificate ───────────────────────────────────────────────────────────────
def _cert(**over):
    base = dict(not_after=NOW + timedelta(days=90), now=NOW, key_bits=2048,
                self_signed=False, is_wildcard=False, trusted=True)
    base.update(over)
    return analyze_cert(**base)


def test_cert_healthy_is_clean():
    assert _cert() == set()


def test_cert_expired():
    assert "expired_tls" in _cert(not_after=NOW - timedelta(days=1))


def test_cert_expiring_soon_7d():
    sigs = _cert(not_after=NOW + timedelta(days=3))
    assert "cert_lt_7d" in sigs and "cert_lt_30d" in sigs


def test_cert_expiring_30d_only():
    sigs = _cert(not_after=NOW + timedelta(days=20))
    assert "cert_lt_30d" in sigs and "cert_lt_7d" not in sigs


def test_cert_weak_rsa():
    assert "weak_rsa" in _cert(key_bits=1024)


def test_cert_self_signed():
    assert "self_signed" in _cert(self_signed=True)


def test_cert_wildcard():
    assert "wildcard_cert" in _cert(is_wildcard=True)


def test_cert_untrusted_issuer():
    assert "unknown_cert" in _cert(trusted=False)


# ── assess_tls aggregate + grade ──────────────────────────────────────────────
def test_assess_tls_clean_is_A():
    facts = dict(protocols=["TLSv1.3"], ciphers=["ECDHE-RSA-AES128-GCM-SHA256"],
                 not_after=NOW + timedelta(days=200), key_bits=2048,
                 self_signed=False, is_wildcard=False, trusted=True)
    p = assess_tls(facts, now=NOW)
    assert p.grade == "A" and p.signals == frozenset() and p.findings == ()


def test_assess_tls_broken_is_F():
    facts = dict(protocols=["SSLv3"], ciphers=["NULL-MD5"],
                 not_after=NOW - timedelta(days=5), key_bits=1024,
                 self_signed=True, is_wildcard=False, trusted=False)
    p = assess_tls(facts, now=NOW)
    assert p.grade == "F"
    assert {"ssl3", "null_anon_ciphers", "expired_tls", "weak_rsa",
            "self_signed"} <= p.signals


# ── async assess (injected gather) ────────────────────────────────────────────
def test_assess_uses_injected_gather():
    async def _gather(host):
        return dict(protocols=["TLSv1.0"], ciphers=["RC4-SHA"],
                    not_after=NOW + timedelta(days=90), key_bits=2048,
                    self_signed=False, is_wildcard=False, trusted=True)

    p = asyncio.run(assess("host.example.com", gather=_gather, now=NOW))
    assert isinstance(p, TlsPosture) and p.host == "host.example.com"
    assert "tls10_11" in p.signals and "rc4_des_3des" in p.signals


def test_assess_gather_failure_is_graceful():
    async def _boom(host):
        raise RuntimeError("handshake failed")

    p = asyncio.run(assess("dead.example.com", gather=_boom, now=NOW))
    assert p.grade == "F" and any("handshake" in f.lower() or "unreach" in f.lower()
                                  or "no tls" in f.lower() for f in p.findings)


# ── render ────────────────────────────────────────────────────────────────────
def test_render_has_host_and_grade():
    facts = dict(protocols=["TLSv1.3"], ciphers=[], not_after=NOW + timedelta(days=90),
                 key_bits=2048, self_signed=False, is_wildcard=False, trusted=True)
    p = assess_tls({**facts, "host": "x.com"}, now=NOW)
    out = render(p)
    assert "[TLSCHECK]" in out and p.grade in out
