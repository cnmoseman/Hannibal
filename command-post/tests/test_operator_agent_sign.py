"""Phase-2 client signer for the operator_agent reference client.

Asserts the agent produces a batch ``tip_sig`` the CP verifier ACCEPTS for the matching
mTLS key/cert (round-trip against ``core.audit_sig.verify_tip_with_cert_pem``), that a
WRONG key is rejected, that signing is best-effort (None on a missing/empty input), and
that ``PushClient.push_audit`` forwards the signature in the /v1/audit body.
"""
from __future__ import annotations

import datetime

import pytest

from core import audit_sig
from core import operator_audit as OA
from operator_agent import sync as agent_sync
from operator_agent.client import PushClient

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def _make_leaf(cn: str = "operator:alice") -> tuple[bytes, bytes]:
    """(private_key_pem, cert_pem) for a self-signed ECDSA-P256 leaf."""
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            cert.public_bytes(serialization.Encoding.PEM))


def _e(ts, **kw) -> dict:
    base = {"ts": ts, "event_type": "executed", "agent_name": "recon",
            "command": "nmap x", "target": "h1", "output": "", "source_ip": "",
            "exit_code": 0}
    base.update(kw)
    return base


_ENTRIES = [_e("2026-08-17T00:00:00Z"), _e("2026-08-17T00:01:00Z", command="curl y")]


def test_build_tip_sig_round_trips_against_cp_verifier(tmp_path):
    key_pem, cert_pem = _make_leaf()
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(key_pem)

    tip_sig = agent_sync.build_tip_sig("eng-1", "alice", _ENTRIES, str(keyfile))
    assert tip_sig and tip_sig["alg"] == audit_sig.ALG_ECDSA_P256_SHA256

    tip = OA.compute_tip("eng-1", "alice", _ENTRIES)
    msg = audit_sig.canonical_tip_message("eng-1", "alice", tip.seq, tip.entry_hash)
    # The CP INGEST verifier (key from the presented leaf) accepts it.
    assert audit_sig.verify_tip_with_cert_pem(cert_pem, msg, tip_sig["sig_b64"]) is True


def test_build_tip_sig_wrong_key_is_rejected(tmp_path):
    signer_key, _signer_cert = _make_leaf()
    _other_key, other_cert = _make_leaf(cn="operator:mallory")
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(signer_key)

    tip_sig = agent_sync.build_tip_sig("eng-1", "alice", _ENTRIES, str(keyfile))
    tip = OA.compute_tip("eng-1", "alice", _ENTRIES)
    msg = audit_sig.canonical_tip_message("eng-1", "alice", tip.seq, tip.entry_hash)
    # A DIFFERENT operator's cert must not verify the signature.
    assert audit_sig.verify_tip_with_cert_pem(other_cert, msg, tip_sig["sig_b64"]) is False


def test_build_tip_sig_best_effort_none(tmp_path):
    key_pem, _cert = _make_leaf()
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(key_pem)
    # No key path -> unsigned; empty batch -> nothing to sign; missing file -> unsigned.
    assert agent_sync.build_tip_sig("eng-1", "alice", _ENTRIES, "") is None
    assert agent_sync.build_tip_sig("eng-1", "alice", [], str(keyfile)) is None
    assert agent_sync.build_tip_sig("eng-1", "alice", _ENTRIES, "/no/such/key") is None


def test_push_audit_forwards_tip_sig_in_body():
    captured: dict = {}

    class _Resp:
        status_code = 200
        content = b"{}"

        def raise_for_status(self):
            return None

        def json(self):
            return {"accepted": 2}

    class _Fake:
        def post(self, path, json):
            captured["path"] = path
            captured["json"] = json
            return _Resp()

    client = PushClient("https://cp:8443")
    client._client = _Fake()
    sig = {"alg": "ecdsa-p256-sha256", "sig_b64": "AAAA"}
    assert client.push_audit("alice", "eng-1", _ENTRIES, sig) == 2
    assert captured["path"] == "/v1/audit"
    assert captured["json"]["tip_sig"] == sig
    # Absent tip_sig -> no key in the body (unsigned push).
    client.push_audit("alice", "eng-1", _ENTRIES)
    assert "tip_sig" not in captured["json"]
