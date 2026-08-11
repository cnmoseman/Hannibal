"""POST /v1/enroll — the operator self-enrollment redemption path.

The ONE pre-cert endpoint: no client cert, gated only by a one-time token. It
validates + atomically claims the token, hands the CSR to the signer (faked here),
records the returned cert's fingerprint via the trust store, and returns {cert, ca}.
These tests use MemoryStore + a fake signer, so no step-ca / network. The real
signer + nginx pre-cert wiring are covered by the docker e2e.
"""

from __future__ import annotations

import base64
import importlib

import pytest

from core.enrollment import DEFAULT_TTL_SECONDS, hash_token  # noqa: F401

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from command_post.mtls import _fingerprint_from_pem  # noqa: E402
from command_post.signer_client import SignedCert, SignerError  # noqa: E402

# A PEM whose body is valid base64, so _fingerprint_from_pem yields a stable fp
# (the fake signer doesn't need a real X.509 cert for the CP's fingerprinting).
_FAKE_DER = b"fake-operator-leaf-der"
_FAKE_CERT = ("-----BEGIN CERTIFICATE-----\n"
              + base64.b64encode(_FAKE_DER).decode() + "\n"
              + "-----END CERTIFICATE-----\n")
_FAKE_CA = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(b"ca").decode() + "\n-----END CERTIFICATE-----\n"
_EXPECTED_FP = _fingerprint_from_pem(_FAKE_CERT)


class _FakeSigner:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[tuple[str, str]] = []

    def sign(self, csr_pem: str, operator_id: str) -> SignedCert:
        self.calls.append((csr_pem, operator_id))
        if self.fail:
            raise SignerError("signer down")
        return SignedCert(cert_pem=_FAKE_CERT, ca_pem=_FAKE_CA)


def _client(monkeypatch, *, signer_fail: bool = False) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    c.app.state.signer = _FakeSigner(fail=signer_fail)
    return c


def _seed_token(c: TestClient, plaintext: str, operator_id: str, engagements, *,
                expires_at: str = "2999-01-01T00:00:00+00:00") -> None:
    c.app.state.store.create_enrollment_token(
        hash_token(plaintext), operator_id, engagements, expires_at, created_by="lead")


_CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBogIB...\n-----END CERTIFICATE REQUEST-----\n"


def test_enroll_redeems_token_and_trusts_operator(monkeypatch):
    c = _client(monkeypatch)
    _seed_token(c, "join-abc", "carol", ["eng-1", "eng-2"])
    r = c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["cert"] == _FAKE_CERT and body["ca"] == _FAKE_CA
    # The operator is now live: its cert fp is trusted and its engagements enrolled.
    store = c.app.state.store
    assert store.is_trusted_fingerprint(_EXPECTED_FP) is True
    assert store.is_enrolled("carol", "eng-1") is True
    assert store.is_enrolled("carol", "eng-2") is True
    # The signer was asked to sign for the TOKEN's operator id, not anything client-supplied.
    assert c.app.state.signer.calls == [(_CSR, "carol")]


def test_enroll_is_single_use(monkeypatch):
    c = _client(monkeypatch)
    _seed_token(c, "join-abc", "carol", ["eng-1"])
    assert c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR}).status_code == 200
    # Second redemption of the same token is refused.
    assert c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR}).status_code in (403, 409)


def test_enroll_rejects_unknown_token(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/enroll", json={"token": "nope", "csr": _CSR}).status_code == 403


def test_enroll_rejects_expired_token(monkeypatch):
    c = _client(monkeypatch)
    _seed_token(c, "old", "carol", ["eng-1"], expires_at="2000-01-01T00:00:00+00:00")
    assert c.post("/v1/enroll", json={"token": "old", "csr": _CSR}).status_code == 403


def test_enroll_requires_token_and_csr(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/enroll", json={"csr": _CSR}).status_code == 400
    assert c.post("/v1/enroll", json={"token": "x"}).status_code == 400


def test_enroll_signer_failure_releases_token_for_retry(monkeypatch):
    c = _client(monkeypatch, signer_fail=True)
    _seed_token(c, "join-abc", "carol", ["eng-1"])
    # Signer down -> 502, and the operator is NOT trusted...
    assert c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR}).status_code == 502
    assert c.app.state.store.is_trusted_fingerprint(_EXPECTED_FP) is False
    # ...and the one-time token was released, so a retry (signer back up) still works.
    c.app.state.signer = _FakeSigner(fail=False)
    assert c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR}).status_code == 200


def test_enroll_audit_failure_still_delivers_cert(monkeypatch):
    # Review fix: once add_operator has durably trusted the cert, a failure of the
    # SECONDARY audit write must NOT withhold the cert or release the token — else a
    # retry mints a second trusted cert under a new fingerprint while the first stays
    # trusted-but-undelivered. The audit is best-effort; the enrollment still succeeds.
    c = _client(monkeypatch)
    _seed_token(c, "join-abc", "carol", ["eng-1"])
    appmod = importlib.import_module("command_post.app")

    def _boom(*a, **k):
        raise RuntimeError("audit chain write failed")

    monkeypatch.setattr(appmod.audit, "append", _boom)
    r = c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR})
    assert r.status_code == 200, r.text
    assert r.json()["cert"] == _FAKE_CERT
    store = c.app.state.store
    assert store.is_trusted_fingerprint(_EXPECTED_FP) is True
    assert store.is_enrolled("carol", "eng-1") is True
    # The one-time token was CONSUMED (not released), so it cannot be redeemed again.
    monkeypatch.undo()
    assert c.post("/v1/enroll", json={"token": "join-abc", "csr": _CSR}).status_code in (403, 409)
