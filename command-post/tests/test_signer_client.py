"""CP-side client for the CSR-signing sidecar.

These tests drive the seam /v1/enroll depends on WITHOUT a network or step-ca: a
fake transport stands in for the sidecar. They pin the contract (bearer auth,
request shape, response parsing) and the default-deny failure modes. The signer
SERVICE itself (which runs `step ca sign`) is exercised by the docker e2e.
"""

from __future__ import annotations

import pytest

from command_post.signer_client import SignedCert, SignerClient, SignerError


def _ok_transport(expected_token="s3cret"):
    """A fake sidecar: records the call, returns a signed cert on good auth."""
    seen = {}

    def transport(path, payload, token):
        seen["path"] = path
        seen["payload"] = payload
        seen["token"] = token
        if token != expected_token:
            return 401, {"error": "unauthorized"}
        return 200, {"cert": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----",
                     "ca": "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----"}

    transport.seen = seen
    return transport


def test_sign_happy_path_sends_bearer_and_parses_cert():
    t = _ok_transport()
    c = SignerClient("http://signer:9001", "s3cret", _transport=t)
    out = c.sign("-----BEGIN CERTIFICATE REQUEST-----\ncsr\n-----END CERTIFICATE REQUEST-----",
                 "alice")
    assert isinstance(out, SignedCert)
    assert "leaf" in out.cert_pem and "ca" in out.ca_pem
    # Contract: POST /sign with the CSR + operator_id, bearer token forwarded.
    assert t.seen["path"] == "/sign"
    assert t.seen["payload"]["operator_id"] == "alice"
    assert "csr" in t.seen["payload"]["csr"].lower() or "REQUEST" in t.seen["payload"]["csr"]
    assert t.seen["token"] == "s3cret"


def test_sign_requires_csr_and_operator():
    c = SignerClient("http://signer:9001", "s3cret", _transport=_ok_transport())
    with pytest.raises(SignerError):
        c.sign("", "alice")
    with pytest.raises(SignerError):
        c.sign("csr", "")


def test_sign_raises_on_auth_failure():
    # Client is configured with the WRONG shared secret -> sidecar 401 -> SignerError.
    c = SignerClient("http://signer:9001", "wrong", _transport=_ok_transport("s3cret"))
    with pytest.raises(SignerError):
        c.sign("csr", "alice")


def test_sign_raises_on_malformed_response():
    def bad(path, payload, token):
        return 200, {"unexpected": "shape"}   # no cert/ca

    c = SignerClient("http://signer:9001", "s3cret", _transport=bad)
    with pytest.raises(SignerError):
        c.sign("csr", "alice")


def test_sign_raises_on_non_200():
    def five_hundred(path, payload, token):
        return 500, {"error": "step ca sign failed"}

    c = SignerClient("http://signer:9001", "s3cret", _transport=five_hundred)
    with pytest.raises(SignerError):
        c.sign("csr", "alice")
