"""HC-side "Join a Command Post" — local CSR generation + the enroll call.

The operator holds only a one-time join token; this builds a keypair + CN-only CSR
LOCALLY (the private key never leaves the box), redeems it at the CP's /v1/enroll,
and returns the signed cert + CA to persist. A fake transport stands in for the CP
so these run without a network. CN-only is REQUIRED: the CP signer refuses a CSR
carrying any SAN.
"""

from __future__ import annotations

import pytest

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from src.team_server.enroll import JoinError, build_csr, join_command_post


def test_build_csr_is_cn_only_operator_identity():
    key_pem, csr_pem = build_csr("carol")
    assert b"BEGIN PRIVATE KEY" in key_pem
    assert "BEGIN CERTIFICATE REQUEST" in csr_pem
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "operator:carol"
    # No SANs — the CP signer rejects any dNS/IP/URI, and even a CN-echo SAN.
    with pytest.raises(x509.ExtensionNotFound):
        csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)


def test_build_csr_requires_operator_id():
    with pytest.raises(JoinError):
        build_csr("")


def _transport_ok(captured):
    def transport(url, payload):
        captured["url"] = url
        captured["payload"] = payload
        return 200, {
            "cert": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n",
            "ca": "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
            "operator_id": "carol",
        }
    return transport


def test_join_happy_path_returns_cert_key_ca():
    cap: dict = {}
    res = join_command_post("https://cp.example:8443", "carol", "join-tok",
                            transport=_transport_ok(cap))
    assert res.operator_id == "carol"
    assert "leaf" in res.cert_pem and "ca" in res.ca_pem
    assert b"BEGIN PRIVATE KEY" in res.key_pem
    # The enroll call carried the token + our locally-built CSR to /v1/enroll.
    assert cap["url"].endswith("/v1/enroll")
    assert cap["payload"]["token"] == "join-tok"
    assert "CERTIFICATE REQUEST" in cap["payload"]["csr"]


def test_join_raises_on_rejection():
    def transport(url, payload):
        return 403, {"error": "invalid or expired token"}
    with pytest.raises(JoinError):
        join_command_post("https://cp.example:8443", "carol", "bad", transport=transport)


def test_join_rejects_non_https_url():
    # The one-time token must not cross the wire in cleartext.
    with pytest.raises(JoinError):
        join_command_post("http://cp.example:8443", "carol", "tok",
                          transport=lambda url, payload: (200, {}))


def test_join_raises_when_no_cert_returned():
    def transport(url, payload):
        return 200, {"ca": "x", "operator_id": "carol"}   # missing cert
    with pytest.raises(JoinError):
        join_command_post("https://cp.example:8443", "carol", "tok", transport=transport)


def test_join_falls_back_to_provided_ca_when_response_omits_it():
    def transport(url, payload):
        return 200, {"cert": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n",
                     "operator_id": "carol"}
    res = join_command_post("https://cp.example:8443", "carol", "tok",
                            ca_pem="-----BEGIN CERTIFICATE-----\nprovided-ca\n-----END CERTIFICATE-----\n",
                            transport=transport)
    assert "provided-ca" in res.ca_pem
