"""Admin operator management (named lead auth): POST/GET /admin/operators.

Covers lead auth, token issuance, the full lead->operator handoff (issue token ->
redeem at /v1/enroll), input validation, and the roster. MemoryStore + a fake
signer; no step-ca.
"""

from __future__ import annotations

import base64
import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from command_post.signer_client import SignedCert  # noqa: E402

_FAKE_CERT = ("-----BEGIN CERTIFICATE-----\n"
              + base64.b64encode(b"carol-leaf-der").decode() + "\n"
              + "-----END CERTIFICATE-----\n")
_FAKE_CA = ("-----BEGIN CERTIFICATE-----\n"
            + base64.b64encode(b"ca").decode() + "\n-----END CERTIFICATE-----\n")
_CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB...\n-----END CERTIFICATE REQUEST-----\n"

_LEAD = ("alice-lead", "lead-pw")


class _FakeSigner:
    def sign(self, csr_pem: str, operator_id: str) -> SignedCert:
        return SignedCert(cert_pem=_FAKE_CERT, ca_pem=_FAKE_CA)


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "alice-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    c.app.state.signer = _FakeSigner()
    return c


def test_issue_token_requires_lead_auth(monkeypatch):
    c = _client(monkeypatch)
    body = {"operator_id": "carol", "engagements": ["eng-1"]}
    assert c.post("/admin/operators", json=body).status_code == 401
    assert c.post("/admin/operators", json=body, auth=("alice-lead", "wrong")).status_code == 401
    # The shared viewer cred is NOT a lead.
    assert c.post("/admin/operators", json=body, auth=("admin", "changeme")).status_code == 401


def test_lead_issues_token_then_operator_enrolls(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/operators",
               json={"operator_id": "carol", "engagements": ["eng-1", "eng-2"]},
               auth=_LEAD)
    assert r.status_code == 201, r.text
    tok = r.json()["token"]
    assert tok and r.json()["operator_id"] == "carol"

    # The operator redeems exactly that token — full lead -> operator handoff.
    r2 = c.post("/v1/enroll", json={"token": tok, "csr": _CSR})
    assert r2.status_code == 200, r2.text
    store = c.app.state.store
    assert store.is_enrolled("carol", "eng-1") is True
    assert store.is_enrolled("carol", "eng-2") is True


def test_issue_token_validates_operator_id_and_engagements(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/admin/operators", json={"operator_id": "bad id", "engagements": []},
                  auth=_LEAD).status_code == 400
    assert c.post("/admin/operators", json={"operator_id": "carol", "engagements": "eng-1"},
                  auth=_LEAD).status_code == 400
    assert c.post("/admin/operators", json={"operator_id": "carol", "engagements": [""]},
                  auth=_LEAD).status_code == 400


def test_roster_lists_enrolled_operators(monkeypatch):
    c = _client(monkeypatch)
    # Nobody yet.
    assert c.get("/admin/operators", auth=_LEAD).json()["operators"] == []
    assert c.get("/admin/operators").status_code == 401  # roster is lead-gated too
    # Issue + enroll carol, then she shows up.
    tok = c.post("/admin/operators", json={"operator_id": "carol", "engagements": ["eng-1"]},
                 auth=_LEAD).json()["token"]
    c.post("/v1/enroll", json={"token": tok, "csr": _CSR})
    roster = c.get("/admin/operators", auth=_LEAD).json()["operators"]
    assert [o["id"] for o in roster] == ["carol"]
    assert roster[0]["engagements"] == ["eng-1"]
