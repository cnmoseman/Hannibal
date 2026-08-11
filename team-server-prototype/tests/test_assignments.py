"""Assignments — the lead directs (POST /admin/assignments), the operator sees and
advances only their OWN (GET/PATCH /v1/assignments over mTLS). MemoryStore.
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "bbcc", "x-ssl-client-s-dn": "CN=operator:bob"}
_EVE = {"x-ssl-client-fingerprint": "zzzz", "x-ssl-client-s-dn": "CN=operator:eve"}
_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _assign(c, operator_id="alice", **kw):
    body = {"operator_id": operator_id, "engagement_id": "eng-1",
            "target_type": "cve", "target_value": "CVE-2021-26855"}
    body.update(kw)
    return c.post("/admin/assignments", json=body, auth=_LEAD)


def test_lead_creates_assignment(monkeypatch):
    c = _client(monkeypatch)
    r = _assign(c, note="check exchange")
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["operator_id"] == "alice" and a["target_value"] == "CVE-2021-26855"
    assert a["status"] == "assigned" and a["assigned_by"] == "lead-user"
    assert a["note"] == "check exchange"


def test_create_requires_lead_and_valid_fields(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/admin/assignments", json={"operator_id": "alice", "engagement_id": "eng-1",
                                              "target_type": "cve", "target_value": "x"}).status_code == 401
    assert _assign(c, target_type="banana").status_code == 400
    assert _assign(c, operator_id="bad id").status_code == 400
    assert c.post("/admin/assignments", json={"operator_id": "alice", "engagement_id": "eng-1",
                                              "target_type": "cve"}, auth=_LEAD).status_code == 400


def test_assign_rejects_unenrolled_engagement(monkeypatch):
    c = _client(monkeypatch)
    # alice is enrolled in eng-1 (RBAC), not eng-99 -> assigning there is refused.
    r = _assign(c, operator_id="alice", engagement_id="eng-99")
    assert r.status_code == 409


def test_operator_status_cannot_go_back_to_assigned(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice").json()["id"]
    c.patch(f"/v1/assignments/{aid}", json={"status": "done"}, headers=_ALICE)
    # An operator may advance/reopen (in_progress|done) but never set 'assigned'.
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "assigned"},
                   headers=_ALICE).status_code == 400
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "in_progress"},
                   headers=_ALICE).status_code == 200


def test_operator_sees_only_their_own(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice", target_value="CVE-1")
    _assign(c, operator_id="bob", target_value="CVE-2")
    alice = c.get("/v1/assignments", headers=_ALICE).json()["assignments"]
    assert [a["target_value"] for a in alice] == ["CVE-1"]
    bob = c.get("/v1/assignments", headers=_BOB).json()["assignments"]
    assert [a["target_value"] for a in bob] == ["CVE-2"]


def test_operator_read_requires_trusted_cert(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/assignments").status_code == 403          # no client cert
    assert c.get("/v1/assignments", headers=_EVE).status_code == 403  # untrusted fp


def test_operator_updates_only_own_status(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice").json()["id"]
    r = c.patch(f"/v1/assignments/{aid}", json={"status": "in_progress"}, headers=_ALICE)
    assert r.status_code == 200 and r.json()["status"] == "in_progress"
    # bob cannot advance alice's assignment
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "done"}, headers=_BOB).status_code == 404
    # invalid status rejected
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "nope"}, headers=_ALICE).status_code == 400


def test_lead_lists_and_filters(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice")
    _assign(c, operator_id="bob")
    all_a = c.get("/admin/assignments", auth=_LEAD).json()["assignments"]
    assert len(all_a) == 2
    alice_only = c.get("/admin/assignments", params={"operator_id": "alice"}, auth=_LEAD).json()["assignments"]
    assert len(alice_only) == 1 and alice_only[0]["operator_id"] == "alice"
    assert c.get("/admin/assignments").status_code == 401


def test_assignment_annotates_coverage_metrics(monkeypatch):
    # End-to-end Phase 3: alice pushes a finding on 1.1.1.1, the lead assigns her to
    # it, and /v1/metrics badges her onto the asset + reports her in coverage. (A lead
    # is also a viewer, so _LEAD auth reaches the metrics read.)
    c = _client(monkeypatch)
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "critical", "title": "RCE",
         "asset": "1.1.1.1", "source": "nuclei"}]})
    r = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1")
    assert r.status_code == 201, r.text
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    top = {a["asset"]: a for a in m["top_assets"]}
    assert top["1.1.1.1"]["operators"] == ["alice"]
    assert m["coverage"]["by_operator"][0]["operator"] == "alice"
    assert m["coverage"]["assigned_assets"] == 1
