"""GET /v1/team-findings — the mTLS+enrollment-gated cross-operator findings read that the
bidirectional Team Findings pull consumes. Proves an enrolled operator sees a TEAMMATE's
findings (the whole point), that it is mTLS-only (not the viewer Basic surface), enrollment-
scoped, and that it carries withdrawn rows (marked) unlike the lead-facing /v1/findings.
"""
from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
_CAROL = {"x-ssl-client-fingerprint": "CCDD", "x-ssl-client-s-dn": "CN=operator:carol"}
_VIEWER = ("admin", "changeme")


def _client(monkeypatch) -> TestClient:
    # alice + bob share eng-1 (teammates); carol is only on eng-2 (the isolation probe).
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc,ccdd")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1,carol:eng-2")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _seed_alice(c: TestClient) -> None:
    """Alice reports one live finding (with enrichment data) and one she has withdrawn."""
    body = {"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp-live", "severity": "critical", "title": "SQLi", "asset": "h1",
         "source": "nuclei", "data": {"cvss": 9.8, "endpoint": "/login"}},
        {"fingerprint": "fp-gone", "severity": "high", "title": "stale XSS", "asset": "h2",
         "source": "nuclei", "withdrawn": True, "withdrawn_reason": "false_positive"},
    ]}
    assert c.post("/v1/push", headers=_ALICE, json=body).status_code == 200


def test_teammate_sees_the_rich_aggregate(monkeypatch):
    c = _client(monkeypatch)
    _seed_alice(c)
    # Bob (enrolled in eng-1, alice's teammate) pulls and sees alice's LIVE finding with the
    # full aggregate shape: reported_by attribution + folded enrichment data.
    r = c.get("/v1/team-findings", params={"engagement_id": "eng-1"}, headers=_BOB)
    assert r.status_code == 200
    body = r.json()
    live = {f["fingerprint"]: f for f in body["findings"]}["fp-live"]
    assert live["reported_by"] == ["alice"]
    assert live["severity"] == "critical" and live["asset"] == "h1"
    assert live["data"]["cvss"] == 9.8 and live["data"]["endpoint"] == "/login"
    assert "first_seen" in live and "withdrawn" in live


def test_withdrawn_findings_are_carried_marked(monkeypatch):
    # Unlike /v1/findings (which HIDES withdrawn), the operator pull carries a withdrawn finding
    # WITH withdrawn=True + reason, so the puller reconciles the retraction, not resurrects it.
    c = _client(monkeypatch)
    _seed_alice(c)
    team = c.get("/v1/team-findings", params={"engagement_id": "eng-1"}, headers=_BOB).json()
    gone = {f["fingerprint"]: f for f in team["findings"]}["fp-gone"]
    assert gone["withdrawn"] is True and gone["withdrawn_reason"] == "false_positive"
    # The lead's Basic-auth view hides it — proving the two surfaces differ as intended.
    lead = c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert "fp-gone" not in {f["fingerprint"] for f in lead["findings"]}


def test_untrusted_cert_is_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/team-findings", params={"engagement_id": "eng-1"},
              headers={"x-ssl-client-fingerprint": "ZZZZ", "x-ssl-client-s-dn": "CN=operator:mallory"})
    assert r.status_code == 403


def test_enrollment_scopes_visibility(monkeypatch):
    # Carol is enrolled only in eng-2; requesting eng-1 (a foreign engagement) is 403 — the
    # same cross-engagement isolation /v1/pull and /v1/assignments/team enforce.
    c = _client(monkeypatch)
    _seed_alice(c)
    r = c.get("/v1/team-findings", params={"engagement_id": "eng-1"}, headers=_CAROL)
    assert r.status_code == 403


def test_engagement_id_required(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/team-findings", headers=_BOB).status_code == 400


def test_data_level_engagement_isolation_and_limit_clamp(monkeypatch):
    # Beyond the enrollment AUTH gate: the endpoint must also FILTER by engagement_id at the
    # data level, and clamp an unbounded limit. bob is enrolled in BOTH engagements here, so a
    # dropped engagement filter would leak eng-2's finding into an eng-1 pull.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1|eng-2,bob:eng-1|eng-2")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    assert c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp-e1", "severity": "high", "title": "in eng1", "asset": "h1", "source": "nuclei"}]}).status_code == 200
    assert c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-2", "findings": [
        {"fingerprint": "fp-e2", "severity": "high", "title": "in eng2", "asset": "h2", "source": "nuclei"}]}).status_code == 200
    # bob pulls eng-1 -> sees ONLY eng-1's finding (data-level filter, not just the auth gate).
    r = c.get("/v1/team-findings", params={"engagement_id": "eng-1"}, headers=_BOB).json()
    assert {f["fingerprint"] for f in r["findings"]} == {"fp-e1"}
    # A huge limit is clamped (min(limit, 5000)) and returns a bounded 200, never an unbounded body.
    big = c.get("/v1/team-findings", params={"engagement_id": "eng-1", "limit": 999999}, headers=_BOB)
    assert big.status_code == 200 and big.json()["count"] == 1


def test_viewer_basic_cannot_reach_it(monkeypatch):
    # mTLS-only: presenting viewer Basic creds but NO client cert is untrusted -> 403.
    c = _client(monkeypatch)
    assert c.get("/v1/team-findings", params={"engagement_id": "eng-1"}, auth=_VIEWER).status_code == 403
    # Regression: the Basic /v1/findings surface still works for the viewer.
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_VIEWER).status_code == 200
