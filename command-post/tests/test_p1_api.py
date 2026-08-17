"""P1 API: read endpoints + viewer Basic auth + operator promote (mTLS/RBAC)."""

from __future__ import annotations

import importlib

import pytest

from core.fingerprint import AggFinding, Finding, merge


# ── promoted is sticky triage: a re-push must never clear it ────────────────────

def test_merge_preserves_promoted_across_repush():
    existing = {
        ("e", "fp"): AggFinding("e", "fp", "s", "low", "t", "a", {"alice"},
                                "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00",
                                {}, promoted=True),
    }
    # A newer sighting from bob updates the display fields but must keep promoted.
    f = Finding(engagement_id="e", fingerprint="fp", source="s", severity="critical",
                title="t2", asset="a", operator_id="bob",
                last_seen="2026-06-01T00:00:00+00:00")
    new_map, _delta = merge(existing, [f])
    row = new_map[("e", "fp")]
    assert row.promoted is True, "promote survives a re-push merge"
    assert row.severity == "critical", "freshest-wins still updates display fields"
    assert row.reported_by == {"alice", "bob"}


# ── endpoint tests ─────────────────────────────────────────────────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
_VIEWER = ("admin", "changeme")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-2")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _seed(c: TestClient) -> None:
    body = {"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp-crit", "severity": "critical", "title": "SQLi", "asset": "h1", "source": "nuclei"},
        {"fingerprint": "fp-high", "severity": "high", "title": "XSS", "asset": "h2", "source": "nuclei"},
    ]}
    assert c.post("/v1/push", headers=_ALICE, json=body).status_code == 200


# viewer auth ------------------------------------------------------------------

def test_findings_list_requires_viewer_auth(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/findings").status_code == 401
    assert c.get("/v1/findings", auth=_VIEWER).status_code == 200


def test_dashboard_requires_viewer_auth(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/").status_code == 401
    assert c.get("/", auth=_VIEWER).status_code == 200


def test_viewer_auth_rejects_wrong_password(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/findings", auth=("admin", "wrong")).status_code == 401


# list + filter + detail -------------------------------------------------------

def test_list_and_filter_by_severity(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    allf = c.get("/v1/findings", auth=_VIEWER).json()
    assert allf["count"] == 2
    crit = c.get("/v1/findings", params={"severity": "critical"}, auth=_VIEWER).json()
    assert crit["count"] == 1 and crit["findings"][0]["fingerprint"] == "fp-crit"


def test_get_finding_detail_and_404(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.get("/v1/findings/fp-crit", params={"engagement_id": "eng-1"}, auth=_VIEWER)
    assert r.status_code == 200 and r.json()["title"] == "SQLi"
    assert c.get("/v1/findings/nope", params={"engagement_id": "eng-1"},
                 auth=_VIEWER).status_code == 404


def test_detail_requires_engagement_id(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    assert c.get("/v1/findings/fp-crit", auth=_VIEWER).status_code == 400


# promote ----------------------------------------------------------------------

def test_promote_flow(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    E = {"engagement_id": "eng-1"}
    r = c.post("/v1/findings/fp-crit/promote", headers=_ALICE, params=E)
    assert r.status_code == 200 and r.json()["promoted"] is True
    assert c.get("/v1/findings/fp-crit", params=E, auth=_VIEWER).json()["promoted"] is True
    only = c.get("/v1/findings", params={"promoted": "true"}, auth=_VIEWER).json()
    assert only["count"] == 1 and only["findings"][0]["fingerprint"] == "fp-crit"
    assert c.post("/v1/findings/fp-crit/promote", headers=_ALICE,
                  params={**E, "promoted": "false"}).json()["promoted"] is False


def test_promote_requires_operator_cert(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.post("/v1/findings/fp-crit/promote", params={"engagement_id": "eng-1"})
    assert r.status_code == 403  # no cert identity


def test_promote_rbac_on_findings_engagement(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    # bob is trusted but enrolled only in eng-2; naming eng-1 -> not enrolled -> 403.
    r = c.post("/v1/findings/fp-crit/promote", headers=_BOB, params={"engagement_id": "eng-1"})
    assert r.status_code == 403


def test_promote_unknown_finding_404(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.post("/v1/findings/nope/promote", headers=_ALICE, params={"engagement_id": "eng-1"})
    assert r.status_code == 404


def test_promote_cross_engagement_isolation(monkeypatch):
    """HIGH regression: a shared fingerprint in two engagements must promote ONLY
    the caller's engagement row, never the other."""
    c = _client(monkeypatch)
    # Same fingerprint 'shared' under eng-1 (alice) and eng-2 (bob).
    assert c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "shared", "severity": "high", "title": "A", "asset": "h", "source": "s"}]}).status_code == 200
    assert c.post("/v1/push", headers=_BOB, json={"engagement_id": "eng-2", "findings": [
        {"fingerprint": "shared", "severity": "high", "title": "B", "asset": "h", "source": "s"}]}).status_code == 200
    # alice promotes ONLY eng-1's row.
    assert c.post("/v1/findings/shared/promote", headers=_ALICE,
                  params={"engagement_id": "eng-1"}).json()["promoted"] is True
    assert c.get("/v1/findings/shared", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()["promoted"] is True
    # eng-2's row (bob's) must be UNTOUCHED.
    assert c.get("/v1/findings/shared", params={"engagement_id": "eng-2"}, auth=_VIEWER).json()["promoted"] is False
