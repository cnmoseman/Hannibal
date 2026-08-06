"""Authorization gate for engagement phishing campaigns.

Phishing is an active, intrusive technique, so it is permitted ONLY on
pentest / red_team engagements (vuln_assessment is a passive Tier-1 ceiling) and
ONLY when the engagement carries its authorization artifacts (SOW ref, signatory,
rules-of-engagement). The gate is a pure function so it is cheap to test and can
be reused by the API, the scope check, and the UI.
"""
from src.safeguards import phishing_gate


def test_phishing_allowed_only_for_pentest_and_red_team():
    assert phishing_gate.phishing_allowed_for("pentest") is True
    assert phishing_gate.phishing_allowed_for("red_team") is True
    assert phishing_gate.phishing_allowed_for("vuln_assessment") is False


def test_phishing_allowed_defaults_to_pentest_when_type_absent():
    # Old engagement rows have no engagement_type; default is pentest (allowed).
    assert phishing_gate.phishing_allowed_for(None) is True
    assert phishing_gate.phishing_allowed_for("") is True


def test_validate_is_noop_when_no_phishing_block():
    # An engagement with no phishing activity has nothing to validate.
    assert phishing_gate.validate_phishing({"engagement_type": "pentest"}) == []
    assert phishing_gate.validate_phishing({"engagement_type": "vuln_assessment"}) == []


def _authorized_campaign_scope(engagement_type="pentest"):
    return {
        "engagement_type": engagement_type,
        "phishing": {
            "authorized": True,
            "sow_reference": "SOW-2026-0142",
            "authorized_by": "Jane Client, CISO — 2026-06-01",
            "roe_document": "data/engagements/x/roe.pdf",
            "campaigns": [{"name": "Q3 awareness", "status": "draft"}],
        },
    }


def test_campaign_blocked_on_vuln_assessment():
    scope = _authorized_campaign_scope(engagement_type="vuln_assessment")
    errors = phishing_gate.validate_phishing(scope)
    assert any("pentest or red_team" in e for e in errors)


def test_campaign_requires_authorization_artifacts():
    scope = {
        "engagement_type": "pentest",
        "phishing": {"campaigns": [{"name": "Q3 awareness"}]},  # no artifacts
    }
    errors = phishing_gate.validate_phishing(scope)
    assert any("authorized" in e for e in errors)
    assert any("sow_reference" in e for e in errors)
    assert any("roe_document" in e for e in errors)


def test_fully_authorized_campaign_on_pentest_passes():
    assert phishing_gate.validate_phishing(_authorized_campaign_scope("pentest")) == []


def test_fully_authorized_campaign_on_red_team_passes():
    assert phishing_gate.validate_phishing(_authorized_campaign_scope("red_team")) == []


# ── API enforcement ───────────────────────────────────────────────────────────
import json
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db


@pytest.fixture
def client(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    from src.api.routes.engagement import router
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _create_payload(engagement_type, phishing):
    return {
        "name": "Acme", "engagement_type": engagement_type,
        "scope": {"domains": ["acme.test"], "ips": [], "cidrs": [],
                  "engagement_type": engagement_type, "phishing": phishing},
    }


def test_api_rejects_phishing_on_vuln_assessment(client):
    phishing = {
        "authorized": True, "sow_reference": "SOW-1",
        "authorized_by": "Client CISO", "roe_document": "roe.pdf",
        "campaigns": [{"name": "c1"}],
    }
    r = client.post("/api/engagements/", json=_create_payload("vuln_assessment", phishing))
    assert r.status_code == 400
    assert "pentest or red_team" in r.json()["detail"]


def test_api_rejects_campaign_without_authorization(client):
    phishing = {"campaigns": [{"name": "c1"}]}  # no artifacts
    r = client.post("/api/engagements/", json=_create_payload("pentest", phishing))
    assert r.status_code == 400
    assert "sow_reference" in r.json()["detail"]


def test_api_accepts_authorized_campaign_on_pentest(client):
    phishing = {
        "authorized": True, "sow_reference": "SOW-1",
        "authorized_by": "Client CISO", "roe_document": "roe.pdf",
        "campaigns": [{"name": "c1", "status": "draft"}],
    }
    r = client.post("/api/engagements/", json=_create_payload("pentest", phishing))
    assert r.status_code == 201
    assert r.json()["scope"]["phishing"]["campaigns"][0]["name"] == "c1"
