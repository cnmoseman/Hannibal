"""Methodology gate API: generate → submit(review) → approve, and the run gate.

The LLM is stubbed (the generate call returns methodology text; the review call —
identified by its STRICT-JSON system prompt — returns a canned verdict). The
autonomous-run upstream gates (scope, auth phrase, run manager) are stubbed so the
tests isolate the methodology precondition.
"""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage

import src.database as db
import src.llm.provider as prov
from src.api.routes import auto as auto_mod
from src.api.routes.auto import router

CONFIG = {"type": "webapp", "name": "Acme Web", "objectives": "find authz flaws",
          "in_scope": ["acme.com"], "out_of_scope": ["admin.acme.com"], "bounds": {"intensity": "safe"}}


class _StubModel:
    """Returns methodology text for generation; a canned JSON verdict for review."""
    def __init__(self, review_verdict: dict):
        self._verdict = review_verdict

    def invoke(self, msgs):
        system = msgs[0].content
        if "STRICT JSON" in system:                      # the review call
            return AIMessage(content=json.dumps(self._verdict))
        return AIMessage(content="# Methodology\n## 1. Recon\n## 2. Testing\n## 3. Reporting")


@pytest.fixture
def client(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E',?,'active','now','now')",
                  (json.dumps({"domains": ["acme.com"], "engagement_type": "web_app"}),))
    # default review verdict = pass; individual tests can swap it
    holder = {"verdict": {"approved": True, "issues": []}}
    monkeypatch.setattr(prov, "get_chat_model", lambda *a, **k: _StubModel(holder["verdict"]))
    app = FastAPI()
    app.include_router(router)
    c = TestClient(app)
    c.verdict = holder            # type: ignore[attr-defined]
    return c


def test_get_before_generate_is_none(client):
    r = client.get("/api/auto/methodology/e1")
    assert r.status_code == 200
    assert r.json()["status"] == "none"          # UI shows the generate intro, not an empty draft


def test_generate_creates_draft(client):
    r = client.post("/api/auto/methodology/generate", json={**CONFIG, "engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "draft"
    assert "Methodology" in body["content"]


def test_submit_passing_review_reaches_ai_approved(client):
    client.post("/api/auto/methodology/generate", json={**CONFIG, "engagement_id": "e1"})
    client.verdict["verdict"] = {"approved": True, "issues": []}
    r = client.post("/api/auto/methodology/e1/submit",
                    json={**CONFIG, "engagement_id": "e1", "content": "# edited plan"})
    body = r.json()
    assert body["status"] == "ai_approved"
    assert body["review"]["approved"] is True


def test_submit_failing_review_requests_changes(client):
    client.post("/api/auto/methodology/generate", json={**CONFIG, "engagement_id": "e1"})
    client.verdict["verdict"] = {"approved": False, "issues": ["missing recon phase"]}
    r = client.post("/api/auto/methodology/e1/submit",
                    json={**CONFIG, "engagement_id": "e1", "content": "thin"})
    body = r.json()
    assert body["status"] == "changes_requested"
    assert "missing recon phase" in body["review"]["issues"]


def test_approve_only_after_ai_pass(client):
    client.post("/api/auto/methodology/generate", json={**CONFIG, "engagement_id": "e1"})
    # straight approve from draft → 409
    assert client.post("/api/auto/methodology/e1/approve").status_code == 409
    # pass review, then approve
    client.verdict["verdict"] = {"approved": True, "issues": []}
    client.post("/api/auto/methodology/e1/submit",
                json={**CONFIG, "engagement_id": "e1", "content": "# good plan"})
    r = client.post("/api/auto/methodology/e1/approve")
    assert r.status_code == 200
    assert r.json()["status"] == "approved"


def test_run_start_blocked_until_methodology_approved(client, monkeypatch):
    # Stub the upstream run gates so only the methodology precondition decides.
    class _Prev:
        in_scope, scope_reason, target = True, "ok", "acme.com"
    monkeypatch.setattr(auto_mod, "build_preview", lambda *a, **k: _Prev())
    monkeypatch.setattr(auto_mod, "authorize_phrase", lambda *a, **k: True)

    start = {"engagement_id": "e1", "authorization_phrase": "x"}
    # not approved yet → 403 with the methodology message
    r = client.post("/api/auto/run/start", json=start)
    assert r.status_code == 403
    assert "methodology not approved" in r.json()["detail"]

    # approve the methodology
    client.post("/api/auto/methodology/generate", json={**CONFIG, "engagement_id": "e1"})
    client.verdict["verdict"] = {"approved": True, "issues": []}
    client.post("/api/auto/methodology/e1/submit",
                json={**CONFIG, "engagement_id": "e1", "content": "# good"})
    client.post("/api/auto/methodology/e1/approve")

    class _Run:
        class status: value = "running"
    monkeypatch.setattr(auto_mod.manager, "start_run", lambda *a, **k: ("rid", _Run()))
    r = client.post("/api/auto/run/start", json=start)
    assert r.status_code == 200
    assert r.json()["run_id"] == "rid"
