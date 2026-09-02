"""Surus route — an AI-driven, scope-gated + oath-gated loud pass driven by the L3 engine.

The deterministic scan path was retired; Surus now always runs through the autopilot engine
(`start_surus_run`), and its commands are audited under agent_name 'surus' so they surface in
the Surus report's Commands-Run section.
"""
from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import surus


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t',?, 'active','now','now')", (json.dumps({"in_scope": ["acme.com"]}),))
    app = FastAPI()
    app.include_router(surus.router)
    return TestClient(app)


OATH = "Hannibal ad portas"


# ── /run/start — the AI-driven Surus launch (the only run path) ───────────────

def test_ai_run_start_requires_oath(client):
    r = client.post("/api/surus/run/start", json={
        "engagement_id": "e1", "target": "acme.com", "mode": "webapp",
        "authorization_phrase": "wrong words"})
    assert r.status_code == 403


def test_ai_run_start_rejects_out_of_scope(client):
    r = client.post("/api/surus/run/start", json={
        "engagement_id": "e1", "target": "evil.example", "mode": "webapp",
        "authorization_phrase": OATH})
    assert r.status_code == 403


def test_ai_run_start_bad_mode_and_missing_engagement(client):
    # Bad mode is rejected up front (400); a missing engagement 404s after the oath passes.
    assert client.post("/api/surus/run/start", json={
        "engagement_id": "e1", "target": "acme.com", "mode": "nope",
        "authorization_phrase": OATH}).status_code == 400
    assert client.post("/api/surus/run/start", json={
        "engagement_id": "x", "target": "acme.com", "mode": "vuln",
        "authorization_phrase": OATH}).status_code == 404


def test_ai_run_start_launches_engine(client, monkeypatch):
    called = {}

    class _Run:
        status = type("S", (), {"value": "running"})()

    def _fake_start(eid, target, mode):
        called.update({"eid": eid, "target": target, "mode": mode})
        return ("run-xyz", _Run())

    monkeypatch.setattr("src.autopilot.manager.start_surus_run", _fake_start)
    r = client.post("/api/surus/run/start", json={
        "engagement_id": "e1", "target": "acme.com", "mode": "webapp",
        "authorization_phrase": OATH})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["run_id"] == "run-xyz" and body["status"] == "running"
    assert called == {"eid": "e1", "target": "acme.com", "mode": "webapp"}


def test_ai_run_start_oath_tolerates_case_and_whitespace(client, monkeypatch):
    class _Run:
        status = type("S", (), {"value": "running"})()
    monkeypatch.setattr("src.autopilot.manager.start_surus_run",
                        lambda *a, **k: ("rid", _Run()))
    r = client.post("/api/surus/run/start", json={
        "engagement_id": "e1", "target": "acme.com", "mode": "vuln",
        "authorization_phrase": "  hannibal   AD PORTAS "})
    assert r.status_code == 200


# ── the clean fix: Surus commands are audited under agent_name 'surus' ────────

def test_make_provider_execute_tags_agent_name(monkeypatch):
    """The provider records commands under the agent_name passed in — 'surus' for a Surus run,
    the default 'autopilot' otherwise. This is what makes the Surus report's Commands-Run
    section (agent_name LIKE 'surus%') capture an AI-driven Surus pass."""
    seen = []

    class FakeProvider:
        async def stream_command(self, command, engagement_id, agent_name, scope_json, **kw):
            seen.append(agent_name)
            yield "output [exit code: 0]"

    monkeypatch.setattr("src.autopilot.runner.get_execution_provider", lambda: FakeProvider())
    from src.autopilot.runner import make_provider_execute

    asyncio.run(make_provider_execute("e1", {}, agent_name="surus")("nikto -h acme.com"))
    asyncio.run(make_provider_execute("e1", {})("nmap acme.com"))   # default
    assert seen == ["surus", "autopilot"]


def test_start_run_forwards_agent_name(monkeypatch):
    """RunManager.start_run threads agent_name down to make_provider_execute, and
    start_surus_run pins it to 'surus'."""
    captured = {}

    monkeypatch.setattr("src.autopilot.manager.make_provider_execute",
                        lambda eid, scope, agent_name="autopilot": captured.update(agent_name=agent_name))
    monkeypatch.setattr("src.autopilot.manager.make_llm_selector", lambda *a, **k: None)
    monkeypatch.setattr("src.autopilot.manager.build_run_config",
                        lambda *a, **k: type("C", (), {"target": "t", "engagement_type": "pentest",
                                                       "deterministic_chaining": True})())
    monkeypatch.setattr("src.autopilot.manager.create_run_record", lambda *a, **k: "rid")
    monkeypatch.setattr("src.autopilot.manager.AutopilotRun", lambda *a, **k: object())

    from src.autopilot.manager import manager
    manager.start_run("e1", {}, agent_name="surus")
    assert captured["agent_name"] == "surus"

    manager.start_run("e1", {})   # default
    assert captured["agent_name"] == "autopilot"
