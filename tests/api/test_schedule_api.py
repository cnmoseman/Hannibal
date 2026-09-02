"""TestClient tests for the scheduled-rescan API (W6). The rescan engine itself is stubbed at
the scheduler seam so POST /run does NO network — the route surface is exercised hermetically."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database, scheduler
from src.api.routes import schedule as schedule_route


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    app = FastAPI()
    app.include_router(schedule_route.router)
    return TestClient(app)


def test_default_schedule_is_disabled(client):
    r = client.get("/api/schedule/e1")
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is False                    # DEFAULT-DISABLED
    assert body["cadence_secs"] >= 60


def test_put_then_get_schedule(client):
    r = client.put("/api/schedule/e1", json={"enabled": True, "cadence_secs": 3600,
                                             "stages": ["resolve", "takeover"]})
    assert r.status_code == 200
    assert r.json()["enabled"] is True
    got = client.get("/api/schedule/e1").json()
    assert got["enabled"] is True
    assert got["cadence_secs"] == 3600
    assert got["stages"] == ["resolve", "takeover"]
    assert got["next_run_at"]                          # enabling scheduled the first run


def test_put_rejects_sub_minute_cadence(client):
    r = client.put("/api/schedule/e1", json={"enabled": True, "cadence_secs": 5})
    assert r.status_code == 400


def test_unknown_engagement_404(client):
    assert client.get("/api/schedule/nope").status_code == 404
    assert client.put("/api/schedule/nope", json={"enabled": True}).status_code == 404


def test_run_now_records_a_run_and_history(client, monkeypatch):
    # Stub the rescan engine: no network — just record a run row like the real engine would.
    async def fake_rescan(engagement_id, *, trigger="scheduled", **kw):
        with database.get_conn() as c:
            c.execute("INSERT INTO rescan_runs (engagement_id, trigger, status, started_at, "
                      "finished_at, changed_json) VALUES (?,?,?,?,?,?)",
                      (engagement_id, trigger, "ok", "t0", "t1", '["app.acme.com"]'))
        return {"status": "ok", "changed": ["app.acme.com"]}
    monkeypatch.setattr(scheduler, "run_engagement_rescan", fake_rescan)

    r = client.post("/api/schedule/e1/run")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    runs = client.get("/api/schedule/e1/runs").json()["runs"]
    assert len(runs) == 1
    assert runs[0]["trigger"] == "manual"
    assert runs[0]["status"] == "ok"
    assert runs[0]["changed_json"] == ["app.acme.com"]
