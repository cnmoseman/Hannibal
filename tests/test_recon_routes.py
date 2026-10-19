"""Recon Engine P2.3b — the run-start route (POST /api/recon/run/start).

Validates engagement existence, the one-run-per-engagement guard (409), and that the dial/cap
fall back to the configured recon defaults. The engagement DB check, the manager and
start_recon_run are monkeypatched so the test stays offline.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.recon as recon_mod
from src.api.routes.recon import router
from src.recon.autonomy import Autonomy
from src.recon.manager import ReconRun, ReconRunActive


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _run(level=Autonomy.AUTO_WITHIN_SCOPE, top_n=5):
    return ReconRun(run_id="r1", engagement_id="eng-1", level=level, select_top_n=top_n)


def test_start_400_missing_target(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    r = _client().post("/api/recon/run/start", json={"engagement_id": "eng-1"})   # no target
    assert r.status_code == 400
    assert "target" in r.json()["detail"]


def test_start_404_unknown_engagement(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: False)
    r = _client().post("/api/recon/run/start", json={"engagement_id": "nope", "target": "ex.com"})
    assert r.status_code == 404


def test_start_409_names_the_active_run_for_recovery(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    def _already_active(*a, **k):
        raise ReconRunActive("run-xyz")     # atomic start refuses a second concurrent run
    monkeypatch.setattr(recon_mod, "start_recon_run", _already_active)
    r = _client().post("/api/recon/run/start", json={"engagement_id": "eng-1", "target": "ex.com"})
    assert r.status_code == 409
    assert "run-xyz" in r.json()["detail"]  # names the run so the operator can halt/resume it


def test_start_creates_run_with_explicit_dial(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    created = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n):
        created.update(engagement_id=engagement_id, target=target,
                       autonomy=autonomy, select_top_n=select_top_n)
        return _run(level=Autonomy.AUTO_WITHIN_SCOPE, top_n=select_top_n)
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "ex.com",
        "autonomy": "auto-within-scope", "select_top_n": 5})
    assert r.status_code == 200
    body = r.json()
    assert body == {"run_id": "r1", "status": "running", "autonomy": "auto-within-scope"}
    assert created["autonomy"] == "auto-within-scope"   # explicit dial passed through
    assert created["select_top_n"] == 5
    assert created["target"] == "ex.com"


def test_start_defaults_dial_and_cap_from_config(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)

    class _Recon:
        autonomy = "approve-per-phase"
        select_top_n = 10

    class _Cfg:
        recon = _Recon()

    monkeypatch.setattr("src.config.get_config", lambda: _Cfg())
    seen = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n):
        seen.update(autonomy=autonomy, select_top_n=select_top_n)
        return _run(level=Autonomy.APPROVE_PER_PHASE, top_n=select_top_n)
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={"engagement_id": "eng-1", "target": "ex.com"})
    assert r.status_code == 200
    assert seen == {"autonomy": "approve-per-phase", "select_top_n": 10}   # from config, not the body


# ── GET /api/recon/runs/{engagement_id}: the Recon Report gate ───────────────────

def test_list_recon_runs_returns_trimmed_summaries(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    # get_recon_runs rows carry more columns; the endpoint trims to the display fields only.
    monkeypatch.setattr(recon_mod, "get_recon_runs", lambda e: [
        {"id": "r2", "target": "acme.com", "autonomy": "auto-within-scope", "status": "done",
         "started_at": "2026-10-19T10:00:00Z", "finished_at": "2026-10-19T10:05:00Z", "kind": "recon"},
        {"id": "r1", "target": "acme-old.com", "autonomy": "approve-per-phase", "status": "halted",
         "started_at": "2026-10-18T09:00:00Z", "finished_at": None, "kind": "recon"},
    ])
    r = _client().get("/api/recon/runs/eng-1")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 2
    assert body["runs"][0] == {"target": "acme.com", "autonomy": "auto-within-scope",
                               "status": "done", "started_at": "2026-10-19T10:00:00Z",
                               "finished_at": "2026-10-19T10:05:00Z"}   # 'id'/'kind' trimmed out
    assert body["runs"][1]["finished_at"] is None   # an in-flight/halted run has no finish time


def test_list_recon_runs_404_unknown_engagement(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: False)
    r = _client().get("/api/recon/runs/nope")
    assert r.status_code == 404   # distinguishes 'no such engagement' from an empty run list


def test_list_recon_runs_empty_is_count_zero(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    monkeypatch.setattr(recon_mod, "get_recon_runs", lambda e: [])
    r = _client().get("/api/recon/runs/eng-1")
    assert r.status_code == 200
    assert r.json() == {"runs": [], "count": 0}   # engagement exists but nothing has run → gate closed
