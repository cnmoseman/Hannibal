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
from src.autopilot.gate import AUTHORIZATION_PHRASE
from src.recon.autonomy import Autonomy
from src.recon.manager import ReconRun, ReconRunActive

OATH = AUTHORIZATION_PHRASE   # the typed oath the start route now enforces server-side


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _allow_scope(monkeypatch) -> None:
    """Default the scope gate open for tests that aren't exercising it (so an active run reaches
    start_recon_run). Scope-specific tests override this."""
    monkeypatch.setattr(recon_mod, "_target_in_scope", lambda e, t: True)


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


def test_start_403_without_oath(monkeypatch):
    # The oath gates the WHOLE run server-side (not just the UI). Engagement exists + target set,
    # but no phrase → 403 before any run is created.
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    _allow_scope(monkeypatch)
    called = []
    monkeypatch.setattr(recon_mod, "start_recon_run", lambda *a, **k: called.append(1))
    r = _client().post("/api/recon/run/start", json={"engagement_id": "eng-1", "target": "ex.com"})
    assert r.status_code == 403
    assert "oath" in r.json()["detail"].lower()
    assert called == []                     # no run started without the oath


def test_start_403_out_of_scope_active(monkeypatch):
    # An ACTIVE run must be inside the engagement's authorized scope (it sends packets).
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    monkeypatch.setattr(recon_mod, "_target_in_scope", lambda e, t: False)
    called = []
    monkeypatch.setattr(recon_mod, "start_recon_run", lambda *a, **k: called.append(1))
    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "evil.com", "authorization_phrase": OATH})
    assert r.status_code == 403
    assert "scope" in r.json()["detail"].lower()
    assert called == []


def test_start_passive_run_is_scope_exempt(monkeypatch):
    # A PASSIVE run sends no target traffic (ADR R2), so the scope gate is NOT consulted — only the
    # oath. An out-of-scope target still starts a passive run.
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    def _scope_must_not_be_called(e, t):
        raise AssertionError("passive runs must not hit the scope gate")
    monkeypatch.setattr(recon_mod, "_target_in_scope", _scope_must_not_be_called)
    monkeypatch.setattr(recon_mod, "start_recon_run",
                        lambda *a, **k: _run(level=Autonomy.APPROVE_PER_PHASE))
    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "out-of-scope.com",
        "authorization_phrase": OATH, "passive_only": True})
    assert r.status_code == 200


def test_start_409_names_the_active_run_for_recovery(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    _allow_scope(monkeypatch)
    def _already_active(*a, **k):
        raise ReconRunActive("run-xyz")     # atomic start refuses a second concurrent run
    monkeypatch.setattr(recon_mod, "start_recon_run", _already_active)
    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "ex.com", "authorization_phrase": OATH})
    assert r.status_code == 409
    assert "run-xyz" in r.json()["detail"]  # names the run so the operator can halt/resume it


def test_start_creates_run_with_explicit_dial(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    _allow_scope(monkeypatch)
    created = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n, passive_only=False):
        created.update(engagement_id=engagement_id, target=target,
                       autonomy=autonomy, select_top_n=select_top_n, passive_only=passive_only)
        return _run(level=Autonomy.AUTO_WITHIN_SCOPE, top_n=select_top_n)
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "ex.com", "authorization_phrase": OATH,
        "autonomy": "auto-within-scope", "select_top_n": 5})
    assert r.status_code == 200
    body = r.json()
    assert body == {"run_id": "r1", "status": "running", "autonomy": "auto-within-scope"}
    assert created["autonomy"] == "auto-within-scope"   # explicit dial passed through
    assert created["select_top_n"] == 5
    assert created["target"] == "ex.com"
    assert created["passive_only"] is False   # defaults off — a full passive+active run


def test_start_passive_only_passthrough(monkeypatch):
    # The ReconRunner's "autonomous passive" mode: the flag reaches start_recon_run so the manager
    # runs only the passive FRONT phase and never enters the active funnel (ADR R2 — zero traffic).
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    _allow_scope(monkeypatch)
    seen = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n, passive_only=False):
        seen.update(passive_only=passive_only)
        return _run()
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "ex.com",
        "authorization_phrase": OATH, "passive_only": True})
    assert r.status_code == 200
    assert seen["passive_only"] is True   # the mode flag threads through to the run


def test_start_trims_target_at_the_boundary(monkeypatch):
    # A padded target passes the non-empty check but must be trimmed before it's scope-checked,
    # persisted and seeded — otherwise ' ex.com ' is stored/displayed verbatim in the run record and
    # osint_runs rows (CLAUDE.md: validate input at the boundary).
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    scoped = {}
    monkeypatch.setattr(recon_mod, "_target_in_scope",
                        lambda e, t: scoped.update(target=t) or True)
    seen = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n, passive_only=False):
        seen.update(target=target)
        return _run()
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "  ex.com  ", "authorization_phrase": OATH})
    assert r.status_code == 200
    assert scoped["target"] == "ex.com"   # scope gate sees the trimmed apex
    assert seen["target"] == "ex.com"     # and so does the run (record + seed)


def test_start_400_on_whitespace_only_target(monkeypatch):
    # A target that is only whitespace is empty once trimmed → the same 400 as a missing target,
    # not a run seeded from "".
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "   ", "authorization_phrase": OATH})
    assert r.status_code == 400
    assert "target" in r.json()["detail"]


def test_start_defaults_dial_and_cap_from_config(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    _allow_scope(monkeypatch)

    class _Recon:
        autonomy = "approve-per-phase"
        select_top_n = 10

    class _Cfg:
        recon = _Recon()

    monkeypatch.setattr("src.config.get_config", lambda: _Cfg())
    seen = {}
    def fake_start(engagement_id, *, target, autonomy, select_top_n, passive_only=False):
        seen.update(autonomy=autonomy, select_top_n=select_top_n)
        return _run(level=Autonomy.APPROVE_PER_PHASE, top_n=select_top_n)
    monkeypatch.setattr(recon_mod, "start_recon_run", fake_start)

    r = _client().post("/api/recon/run/start", json={
        "engagement_id": "eng-1", "target": "ex.com", "authorization_phrase": OATH})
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
