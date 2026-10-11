"""Slice 5 — dedicated Autonomous Pentest Report builder + route (ADR 0005)."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.api.routes.autopilot_report import router, autopilot_report_html
from src.autopilot import findings as F


@pytest.fixture
def client(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme Corp','{}','active','now','now')")
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_builder_renders_findings_and_title():
    run = {"target": "target.local", "engagement_type": "pentest", "status": "done",
           "started_at": "t0", "finished_at": "t1", "step_cap": 10, "time_cap_secs": 60}
    findings = [{"title": "SQL injection", "severity": "high", "target": "http://t/p?id=1",
                 "evidence": "SQL syntax error", "description": "error-based"}]
    html = autopilot_report_html("Acme Corp", run, findings)
    assert "Autonomous Pentest Report" in html
    assert "SQL injection" in html
    assert "SQL syntax error" in html
    assert "Acme Corp" in html


def test_builder_empty_state():
    run = {"target": "t", "engagement_type": "pentest", "status": "done",
           "started_at": "t0"}
    html = autopilot_report_html("Acme", run, [])
    assert "No findings" in html


def test_report_route_renders_only_this_runs_findings(client):
    run_id = F.create_run_record("e1", target="target.local", engagement_type="pentest")
    F.record_finding("e1", run_id, {"title": "Autopilot SQLi", "severity": "high",
                                    "target": "t", "evidence": "e", "description": "d"})
    # A finding from a different run must not appear in this run's report.
    other = F.create_run_record("e1", target="target.local", engagement_type="pentest")
    F.record_finding("e1", other, {"title": "Other Run Finding", "severity": "low",
                                   "target": "t", "evidence": "e", "description": "d"})

    r = client.get(f"/api/autopilot/report/{run_id}?engagement_id=e1")
    assert r.status_code == 200
    assert "Autopilot SQLi" in r.text
    assert "Other Run Finding" not in r.text


def test_report_route_404_for_unknown_run(client):
    assert client.get("/api/autopilot/report/nope?engagement_id=e1").status_code == 404


def test_report_route_is_engagement_scoped(client):
    """A run_id from engagement e1 must not be readable under a different engagement_id
    (IDOR guard, mirrors the osint report-run fix)."""
    run_id = F.create_run_record("e1", target="t", engagement_type="pentest")
    F.record_finding("e1", run_id, {"title": "Scoped Finding", "severity": "low",
                                    "target": "t", "evidence": "e", "description": "d"})
    # Wrong engagement → 404, and the finding does not leak.
    wrong = client.get(f"/api/autopilot/report/{run_id}?engagement_id=e2")
    assert wrong.status_code == 404 and "Scoped Finding" not in wrong.text
    # Missing the required scope param → 422.
    assert client.get(f"/api/autopilot/report/{run_id}").status_code == 422
    # Correct engagement → 200.
    ok = client.get(f"/api/autopilot/report/{run_id}?engagement_id=e1")
    assert ok.status_code == 200 and "Scoped Finding" in ok.text


def test_report_route_404_for_recon_run_kind(client):
    """A recon run shares autopilot_runs (ADR R7) but must not render through the offensive
    report route — even with the matching engagement_id, its kind='recon' → 404."""
    recon_id = F.create_run_record("e1", target="acme.com", engagement_type="recon",
                                   kind="recon")
    r = client.get(f"/api/autopilot/report/{recon_id}?engagement_id=e1")
    assert r.status_code == 404


def test_list_runs_excludes_recon_runs(client):
    """list_runs is kind-scoped: only offensive autopilot runs appear, not recon runs."""
    F.create_run_record("e1", target="t", engagement_type="pentest")
    F.create_run_record("e1", target="acme.com", engagement_type="recon", kind="recon")
    r = client.get("/api/autopilot/runs/e1")
    assert r.status_code == 200
    runs = r.json()["runs"]
    assert len(runs) == 1
    assert runs[0]["kind"] == "autopilot"


def test_runs_list_includes_finding_counts(client):
    run_id = F.create_run_record("e1", target="t", engagement_type="pentest")
    F.record_finding("e1", run_id, {"title": "f", "severity": "low", "target": "t",
                                    "evidence": "e", "description": "d"})
    j = client.get("/api/autopilot/runs/e1").json()
    assert len(j["runs"]) == 1
    assert j["runs"][0]["finding_count"] == 1
