"""Recon Engine P3b follow-up — recon-only osint_runs modes stay out of the manual-OSINT surfaces.

The recon owner-attribution phase persists its candidates as an osint_runs row with
mode='attribution' (src/recon/attribution.py) so the Recon Report can read them. Those rows are NOT
scan-shaped, so every generic osint_runs reader excludes them via EXCLUDE_RECON_REPORT_MODES_SQL
(src/database.py). The recon PASSIVE seed deliberately writes mode='passive' (ADR R7) and must still
appear. These tests pin that contract on the two most user-visible surfaces (Scan History + /diff)
plus the shared SQL fragment itself.
"""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes.osint import runs as osint_runs   # registers history/diff on the shared router
from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, RECON_ATTRIBUTION_MODE


def _insert_run(conn, *, rid, mode, target, started_at, findings):
    conn.execute(
        "INSERT INTO osint_runs (id, engagement_id, target, mode, status, findings_json, "
        "started_at, finished_at) VALUES (?,?,?,?,?,?,?,?)",
        (rid, "e1", target, mode, "complete", json.dumps(findings), started_at, started_at))


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    app = FastAPI()
    app.include_router(osint_runs.router)
    return TestClient(app)


def test_exclude_sql_fragment_targets_attribution():
    # The shared fragment is a safe, parameter-free predicate that excludes the attribution mode and
    # begins with ' AND ' so it appends after an existing WHERE condition.
    assert EXCLUDE_RECON_REPORT_MODES_SQL.startswith(" AND mode NOT IN (")
    assert f"'{RECON_ATTRIBUTION_MODE}'" in EXCLUDE_RECON_REPORT_MODES_SQL


def test_history_excludes_attribution_keeps_passive(client):
    with database.get_conn() as c:
        _insert_run(c, rid=1, mode="passive", target="acme.com", started_at="2026-10-19T10:00:00Z",
                    findings=[{"check": "subdomains", "status": "ok", "data": {"subdomains": ["www.acme.com"]}}])
        _insert_run(c, rid=2, mode=RECON_ATTRIBUTION_MODE, target="acme.com",
                    started_at="2026-10-19T11:00:00Z",
                    findings=[{"type": "candidate", "domain": "acme-labs.com", "verdict": "verified"}])
    r = client.get("/api/osint/history/e1")
    assert r.status_code == 200
    rows = r.json()
    modes = {row["mode"] for row in rows}
    assert "passive" in modes                       # the operator's scan is listed
    assert RECON_ATTRIBUTION_MODE not in modes       # the recon attribution row is NOT a phantom scan
    assert {row["id"] for row in rows} == {1}


def test_diff_compares_two_passive_runs_skipping_attribution(client):
    # Two passive scans of the same target plus a NEWER attribution row. Without the mode filter the
    # 'two most recent' would be [attribution, passive] and diff against a non-scan row; with it, the
    # diff compares the two real passive scans.
    with database.get_conn() as c:
        _insert_run(c, rid=10, mode="passive", target="acme.com", started_at="2026-10-19T10:00:00Z",
                    findings=[{"check": "subdomains", "status": "ok", "data": {"subdomains": ["www.acme.com"]}}])
        _insert_run(c, rid=11, mode="passive", target="acme.com", started_at="2026-10-19T11:00:00Z",
                    findings=[{"check": "subdomains", "status": "ok",
                               "data": {"subdomains": ["www.acme.com", "vpn.acme.com"]}}])
        _insert_run(c, rid=12, mode=RECON_ATTRIBUTION_MODE, target="acme.com",
                    started_at="2026-10-19T12:00:00Z",
                    findings=[{"type": "candidate", "domain": "acme-labs.com", "verdict": "verified"}])
    r = client.get("/api/osint/diff/e1", params={"target": "acme.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["has_previous"] is True
    assert body["current_run_id"] == 11 and body["previous_run_id"] == 10   # the two passive scans
    assert 12 not in (body["current_run_id"], body["previous_run_id"])       # attribution excluded
