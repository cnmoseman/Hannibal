"""Per-host scan-result persistence (Phase 2): record a Scan-panel run, tag the host, read it
back, and the two-phase nmap endpoint's sudo gate."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
        events = [{"check": "cert_transparency", "data": {"subdomains": ["www.acme.com"]}}]
        c.execute("INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
                  "VALUES ('e1','acme.com','passive','complete',?, 'now')", (json.dumps(events),))
    app = FastAPI()
    app.include_router(active_funnel.router)
    client = TestClient(app)
    client.post("/api/active-funnel/e1/seed")
    return client


def _rec(client, tool, output="out", command="cmd"):
    return client.post("/api/active-funnel/e1/node/www.acme.com/scan-result",
                       json={"tool": tool, "command": command, "output": output})


def test_record_tags_the_host(client):
    r = _rec(client, "nuclei", output="3 findings")
    assert r.status_code == 200
    assert "nuclei" in r.json()["scanned_tools"]


def test_latest_run_per_tool_wins(client):
    _rec(client, "nuclei", output="first")
    _rec(client, "nuclei", output="second")
    got = client.get("/api/active-funnel/e1/node/www.acme.com/scan-result/nuclei").json()
    assert got["output"] == "second" and got["host"] == "www.acme.com"


def test_multiple_tools_accumulate(client):
    _rec(client, "nuclei")
    _rec(client, "wpscan")
    state = client.get("/api/active-funnel/e1").json()
    node = next(n for n in state["nodes"] if n["value"] == "www.acme.com")
    assert set(node["scanned_tools"]) == {"nuclei", "wpscan"}


def test_get_result_404_for_unrun_tool(client):
    assert client.get("/api/active-funnel/e1/node/www.acme.com/scan-result/ffuf").status_code == 404


def test_invalid_tool_rejected(client):
    r = client.post("/api/active-funnel/e1/node/www.acme.com/scan-result",
                    json={"tool": "rm -rf", "output": "x"})
    assert r.status_code == 400


def test_scan_result_literal_path_not_shadowed(client):
    # /scan-result must hit its own handler, not the /{action} catch-all (which 400s).
    assert _rec(client, "nikto").status_code == 200


def test_nmap_scan_sudo_gate(client):
    # No cached sudo password → the stream yields a sudo_required event and does not run nmap.
    from src.safeguards import sudo_session
    sudo_session.clear()
    r = client.post("/api/active-funnel/e1/node/www.acme.com/nmap-scan", json={"protocols": "tcp"})
    assert r.status_code == 200
    assert "sudo_required" in r.text
