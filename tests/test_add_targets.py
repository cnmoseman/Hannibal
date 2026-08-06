"""Manual add-targets: drop a list of hosts/IPs to seed the Active funnel AND
record them in the OSINT inventory (report) in one action."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel, report_full as rf
from src.osint.active_funnel.seed import surface_from_lines


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


# ── parser ────────────────────────────────────────────────────────────────────

def test_surface_from_lines_classifies_and_flags_invalid():
    hosts, ips, invalid, private = surface_from_lines(
        "admin.acme.com, 8.8.8.8\nhttp://vpn.acme.com/login\n10.0.0.5\n999.999.1.1\nnope")
    assert hosts == ["admin.acme.com", "vpn.acme.com"]     # url stripped to host
    assert ips == ["8.8.8.8"]                              # public IP kept for scanning
    assert private == ["10.0.0.5"]                         # RFC 1918 diverted to tally
    assert "999.999.1.1" in invalid and "nope" in invalid  # bad octets + no-dot rejected


# ── endpoint ──────────────────────────────────────────────────────────────────

def test_add_targets_seeds_funnel_and_writes_inventory(client):
    r = client.post("/api/active-funnel/e1/add-targets",
                    json={"text": "admin.acme.com\n8.8.8.8\nvpn.acme.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["added"] == 3 and body["hosts"] == 2 and body["ips"] == 1
    vals = {n["value"] for n in body["nodes"]}
    assert {"admin.acme.com", "vpn.acme.com", "8.8.8.8"} <= vals

    with database.get_conn() as c:
        row = c.execute("SELECT * FROM osint_runs WHERE engagement_id='e1' AND mode='manual'").fetchone()
    assert row is not None and row["status"] == "complete"
    ev = json.loads(row["findings_json"])[0]
    assert ev["check"] == "manual_import" and set(ev["data"]["hosts"]) == {"admin.acme.com", "vpn.acme.com"}


def test_add_targets_excludes_private_ips_from_scan(client):
    # Private / non-routable IPs are counted but never migrated into the funnel.
    r = client.post("/api/active-funnel/e1/add-targets",
                    json={"text": "web.acme.com\n8.8.8.8\n10.0.0.5\n192.168.1.10\n127.0.0.1"})
    assert r.status_code == 200
    body = r.json()
    assert body["private_ips"] == 3 and body["ips"] == 1     # only 8.8.8.8 scans
    vals = {n["value"] for n in body["nodes"]}
    assert {"web.acme.com", "8.8.8.8"} <= vals
    assert not ({"10.0.0.5", "192.168.1.10", "127.0.0.1"} & vals)   # none migrated


def test_add_targets_rejects_all_private(client):
    r = client.post("/api/active-funnel/e1/add-targets", json={"text": "10.0.0.5\n192.168.0.1"})
    assert r.status_code == 400 and "private" in r.json()["detail"].lower()


def test_add_targets_dedupes_against_existing(client):
    client.post("/api/active-funnel/e1/add-targets", json={"text": "a.acme.com"})
    r = client.post("/api/active-funnel/e1/add-targets", json={"text": "a.acme.com\nb.acme.com"})
    assert r.json()["added"] == 1                          # only b is new


def test_add_targets_rejects_all_invalid(client):
    r = client.post("/api/active-funnel/e1/add-targets", json={"text": "!!! nope $$$"})
    assert r.status_code == 400


def test_add_targets_unknown_engagement_404(client):
    r = client.post("/api/active-funnel/nope/add-targets", json={"text": "a.acme.com"})
    assert r.status_code == 404


# ── report inventory ──────────────────────────────────────────────────────────

def test_manual_import_surfaces_in_report():
    ev = {"check": "manual_import", "data": {"hosts": ["admin.acme.com"], "ips": ["10.0.0.5"]}}
    runs = [{"id": 1, "event_type": "executed", "tool": "manual", "target": "acme.com",
             "findings_json": json.dumps([ev])}]
    agg = rf._aggregate_findings(runs)
    assert agg["manual_targets"] == {"hosts": ["admin.acme.com"], "ips": ["10.0.0.5"]}
    html = rf._build_report_html({"id": "e1", "name": "Acme"}, runs, [], commands=[])
    assert "Manually Added Targets" in html and "admin.acme.com" in html and "10.0.0.5" in html
