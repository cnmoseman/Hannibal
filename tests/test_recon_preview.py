"""Recon Engine — the scope / footprint preview (GET /api/recon/preview), shown before the oath.

The endpoint is read-only: it must not start or register a run and must not send anything to any
target. The DB-backed test runs it against a real (temporary) database with every outbound socket
call booby-trapped, so any network use fails the test.
"""
from __future__ import annotations

import json
import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.recon as recon_mod
import src.database as db
from src.api.routes.recon import router
from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import manager as M
from src.recon.caps import RunCaps
from src.recon.preview import build_preview


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _funnel(alive=0, dead=0, profile="polite") -> Funnel:
    f = Funnel("e1", stealth_profile=profile)
    for i in range(alive):
        f.nodes[f"a{i}.ex.com"] = Node(f"a{i}.ex.com", NodeType.HOST)
    for i in range(dead):
        n = Node(f"d{i}.other.com", NodeType.HOST)
        n.eliminate(Stage.SEED, "out of scope")
        f.nodes[n.value] = n
    return f


# ── pure builder ─────────────────────────────────────────────────────────────────
def test_build_preview_reports_cohort_stages_profile_and_caps():
    p = build_preview(target="ex.com", in_scope=True, funnel=_funnel(alive=3, dead=2),
                      autonomy="approve-each", select_top_n=10, caps=RunCaps.of(max_hosts=50))
    assert p["target"] == "ex.com" and p["in_scope"] is True
    assert p["seeded_hosts"] == 3 and p["over_host_cap"] is False     # eliminated hosts don't count
    assert [s["stage"] for s in p["stages"]] == ["resolve", "liveness", "visual", "fingerprint", "select"]
    assert [s["sends_traffic"] for s in p["stages"]] == [True, True, True, True, False]
    assert p["stealth_profile"] == "polite" and p["stealth"]["global_rpm"] == 240
    assert p["caps"] == {"time_cap_secs": 3600, "max_hosts": 50, "max_requests": 5000,
                         "max_consecutive_failures": 5, "max_api_calls": 5000}
    assert set(p["cap_units"]) == {"time_cap_secs", "max_requests", "max_api_calls"}
    assert p["autonomy"] == "approve-each"


def test_build_preview_unseeded_funnel_reports_unknown_cohort():
    p = build_preview(target="ex.com", in_scope=True, funnel=_funnel(dead=4),
                      autonomy="nonsense", select_top_n=10, caps=RunCaps())
    assert p["seeded_hosts"] is None             # the run will seed from passive OSINT first
    assert p["autonomy"] == "approve-per-phase"  # a garbage dial previews as the safe default


def test_build_preview_flags_a_cohort_over_the_host_cap():
    p = build_preview(target="ex.com", in_scope=True, funnel=_funnel(alive=4),
                      autonomy="auto-within-scope", select_top_n=10, caps=RunCaps.of(max_hosts=3))
    assert p["over_host_cap"] is True


def test_build_preview_liveness_note_follows_the_stealth_profile():
    quiet = build_preview(target="t", in_scope=True, funnel=_funnel(profile="paranoid"),
                          autonomy="approve-each", select_top_n=1, caps=RunCaps())
    loud = build_preview(target="t", in_scope=True, funnel=_funnel(profile="normal"),
                         autonomy="approve-each", select_top_n=1, caps=RunCaps())
    assert "passive lookup" in quiet["stages"][1]["note"]
    assert "nmap connect scan" in loud["stages"][1]["note"]


# ── route: validation ────────────────────────────────────────────────────────────
def test_preview_400_without_target(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    r = _client().get("/api/recon/preview", params={"engagement_id": "e1", "target": "  "})
    assert r.status_code == 400


def test_preview_404_unknown_engagement(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: False)
    r = _client().get("/api/recon/preview", params={"engagement_id": "nope", "target": "ex.com"})
    assert r.status_code == 404


def test_preview_out_of_scope_target_is_reported_not_hidden(monkeypatch):
    monkeypatch.setattr(recon_mod, "_engagement_exists", lambda e: True)
    monkeypatch.setattr(recon_mod, "_target_in_scope", lambda e, t: False)
    monkeypatch.setattr(recon_mod, "_load_funnel", lambda e: _funnel())
    r = _client().get("/api/recon/preview", params={"engagement_id": "e1", "target": "evil.com"})
    assert r.status_code == 200 and r.json()["in_scope"] is False


# ── route: read-only, no run, no traffic ─────────────────────────────────────────
@pytest.fixture
def isolated_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES ('e1','E1',?,'active','now','now')",
            (json.dumps({"domains": ["ex.com"]}),))
    yield


def _count(table: str) -> int:
    with db.get_conn() as c:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_preview_sends_no_traffic_and_starts_no_run(isolated_db, monkeypatch):
    from src.osint.active_funnel.store import save_funnel
    save_funnel(_funnel(alive=2, dead=1, profile="sneaky"))

    # Booby-trap the network: any connection attempt or name lookup fails the test.
    def _no_network(*a, **k):
        raise AssertionError("the preview endpoint touched the network")
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _no_network)
    monkeypatch.setattr(socket.socket, "sendto", _no_network)
    # ...and the run machinery: a preview must never create/register a run.
    def _no_run(*a, **k):
        raise AssertionError("the preview endpoint started a run")
    monkeypatch.setattr(recon_mod, "start_recon_run", _no_run)
    monkeypatch.setattr(M, "start_recon_run", _no_run)
    monkeypatch.setattr(M, "manager", M.ReconManager())
    before = {t: _count(t) for t in ("autopilot_runs", "osint_runs", "active_funnel_nodes")}

    r = _client().get("/api/recon/preview", params={"engagement_id": "e1", "target": " www.ex.com "})
    assert r.status_code == 200
    body = r.json()
    assert body["target"] == "www.ex.com" and body["in_scope"] is True   # real scope gate, no I/O
    assert body["seeded_hosts"] == 2
    assert body["stealth_profile"] == "sneaky"
    assert set(body["caps"]) == {"time_cap_secs", "max_hosts", "max_requests",
                                 "max_consecutive_failures", "max_api_calls"}
    assert "passive" in body["cap_units"]["max_api_calls"]
    assert M.manager.active_for("e1") is None                            # nothing registered
    assert {t: _count(t) for t in before} == before                      # nothing written

    r = _client().get("/api/recon/preview", params={"engagement_id": "e1", "target": "other.org"})
    assert r.json()["in_scope"] is False                                 # same gate says no
