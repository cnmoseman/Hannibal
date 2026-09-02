"""Slice 2 — active-funnel API: seed from passive, advance a stage, operator actions."""
from __future__ import annotations

import csv
import io
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Fresh on-disk DB so get_conn() (module-global path) works across requests.
    db = tmp_path / "t.db"
    database.init_db(str(db))
    with database.get_conn() as c:
        # A real scope (domain + the passive-discovered IP). Previously this was '{}', which
        # only worked because the funnel gate failed OPEN on an unconfigured scope; the gate
        # now fails CLOSED, so an authorized engagement states its domain and IP explicitly.
        scope = json.dumps({"domains": ["acme.com"], "ips": ["1.2.3.4"]})
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t',?,'active','now','now')", (scope,))
        # A completed passive run whose findings carry hosts + an IP.
        events = [
            {"check": "cert_transparency", "data": {"subdomains": ["www.acme.com", "dead.acme.com"]}},
            {"check": "theharvester", "data": {"hosts": [{"host": "api.acme.com", "ip": "1.2.3.4"}]}},
        ]
        c.execute("INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
                  "VALUES ('e1','acme.com','passive','complete',?, 'now')", (json.dumps(events),))

    # Force the resolve/liveness runners onto deterministic fakes (NO network). Liveness must not
    # depend on the real httpx-toolkit binary or the live network: neutralize the httpx binary (so
    # the batched probe is skipped and every host takes the per-host fetch path), point that fetch
    # at the fake, and disable the nmap pre-filter (which would otherwise scan the real IPs).
    async def fake_resolve(host):
        return None if host == "dead.acme.com" else "1.1.1.1"

    async def fake_fetch(url):
        if url.startswith("https://www.acme.com"):
            return 200, {"server": "nginx"}
        raise ConnectionError("refused")

    async def no_prefilter(*_a, **_k):
        return None                                    # fail-open → the pre-filter drops nothing

    monkeypatch.setattr("src.osint.subdomain_cat._default_resolve", fake_resolve)
    monkeypatch.setattr("src.osint.active_funnel.probe._resolve_binary", lambda: None)
    monkeypatch.setattr("src.osint.active_funnel.stages._stealth_fetch", fake_fetch)
    monkeypatch.setattr("src.osint.active_probe.nmap_web_alive", no_prefilter)

    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


def _sse(resp) -> list[dict]:
    return [json.loads(l[6:]) for l in resp.text.splitlines() if l.startswith("data: ")]


def test_seed_advance_resolve_then_liveness_narrows_surface(client):
    # Seed pulls 3 hosts + 1 IP (www, dead, api, 1.2.3.4).
    r = client.post("/api/active-funnel/e1/seed")
    assert r.status_code == 200
    assert r.json()["added"] == 4

    # Advance RESOLVE: dead.acme.com is eliminated; the rest pass.
    r = client.post("/api/active-funnel/e1/advance", json={"stage": "resolve"})
    done = _sse(r)[-1]
    assert done["type"] == "done"
    assert done["counts"]["resolve"] == 3          # www, api, and the IP resolved
    assert done["eliminated_summary"]["resolve"] == 1

    # Advance LIVENESS: only www responds (fake_fetch), api + IP go silent.
    r = client.post("/api/active-funnel/e1/advance", json={"stage": "liveness"})
    done = _sse(r)[-1]
    assert done["counts"]["liveness"] == 1
    alive_at_liveness = [n for n in done["nodes"] if n["stage"] == "liveness" and n["alive"]]
    assert [n["value"] for n in alive_at_liveness] == ["www.acme.com"]


def test_advance_schedules_intel_reindex(client, monkeypatch):
    """Completing a funnel stage refreshes the intel index so chat memory sees the new
    node data (ports/tech/status) without a manual reindex (ADR 0007/0009)."""
    calls = []
    monkeypatch.setattr("src.rag.store.schedule_reindex", lambda eid, *a, **k: calls.append(eid))
    client.post("/api/active-funnel/e1/seed")
    r = client.post("/api/active-funnel/e1/advance", json={"stage": "resolve"})
    _sse(r)                                             # drain the stream so the finally-block runs
    assert "e1" in calls


def test_commands_endpoint_gates_liveness_prefilter_by_profile(client):
    # Stealthy profile (sneaky) → the liveness pre-filter line is passive Shodan InternetDB (no nmap).
    r = client.get("/api/active-funnel/commands?profile=sneaky")
    assert r.status_code == 200
    data = r.json()
    assert data["profile"] == "sneaky" and "sneaky" in data["profiles"]
    liveness = next(s for s in data["stages"] if s["stage"] == "liveness")
    assert any("InternetDB" in ln for ln in liveness["lines"])
    assert not any("nmap" in ln for ln in liveness["lines"])
    # The httpx flags are sourced from the real constants + this profile's pacing (sneaky = 90 rpm).
    assert any("httpx-toolkit" in ln and "-rlm 90" in ln for ln in liveness["lines"])

    # polite is now the gentlest ACTIVE tier → its pre-filter is nmap's -T2 connect scan.
    r2 = client.get("/api/active-funnel/commands?profile=polite")
    liveness2 = next(s for s in r2.json()["stages"] if s["stage"] == "liveness")
    assert any("nmap" in ln and "--open" in ln and "-T2" in ln for ln in liveness2["lines"])
    assert not any("InternetDB" in ln for ln in liveness2["lines"])


def test_commands_endpoint_defaults_and_marks_passive_stages(client):
    r = client.get("/api/active-funnel/commands")            # default profile
    data = r.json()
    assert data["profile"] == "polite"
    passive = {s["stage"] for s in data["stages"] if s["passive"]}
    assert {"seed", "select"} <= passive


def test_node_actions_eliminate_and_reinstate(client):
    client.post("/api/active-funnel/e1/seed")
    r = client.post("/api/active-funnel/e1/node/api.acme.com/eliminate")
    assert r.json()["alive"] is False and r.json()["eliminated_reason"] == "manually excluded"
    r = client.post("/api/active-funnel/e1/node/api.acme.com/reinstate")
    assert r.json()["alive"] is True
    r = client.post("/api/active-funnel/e1/node/api.acme.com/select")
    assert r.json()["selected"] is True


def test_state_exposes_pacing_for_time_estimate():
    # The UI computes a stage's wall-time estimate from pacing (hosts × req/host ÷ rate),
    # re-estimating when the profile changes — so state must carry rpm + per-stage weights.
    from src.api.routes.active_funnel import _state_dict
    from src.osint.active_funnel import Funnel
    f = Funnel("e")                                  # default 'polite'
    p = _state_dict(f)["pacing"]
    assert p["rpm"] == 240                            # polite global_rpm
    assert p["req_per_host"]["liveness"] == 1 and p["req_per_host"]["fingerprint"] == 2
    assert p["req_per_host"]["select"] == 0           # pure judgment gate — no time
    assert "deep" not in p["req_per_host"]            # retired loud stage
    assert p["visual_threads"] == 8 and p["visual_sec_per_host"] == 8   # Visual = concurrency-bound
    f.stealth_profile = "sneaky"
    p2 = _state_dict(f)["pacing"]
    assert p2["rpm"] == 90 and p2["visual_threads"] == 4   # both change with the profile


def test_config_rejects_unknown_profile_and_sets_valid(client):
    client.post("/api/active-funnel/e1/seed")
    assert client.patch("/api/active-funnel/e1/config", json={"stealth_profile": "bogus"}).status_code == 400
    r = client.patch("/api/active-funnel/e1/config", json={"stealth_profile": "sneaky"})
    assert r.json()["stealth_profile"] == "sneaky"


def test_advance_rejects_loud_stage(client):
    client.post("/api/active-funnel/e1/seed")
    assert client.post("/api/active-funnel/e1/advance", json={"stage": "deep"}).status_code == 400


def test_get_unknown_engagement_404s(client):
    assert client.get("/api/active-funnel/nope").status_code == 404


def test_export_csv_includes_all_hosts_with_elimination_columns(client):
    client.post("/api/active-funnel/e1/seed")
    # Drop one host so we can prove eliminated rows are still exported with a reason.
    client.post("/api/active-funnel/e1/node/api.acme.com/eliminate")

    r = client.get("/api/active-funnel/e1/export.csv")   # default scope=all
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert 'filename="active_hosts_all_e1.csv"' in r.headers["content-disposition"]

    rows = list(csv.reader(io.StringIO(r.text)))
    header = rows[0]
    assert header[0] == "host" and "eliminated_reason" in header and "technologies" in header
    body = {row[0]: row for row in rows[1:]}
    assert "api.acme.com" in body            # eliminated hosts are still exported at scope=all
    reason_col = header.index("eliminated_reason")
    assert body["api.acme.com"][reason_col] == "manually excluded"
    alive_col = header.index("alive")
    assert body["api.acme.com"][alive_col] == "no"

    # The CSV now honors the shared export scope: 'live' drops the eliminated host.
    live = list(csv.reader(io.StringIO(client.get("/api/active-funnel/e1/export.csv?scope=live").text)))
    assert "api.acme.com" not in {row[0] for row in live[1:]}


def test_export_csv_lists_all_responding_web_ports(client):
    # A host answering on more than one web port lists them all in a web_ports column (e.g. 404 on
    # :443 but 200 on :80) — the scheme/http_status columns only carry the primary.
    client.post("/api/active-funnel/e1/seed")
    from src.database import get_conn
    from src.osint.active_funnel.store import load_funnel, save_funnel
    with get_conn() as conn:
        f = load_funnel("e1", conn=conn)
        f.nodes["www.acme.com"].data["ports"] = [
            {"port": 443, "scheme": "https", "http_status": 404},
            {"port": 80, "scheme": "http", "http_status": 200},
        ]
        save_funnel(f, conn=conn)

    rows = list(csv.reader(io.StringIO(client.get("/api/active-funnel/e1/export.csv").text)))
    header = rows[0]
    assert "web_ports" in header
    wi = header.index("web_ports")
    cell = {row[0]: row for row in rows[1:]}["www.acme.com"][wi]
    assert "https:443→404" in cell and "http:80→200" in cell


def test_export_csv_unknown_engagement_404s(client):
    assert client.get("/api/active-funnel/nope/export.csv").status_code == 404


def test_node_dict_surfaces_score_breakdown_and_technologies():
    # The serializer whitelist is a hand-maintained tuple; these two fields feed the
    # UI's Priority breakdown and gowitness tech chips. If either is dropped, the UI
    # silently loses them with no error — so lock the contract here.
    from src.osint.active_funnel import Funnel

    f = Funnel("e1")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.data.update({"score": 42, "score_breakdown": {"tls": 10, "waf": -5},
                   "technologies": ["nginx"]})
    d = active_funnel._node_dict(n)
    assert d["score"] == 42
    assert d["score_breakdown"] == {"tls": 10, "waf": -5}
    assert d["technologies"] == ["nginx"]


# ── screenshot discovered pages (ffuf/feroxbuster hits) ───────────────────────

def _seed_fuzz_node(scheme="https"):
    from src.database import get_conn
    from src.osint.active_funnel import Funnel
    from src.osint.active_funnel.store import save_funnel
    f = Funnel("e1")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.data["scheme"] = scheme
    n.data["fuzz"] = [
        {"path": "/admin", "status": 200},
        {"path": "/login", "status": 302},
        {"path": "/secret", "status": 403},
    ]
    with get_conn() as conn:
        save_funnel(f, conn=conn)


def test_screenshot_hits_captures_selected_codes_and_stores(client, monkeypatch):
    _seed_fuzz_node()
    captured = {}

    async def fake_capture(engagement_id, urls, **kw):
        captured["urls"] = list(urls)
        return {"installed": True, "shots": [{"url": u, "file": f"shot{i}.png"}
                                             for i, u in enumerate(urls)], "count": len(urls)}
    monkeypatch.setattr("src.osint.screenshots.capture_screenshots", fake_capture)

    r = client.post("/api/active-funnel/e1/node/web.acme.com/screenshot-hits",
                    json={"tool": "ffuf", "statuses": [200, 302]})
    assert r.status_code == 200
    body = r.json()
    # Only the 200 + 302 pages, rebuilt as absolute URLs (403 excluded).
    assert set(captured["urls"]) == {"https://web.acme.com/admin", "https://web.acme.com/login"}
    assert body["requested"] == 2 and body["captured"] == 2 and body["installed"] is True
    # Shots stored on the node, each tagged with the status of the page it came from.
    shots = body["fuzz_shots"]
    assert {s["status"] for s in shots} == {200, 302}
    assert all(s["file"].endswith(".png") and s["tool"] == "ffuf" for s in shots)


def test_screenshot_hits_no_match_is_a_clean_noop(client, monkeypatch):
    _seed_fuzz_node()
    called = {"n": 0}

    async def fake_capture(*a, **k):
        called["n"] += 1
        return {"installed": True, "shots": []}
    monkeypatch.setattr("src.osint.screenshots.capture_screenshots", fake_capture)

    r = client.post("/api/active-funnel/e1/node/web.acme.com/screenshot-hits",
                    json={"tool": "ffuf", "statuses": [404]})   # nothing matches
    assert r.status_code == 200
    assert r.json()["captured"] == 0 and called["n"] == 0      # gowitness never invoked


def test_screenshot_hits_rejects_bad_tool_and_empty_codes(client):
    assert client.post("/api/active-funnel/e1/node/web.acme.com/screenshot-hits",
                       json={"tool": "nmap", "statuses": [200]}).status_code == 400
    assert client.post("/api/active-funnel/e1/node/web.acme.com/screenshot-hits",
                       json={"tool": "ffuf", "statuses": []}).status_code == 400
