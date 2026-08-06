"""Operator inline-edit of a host's probed fields (scheme / status / title / server /
tech): partial updates persist, re-score, and the literal /fields path isn't shadowed by
the /{action} catch-all."""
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
    return TestClient(app)


def _seed(client):
    client.post("/api/active-funnel/e1/seed")


def test_partial_edit_applies_only_sent_fields(client):
    _seed(client)
    # Set title + server + tech in one edit; scheme/status untouched.
    r = client.post("/api/active-funnel/e1/node/www.acme.com/fields",
                    json={"title": "Admin Login", "server": "nginx", "technologies": ["React", "nginx"]})
    assert r.status_code == 200
    body = r.json()
    assert body["title"] == "Admin Login"
    assert body["server"] == "nginx"
    assert body["technologies"] == ["React", "nginx"]
    # A separate edit of just the scheme leaves title/server intact.
    r = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"scheme": "http"})
    body = r.json()
    assert body["scheme"] == "http"
    assert body["title"] == "Admin Login"          # preserved


def test_status_edit_rescores_and_null_clears(client):
    _seed(client)
    r = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"http_status": 403})
    body = r.json()
    assert body["http_status"] == 403
    # 403 feeds the EASM model → a score is present.
    assert body.get("score") is not None
    # null clears the status.
    r = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"http_status": None})
    assert "http_status" not in r.json()


def test_server_edit_nudges_score_via_version_disclosure(client):
    _seed(client)
    before = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"server": ""}).json()
    after = client.post("/api/active-funnel/e1/node/www.acme.com/fields",
                        json={"server": "Apache/2.4.49"}).json()
    assert after["score"] >= before.get("score", 0)
    assert any(b["key"] == "version_disclosure" for b in after.get("score_breakdown", []))


def test_edits_persist_across_reload(client):
    _seed(client)
    client.post("/api/active-funnel/e1/node/www.acme.com/fields",
                json={"scheme": "http", "http_status": 200, "title": "Home"})
    state = client.get("/api/active-funnel/e1").json()
    node = next(n for n in state["nodes"] if n["value"] == "www.acme.com")
    assert node["scheme"] == "http" and node["http_status"] == 200 and node["title"] == "Home"


def test_fields_route_not_shadowed_by_action_route(client):
    _seed(client)
    r = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"title": "X"})
    assert r.status_code == 200 and r.json()["title"] == "X"


def test_unknown_node_is_404(client):
    _seed(client)
    r = client.post("/api/active-funnel/e1/node/nope.acme.com/fields", json={"title": "X"})
    assert r.status_code == 404


def test_edited_fields_surfaced_and_cleared(client):
    _seed(client)
    body = client.post("/api/active-funnel/e1/node/www.acme.com/fields",
                       json={"server": "nginx", "scheme": "http"}).json()
    assert set(body["edited_fields"]) == {"server", "scheme"}
    body = client.post("/api/active-funnel/e1/node/www.acme.com/fields", json={"server": ""}).json()
    assert body.get("edited_fields") == ["scheme"]     # cleared server drops out


# ── durability: overrides survive a re-probe ────────────────────────────────────

def test_apply_overrides_reasserts_edits():
    from src.osint.active_funnel.model import Node, NodeType
    n = Node("x.com", NodeType.HOST)
    n.data["overrides"] = {"server": "Op", "http_status": 418}
    n.data["server"] = "nginx"; n.data["http_status"] = 200      # simulate a probe write
    n.apply_overrides()
    assert n.data["server"] == "Op" and n.data["http_status"] == 418


def test_operator_edits_survive_a_liveness_reprobe():
    import asyncio
    from src.osint.active_funnel import Funnel, Stage
    from src.osint.active_funnel.stages import run_liveness

    f = Funnel("e")
    f.seed(["x.com"], [])
    f.nodes["x.com"].advance_to(Stage.RESOLVE)                   # ready for LIVENESS
    f.nodes["x.com"].data["overrides"] = {"server": "Operator", "scheme": "http"}

    async def probe(_urls):                                      # the batched probe says otherwise
        return {"x.com": {"http_status": 200, "scheme": "https", "server": "nginx", "_probed": True}}

    async def drain():
        return [ev async for ev in run_liveness(f, probe=probe)]

    asyncio.run(drain())
    d = f.nodes["x.com"].data
    assert d["scheme"] == "http"          # override survived the probe's "https"
    assert d["server"] == "Operator"      # override survived the probe's "nginx"
    assert d["http_status"] == 200        # non-overridden field kept the probe value


# ── operator-authored intel: manual CVE + host note (enrich endpoint) ──────────

def test_enrich_adds_manual_cve_and_note(client):
    _seed(client)
    # A manually-added CVE folds into the same shodan.vulns / cve_meta the passive tier uses.
    r = client.post("/api/active-funnel/e1/node/www.acme.com/enrich",
                    json={"kind": "cve", "cve_id": "cve-2021-26855", "cvss": 9.8, "kev": True})
    assert r.status_code == 200
    sh = r.json()["shodan"]
    assert "CVE-2021-26855" in sh["vulns"]                       # normalized to upper-case
    assert sh["cve_meta"]["CVE-2021-26855"]["severity"] == "critical"   # derived from CVSS
    assert sh["cve_meta"]["CVE-2021-26855"]["kev"] is True
    assert "operator" in sh["sources"]

    # A freeform host note persists on the node.
    r = client.post("/api/active-funnel/e1/node/www.acme.com/enrich",
                    json={"kind": "note", "text": "pivot candidate — weak creds suspected"})
    assert r.json()["notes"] == "pivot candidate — weak creds suspected"


def test_enrich_rejects_bad_cve_and_unknown_kind(client):
    _seed(client)
    assert client.post("/api/active-funnel/e1/node/www.acme.com/enrich",
                       json={"kind": "cve", "cve_id": "not-a-cve"}).status_code == 400
    assert client.post("/api/active-funnel/e1/node/www.acme.com/enrich",
                       json={"kind": "bogus"}).status_code == 400
