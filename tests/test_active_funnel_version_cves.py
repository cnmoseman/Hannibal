"""Version→CVE correlation: fingerprinted product versions → real CVEs, folded into the host's
Shodan CVE store so the row chips + grader + reports pick them up. Offline (injected lookup)."""
from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.api.routes import active_funnel
from src.osint.active_funnel.model import Funnel, Node, NodeType
from src.osint.active_funnel.store import save_funnel
from src.osint.active_funnel.stages import _cpe_pv, _merge_shodan, _version_pairs, enrich_version_cves


def _run(agen):
    async def go():
        return [ev async for ev in agen]
    return asyncio.run(go())


def _fake_lookup(mapping):
    """Build an injectable lookup_cves that returns canned CVEs per product (version-agnostic)."""
    calls = []

    async def lookup(product, version, *, source="nvd", **_):
        calls.append((product, version, source))
        return {"product": product, "version": version, "source": source,
                "cves": mapping.get(product.lower(), []), "count": len(mapping.get(product.lower(), []))}
    lookup.calls = calls
    return lookup


# ── _cpe_pv ──────────────────────────────────────────────────────────────────
def test_cpe_pv_parses_2_2_and_2_3_and_skips_versionless():
    assert _cpe_pv("cpe:/a:nginx:nginx:1.18.0") == ("nginx", "1.18.0")
    assert _cpe_pv("cpe:2.3:a:apache:http_server:2.4.52:*:*") == ("http_server", "2.4.52")
    assert _cpe_pv("cpe:/a:vendor:prod:*") is None          # wildcard version
    assert _cpe_pv("cpe:/a:vendor:prod") is None            # no version field
    assert _cpe_pv("not-a-cpe") is None


# ── _version_pairs ───────────────────────────────────────────────────────────
def test_version_pairs_gathers_every_source():
    node = Node("h.example", NodeType.HOST, data={
        "server": "nginx/1.18.0",
        "resp_headers": {"x-powered-by": "PHP/7.4.3"},
        "ports": [{"server": "Apache/2.4.52"}],
        "open_ports": [
            {"port": 22, "service": "ssh", "product": "OpenSSH 8.9p1", "version": ""},  # split product
            {"port": 3306, "service": "mysql", "product": "MySQL", "version": "8.0.32"},  # explicit ver
        ],
        "shodan": {"cpes": ["cpe:/a:openssl:openssl:1.1.1", "cpe:2.3:a:vendor:prod:2.0:*:*"]},
    })
    pairs = {p.lower(): v for p, v in _version_pairs(node)}
    assert pairs == {"nginx": "1.18.0", "php": "7.4.3", "apache": "2.4.52",
                     "openssh": "8.9p1", "mysql": "8.0.32", "openssl": "1.1.1", "prod": "2.0"}


def test_version_pairs_ignores_protocol_tokens_and_nontech_headers():
    node = Node("h", NodeType.HOST, data={
        "server": "HTTP/1.1",                                  # protocol pseudo-name → skipped
        "resp_headers": {"via": "1.1 varnish", "x-powered-by": "PHP/8.1.2"},  # via ignored, xpb kept
    })
    assert {p.lower(): v for p, v in _version_pairs(node)} == {"php": "8.1.2"}


def test_version_pairs_skips_bare_products():
    node = Node("h", NodeType.HOST, data={
        "server": "nginx",                                  # no version
        "fingerprints": [{"product": "Cloudflare"}],        # bare
        "technologies": ["WordPress", "PHP"],               # bare / not slash-format
        "shodan": {"cpes": ["cpe:/a:vendor:prod:*"]},       # wildcard version
    })
    assert _version_pairs(node) == []


# ── enrich_version_cves ──────────────────────────────────────────────────────
_CRIT = {"cve_id": "CVE-2021-23017", "cvss": 9.8, "severity": "critical", "kev": True, "category": "rce"}


def test_enrich_folds_cves_into_shodan_store():
    node = Node("h.example", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h.example"] = node
    lookup = _fake_lookup({"nginx": [_CRIT]})

    evs = _run(enrich_version_cves(f, lookup=lookup))

    assert ("nginx", "1.18.0", "nvd") in lookup.calls
    sh = node.data["shodan"]
    assert sh["vulns"] == ["CVE-2021-23017"]
    assert sh["cvss"]["CVE-2021-23017"] == 9.8              # seeded so a later grading run keeps it
    meta = sh["cve_meta"]["CVE-2021-23017"]
    assert meta["kev"] is True and meta["category"] == "rce" and meta["cvss"] == 9.8
    assert "version-correlation" in sh["sources"]
    assert node.data["version_cves"][0] == {
        "product": "nginx", "version": "1.18.0", "source": "nvd", "cves": [_CRIT]}
    assert any(e.get("host") == "h.example" and e.get("found") == 1 for e in evs)


def test_enrich_normalizes_cve_case_no_double_count():
    # A CVE already present in lower-case (from Shodan/InternetDB) must not become a second entry
    # when version-correlation surfaces the same id upper-cased.
    node = Node("h", NodeType.HOST, data={"server": "nginx/1.18.0",
                                          "shodan": {"vulns": ["cve-2021-23017"]}})
    f = Funnel("e1"); f.nodes["h"] = node
    _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [_CRIT]})))
    assert node.data["shodan"]["vulns"] == ["CVE-2021-23017"]     # exactly one, upper-cased


def test_enrich_does_not_clobber_an_existing_grade():
    # A prior CVE-severity grade (cvss present) must win over the correlation's own score.
    node = Node("h", NodeType.HOST, data={
        "server": "nginx/1.18.0",
        "shodan": {"vulns": ["CVE-2021-23017"], "cve_meta": {"CVE-2021-23017": {"cvss": 7.5, "severity": "high", "category": None, "kev": False}}},
    })
    f = Funnel("e1"); f.nodes["h"] = node
    _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [_CRIT]})))
    assert node.data["shodan"]["cve_meta"]["CVE-2021-23017"]["cvss"] == 7.5   # existing grade kept


def test_enrich_noop_when_no_versions_detected():
    node = Node("h", NodeType.HOST, data={"server": "nginx"})     # bare, no version
    f = Funnel("e1"); f.nodes["h"] = node
    lookup = _fake_lookup({"nginx": [_CRIT]})
    evs = _run(enrich_version_cves(f, lookup=lookup))
    assert evs == [] and lookup.calls == [] and "shodan" not in node.data


def test_enrich_swallows_lookup_failure():
    node = Node("h", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h"] = node

    async def boom(product, version, *, source="nvd", **_):
        raise RuntimeError("nvd unreachable")

    evs = _run(enrich_version_cves(f, lookup=boom))              # must not raise
    assert "shodan" not in node.data                            # nothing folded
    assert any(e.get("found") == 0 for e in evs)


def test_records_actual_result_source():
    # lookup_cves reports the ACTUAL source (e.g. 'exploitdb' on offline fallback); provenance must
    # record that, not the requested 'nvd'.
    node = Node("h", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h"] = node

    async def fake(product, version, *, source="nvd", **_):
        return {"cves": [_CRIT], "source": "exploitdb"}

    _run(enrich_version_cves(f, lookup=fake))
    assert node.data["version_cves"][0]["source"] == "exploitdb"


def test_merge_shodan_merges_cvss_preserving_version_seed():
    # A keyed-Shodan re-run must NOT wipe a CVSS seeded by version-correlation for a CVE Shodan
    # doesn't itself score — _merge_shodan merges the cvss map instead of replacing it.
    node = Node("h", NodeType.HOST, data={"shodan": {"cvss": {"CVE-2021-9999": 8.1}}})
    _merge_shodan(node, {"ip": "1.2.3.4", "cvss": {"CVE-2020-1111": 9.0}}, source="shodan")
    cvss = node.data["shodan"]["cvss"]
    assert cvss["CVE-2021-9999"] == 8.1 and cvss["CVE-2020-1111"] == 9.0


def test_enrich_dedups_shared_stack_across_hosts():
    # Two hosts on the same nginx version → the lookup is called ONCE (cohort-level cache).
    f = Funnel("e1")
    for h in ("a.example", "b.example"):
        f.nodes[h] = Node(h, NodeType.HOST, data={"server": "nginx/1.18.0"})
    lookup = _fake_lookup({"nginx": [_CRIT]})
    _run(enrich_version_cves(f, lookup=lookup))
    assert lookup.calls == [("nginx", "1.18.0", "nvd")]          # one call, cached for host b


# ── SSE route ────────────────────────────────────────────────────────────────
@pytest.fixture
def client(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")
    f = Funnel("e1")
    f.nodes["h.example"] = Node("h.example", NodeType.HOST, data={"server": "nginx/1.18.0"})
    save_funnel(f)

    async def fake(product, version, *, source="nvd", **_):
        return {"product": product, "version": version, "source": source,
                "cves": [_CRIT] if product.lower() == "nginx" else [], "count": 1}
    monkeypatch.setattr("src.osint.cve_lookup.lookup_cves", fake)

    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


def _sse(resp):
    import json
    return [json.loads(l[6:]) for l in resp.text.splitlines() if l.startswith("data: ")]


def test_version_cves_route_streams_and_folds(client):
    r = client.post("/api/active-funnel/e1/version-cves", json={})
    assert r.status_code == 200
    events = _sse(r)
    assert events[0]["type"] == "start"
    done = events[-1]
    assert done["type"] == "done" and done["stage"] == "version_cve"
    node = next(n for n in done["nodes"] if n["value"] == "h.example")
    assert "CVE-2021-23017" in node["shodan"]["vulns"]
    assert node["shodan"]["cvss"]["CVE-2021-23017"] == 9.8


def test_route_error_yields_no_done(client, monkeypatch):
    # A mid-stream failure must emit 'error' and NOT also emit a contradictory 'done'.
    async def boom(funnel, *, only=None, **_):
        raise RuntimeError("kaboom")
        yield  # noqa: unreachable — makes this an async generator

    monkeypatch.setattr("src.api.routes.active_funnel.enrich.enrich_version_cves", boom)
    r = client.post("/api/active-funnel/e1/version-cves", json={})
    types = [e["type"] for e in _sse(r)]
    assert "error" in types and "done" not in types


# ── signal fields (epss / trending / exploited) thread through the fold + SSE event ──
_SIG = {"cve_id": "CVE-2021-44228", "cvss": 10.0, "severity": "critical", "kev": True,
        "category": "rce", "epss": 0.97, "trending": True, "exploited": True}


def test_enrich_folds_signal_fields_into_cve_meta_and_event():
    node = Node("h.example", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h.example"] = node
    evs = _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [_SIG]})))
    meta = node.data["shodan"]["cve_meta"]["CVE-2021-44228"]
    assert meta["epss"] == 0.97 and meta["trending"] is True and meta["exploited"] is True
    ev = next(e for e in evs if e.get("host") == "h.example" and e.get("found"))
    assert ev["trending"] == 1 and ev["exploited"] == 1


# ── exploited_by (CIRCL catalogue names) survives into cve_meta ─────────────
def test_enrich_keeps_exploited_by_in_cve_meta():
    sig = {**_SIG, "exploited_by": ["cisa-kev", "previdian"]}
    node = Node("h.example", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h.example"] = node
    _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [sig]})))
    meta = node.data["shodan"]["cve_meta"]["CVE-2021-44228"]
    assert meta["exploited_by"] == ["cisa-kev", "previdian"]


def test_enrich_unions_exploited_by_with_a_prior_entry():
    sig = {**_SIG, "exploited_by": ["shadowserver"]}
    node = Node("h.example", NodeType.HOST, data={
        "server": "nginx/1.18.0",
        "shodan": {"vulns": ["CVE-2021-44228"], "cve_meta": {"CVE-2021-44228": {
            "cvss": 10.0, "exploited": True, "exploited_by": ["cisa-kev"]}}}})
    f = Funnel("e1"); f.nodes["h.example"] = node
    _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [sig]})))
    meta = node.data["shodan"]["cve_meta"]["CVE-2021-44228"]
    assert meta["exploited_by"] == ["cisa-kev", "shadowserver"]


def test_enrich_without_exploited_by_adds_no_key():
    node = Node("h.example", NodeType.HOST, data={"server": "nginx/1.18.0"})
    f = Funnel("e1"); f.nodes["h.example"] = node
    _run(enrich_version_cves(f, lookup=_fake_lookup({"nginx": [_SIG]})))
    assert "exploited_by" not in node.data["shodan"]["cve_meta"]["CVE-2021-44228"]
