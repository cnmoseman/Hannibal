"""POST /api/parser/import-to-engagement — parsed hosts+ports → Active funnel, vuln reasons →
Findings. Idempotent; AD/identity targets are left as chat intel; scope-gated at SEED.
"""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database, findings_store
from src.api.routes import parser as parser_route
from src.parsers import analyze_uploads
from src.osint.active_funnel.store import load_funnel
from src.osint.active_funnel.model import Stage

# ── fixtures: real parser output for four target classes ──────────────────────
_NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
  <host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/>
        <service name="microsoft-ds" product="Samba" version="4.6.2"/>
        <script id="smb-vuln-ms17-010" output="State: VULNERABLE MS17-010"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports></host>
</nmaprun>
""".encode()

_NESSUS = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="s">
  <ReportHost name="10.0.0.7">
    <HostProperties><tag name="host-ip">10.0.0.7</tag></HostProperties>
    <ReportItem port="443" protocol="tcp" severity="3" pluginName="TLS flaw" svc_name="www">
      <cve>CVE-2016-2107</cve><cvss3_base_score>5.9</cvss3_base_score></ReportItem>
  </ReportHost>
</Report></NessusClientData_v2>
""".encode()

# Plain root URL (no risky path / legacy banner) → a probe row only, so it seeds a funnel
# node + web port but yields no finding of its own.
_HTTPX = (json.dumps({"url": "https://web.example.com/", "status_code": 200,
                      "webserver": "nginx"}) + "\n").encode()

_BH_USER = json.dumps({"meta": {"type": "users", "count": 1}, "data": [
    {"ObjectIdentifier": "S-1-1", "Properties": {
        "name": "SVC@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
        "hasspn": True, "serviceprincipalnames": ["MSSQL/sql01"]}}]}).encode()


def _parse(*files) -> dict:
    return analyze_uploads(list(files))


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
            "VALUES ('e1','t',?,'active','now','now')",
            (json.dumps({"in_scope": ["10.0.0.0/8", "example.com"]}),))
    app = FastAPI()
    app.include_router(parser_route.router)
    return TestClient(app)


@pytest.fixture
def client_noscope(tmp_path):
    """Engagement with an UNCONFIGURED (empty) scope — fail-closed until expanded."""
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
            "VALUES ('e1','t','{}','active','now','now')")
    app = FastAPI()
    app.include_router(parser_route.router)
    return TestClient(app)


def _post(client, result, engagement_id="e1"):
    return client.post("/api/parser/import-to-engagement",
                       json={"engagement_id": engagement_id, "result": result})


def test_import_seeds_funnel_and_findings(client):
    result = _parse(("scan.xml", _NMAP), ("s.nessus", _NESSUS),
                    ("h.jsonl", _HTTPX), ("u.json", _BH_USER))
    r = _post(client, result)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["hosts_added"] == 2          # 10.0.0.5, 10.0.0.7
    assert body["web_added"] == 1            # web.example.com
    assert body["ports_added"] == 4          # nmap 445+80, nessus 443, httpx 443
    assert body["findings_new"] == 2         # nmap NSE critical + nessus CVE high
    assert body["skipped_intel"] == 1        # the BloodHound user
    assert body["out_of_scope"] == 0
    assert body["scope_enforced"] is True

    # Funnel: nmap node carries structured ports + a synthetic nmap scan record, alive at SEED.
    funnel = load_funnel("e1")
    node = funnel.nodes["10.0.0.5"]
    assert node.alive and node.stage == Stage.SEED
    ports = {p["port"]: p for p in node.data["open_ports"]}
    assert set(ports) == {445, 80}
    assert ports[445]["version"] == "4.6.2"
    assert "nmap" in node.data["scans"]
    assert node.data["scans"]["nmap"]["exit_code"] == 0
    # _node_dict exposes scanned_tools AND the structured open_ports so the Active tab renders the
    # Ports row with the actual port numbers (not just "port scan").
    from src.api.routes.active_funnel import _node_dict
    nd = _node_dict(node)
    assert "nmap" in nd["scanned_tools"]
    assert {p["port"] for p in nd["open_ports"]} == {445, 80}

    # Findings: 2, active + unpromoted, source 'import', severity/cvss/cve parsed.
    findings = findings_store.list_findings("e1", active_only=True)
    assert len(findings) == 2
    by_asset = {f["asset"]: f for f in findings}
    assert set(by_asset) == {"10.0.0.5", "10.0.0.7"}
    for f in findings:
        assert f["source"] == "import"
        assert f["promoted"] is False
    nessus_f = by_asset["10.0.0.7"]
    assert nessus_f["severity"] == "high"
    assert nessus_f["cvss"] == 5.9
    assert nessus_f["cve_ids"] == ["CVE-2016-2107"]
    assert by_asset["10.0.0.5"]["severity"] == "critical"


def test_reimport_is_idempotent(client):
    result = _parse(("scan.xml", _NMAP), ("s.nessus", _NESSUS),
                    ("h.jsonl", _HTTPX), ("u.json", _BH_USER))
    first = _post(client, result).json()
    assert first["findings_new"] == 2
    second = _post(client, result).json()
    assert second["hosts_added"] == 0
    assert second["web_added"] == 0
    assert second["ports_added"] == 0
    assert second["findings_new"] == 0
    assert second["findings_added"] >= 2          # reconciled as updates
    # No duplicate nodes or findings.
    assert len(load_funnel("e1").nodes) == 3
    assert len(findings_store.list_findings("e1")) == 2


def test_masscan_host_yields_ports_but_no_findings(client):
    doc = json.dumps([{"ip": "10.0.0.9", "ports": [
        {"port": 3389, "proto": "tcp", "status": "open"},
        {"port": 445, "proto": "tcp", "status": "open"}]}]).encode()
    result = _parse(("m.json", doc))
    body = _post(client, result).json()
    assert body["ports_added"] == 2
    assert body["findings_new"] == 0             # masscan carries no vuln reasons
    assert findings_store.list_findings("e1") == []
    assert set(p["port"] for p in load_funnel("e1").nodes["10.0.0.9"].data["open_ports"]) == {3389, 445}


def test_out_of_scope_host_eliminated(client):
    # 8.8.8.8 is outside the engagement's 10.0.0.0/8 + example.com scope.
    doc = json.dumps([{"ip": "8.8.8.8", "ports": [
        {"port": 445, "proto": "tcp", "status": "open"}]}]).encode()
    result = _parse(("m.json", doc))
    body = _post(client, result).json()
    assert body["out_of_scope"] == 1
    node = load_funnel("e1").nodes["8.8.8.8"]
    assert not node.alive
    assert node.eliminated_stage == Stage.SEED
    # An eliminated node gets no ports attached.
    assert not node.data.get("open_ports")


def test_out_of_scope_findings_skipped(client):
    # A vuln finding for an out-of-scope host must be dropped too — symmetric with the funnel,
    # not just the node eliminated while the finding leaks in (review fix).
    nessus_oos = _NESSUS.replace(b"10.0.0.7", b"8.8.8.7")
    result = _parse(("s.nessus", nessus_oos))
    body = _post(client, result).json()
    assert body["out_of_scope"] == 1
    assert body["findings_new"] == 0
    assert findings_store.list_findings("e1") == []
    assert any("out-of-scope finding" in w for w in body["warnings"])


def test_import_ports_merge_does_not_clobber_live_scan(client):
    # A prior LIVE scan wrote a rich port (service/version/cpe) + a real scan record. Importing a
    # masscan that lists the same bare port must FILL BLANKS only — never blank the live fields or
    # overwrite the live scan record (review fix).
    from src.osint.active_funnel.store import save_funnel
    funnel = load_funnel("e1")
    funnel.seed(["10.0.0.9"], [])
    node = funnel.nodes["10.0.0.9"]
    node.data["open_ports"] = [{"port": 445, "proto": "tcp", "service": "microsoft-ds",
                                "product": "Samba", "version": "4.6.2", "cpe": ["cpe:/a:samba"]}]
    node.data["scans"] = {"nmap": {"tool": "nmap", "output": "REAL LIVE OUTPUT", "exit_code": 0}}
    save_funnel(funnel)

    masscan = json.dumps([{"ip": "10.0.0.9", "ports": [{"port": 445, "proto": "tcp", "status": "open"}]}]).encode()
    body = _post(client, _parse(("m.json", masscan))).json()
    assert body["ports_added"] == 0                       # 445 already present → merged, not added

    node = load_funnel("e1").nodes["10.0.0.9"]
    p445 = {p["port"]: p for p in node.data["open_ports"]}[445]
    assert p445["service"] == "microsoft-ds"             # live service preserved, not blanked
    assert p445["version"] == "4.6.2"
    assert p445["cpe"] == ["cpe:/a:samba"]               # live-only field untouched
    assert node.data["scans"]["nmap"]["output"] == "REAL LIVE OUTPUT"   # real scan not clobbered


def test_host_and_web_same_value_union_ports(client):
    # nmap host 10.0.0.5 (445,80) + an httpx endpoint that resolves to the SAME value must NOT
    # drop either scanner's ports, must count as ONE host (not web), and keep host provenance.
    httpx_same = (json.dumps({"url": "https://10.0.0.5/", "status_code": 200,
                              "webserver": "nginx"}) + "\n").encode()
    result = _parse(("scan.xml", _NMAP), ("h.jsonl", httpx_same))
    body = _post(client, result).json()
    assert body["hosts_added"] == 1          # one node, attributed to the host target (precedence)
    assert body["web_added"] == 0
    assert body["ports_added"] == 3          # nmap 445+80 unioned with httpx 443

    node = load_funnel("e1").nodes["10.0.0.5"]
    assert {p["port"] for p in node.data["open_ports"]} == {445, 80, 443}
    assert "nmap" in node.data["scans"]      # host scanner wins provenance over httpx


def test_unknown_engagement_404(client):
    result = _parse(("scan.xml", _NMAP))
    r = _post(client, result, engagement_id="nope")
    assert r.status_code == 404


# ── AI parser candidates: additive `data` + explicit `findings` on import ─────
def _ai_result(*targets) -> dict:
    return {"sources": ["AI Parser"], "stats": {}, "severity_counts": {},
            "target_count": len(targets), "targets": list(targets), "warnings": []}


def test_ai_candidate_merges_data_and_findings(client):
    # An AI candidate carries the extra `data` (node.data fields) + explicit `findings` keys the
    # deterministic parsers never emit. Import must seed the node, attach ports, merge the data
    # (fill-blank), write override-vocab under data['overrides'], and create the finding.
    tgt = {"name": "10.0.0.5", "id": "10.0.0.5", "type": "host", "domain": "", "enabled": True,
           "score": 0, "severity": "high", "tags": ["ai-extracted"], "source": "ai",
           "reasons": [],
           "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "version": "1.18"}],
           "data": {"scheme": "https", "title": "Portal", "os": "Linux", "net_asn": "AS13335"},
           "findings": [{"asset": "10.0.0.5", "title": "Outdated nginx", "severity": "high",
                         "cvss": 7.5, "cve_ids": ["CVE-2021-23017"], "category": "vulnerability",
                         "description": "nginx 1.18 affected by CVE-2021-23017"}]}
    body = _post(client, _ai_result(tgt)).json()
    assert body["hosts_added"] == 1
    assert body["ports_added"] == 1
    assert body["findings_new"] == 1

    node = load_funnel("e1").nodes["10.0.0.5"]
    assert node.data["scheme"] == "https" and node.data["os"] == "Linux"
    assert node.data["net_asn"] == "AS13335"
    # override-vocab fields (scheme, title) are re-asserted via data['overrides'].
    assert node.data["overrides"]["scheme"] == "https"
    assert node.data["overrides"]["title"] == "Portal"
    assert "os" not in node.data["overrides"]       # os is not an override field
    findings = findings_store.list_findings("e1", active_only=True)
    assert len(findings) == 1 and findings[0]["cve_ids"] == ["CVE-2021-23017"]


def test_ai_data_merge_is_fill_blank(client):
    # A live probe already wrote a title; the AI import must NOT clobber it.
    from src.osint.active_funnel.store import save_funnel
    funnel = load_funnel("e1")
    funnel.seed(["10.0.0.5"], [])
    funnel.nodes["10.0.0.5"].data["title"] = "LIVE TITLE"
    save_funnel(funnel)

    tgt = {"name": "10.0.0.5", "type": "host", "data": {"title": "AI TITLE", "server": "nginx"},
           "reasons": [], "tags": []}
    _post(client, _ai_result(tgt))
    node = load_funnel("e1").nodes["10.0.0.5"]
    assert node.data["title"] == "LIVE TITLE"       # live value preserved
    assert node.data["server"] == "nginx"           # blank field filled


def test_ai_finding_secret_is_redacted(client):
    tgt = {"name": "10.0.0.6", "type": "host", "tags": [], "reasons": [],
           "findings": [{"asset": "10.0.0.6", "title": "Exposed key",
                         "severity": "high", "category": "exposure",
                         "description": "AWS key AKIAIOSFODNN7EXAMPLE and secret "
                                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY leaked"}]}
    _post(client, _ai_result(tgt))
    f = findings_store.list_findings("e1", active_only=True)[0]
    assert "AKIAIOSFODNN7EXAMPLE" not in f["description"]
    assert "wJalrXUtnFEMI" not in f["description"]


def test_ai_out_of_scope_candidate_dropped(client):
    tgt = {"name": "8.8.8.8", "type": "host", "tags": [], "reasons": [],
           "data": {"os": "Linux"},
           "findings": [{"asset": "8.8.8.8", "title": "x", "severity": "high", "category": "exposure"}]}
    body = _post(client, _ai_result(tgt)).json()
    assert body["out_of_scope"] == 1
    assert body["findings_new"] == 0                # network finding for OOS host dropped
    assert not load_funnel("e1").nodes["8.8.8.8"].alive


def _post_expand(client, result, assets, engagement_id="e1"):
    return client.post("/api/parser/import-to-engagement",
                       json={"engagement_id": engagement_id, "result": result,
                             "expand_scope_assets": assets})


def _scope(engagement_id="e1") -> dict:
    with database.get_conn() as c:
        return json.loads(c.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()["scope_json"])


def test_ai_expand_scope_accepts_out_of_scope_ip(client):
    # An accepted out-of-scope IP is ADDED to scope + imported, not dropped.
    tgt = {"name": "8.8.8.8", "type": "host", "tags": [], "reasons": [],
           "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": ""}],
           "findings": [{"asset": "8.8.8.8", "title": "Public admin", "severity": "high",
                         "category": "exposure"}]}
    body = _post_expand(client, _ai_result(tgt), ["8.8.8.8"]).json()
    assert body["scope_added"] == 1
    assert body["scope_added_assets"] == ["8.8.8.8"]
    assert body["out_of_scope"] == 0            # accepted, not eliminated
    assert body["hosts_added"] == 1
    assert body["findings_new"] == 1            # its network finding is kept now, not dropped
    assert load_funnel("e1").nodes["8.8.8.8"].alive
    assert "8.8.8.8" in _scope().get("ips", [])   # persisted to scope


def test_ai_expand_scope_adds_hostname_to_domains(client):
    tgt = {"name": "evil.attacker.net", "type": "host", "tags": [], "reasons": [],
           "data": {"os": "Linux"}}
    body = _post_expand(client, _ai_result(tgt), ["evil.attacker.net"]).json()
    assert body["scope_added"] == 1
    assert "evil.attacker.net" in _scope().get("domains", [])
    # A subsequent normal import (no expand) now sees it as in-scope.
    again = _post(client, _ai_result(tgt)).json()
    assert again["out_of_scope"] == 0


def test_ai_expand_scope_is_allowlist_bounded(client):
    # ONLY assets in the allowlist are added, even if others in the batch are out of scope.
    a = {"name": "1.2.3.4", "type": "host", "tags": [], "reasons": [], "data": {"os": "L"}}
    b = {"name": "5.6.7.8", "type": "host", "tags": [], "reasons": [], "data": {"os": "L"}}
    body = _post_expand(client, _ai_result(a, b), ["1.2.3.4"]).json()   # only a accepted
    assert body["scope_added"] == 1 and body["scope_added_assets"] == ["1.2.3.4"]
    assert body["out_of_scope"] == 1            # b not in allowlist → dropped
    assert "1.2.3.4" in _scope().get("ips", []) and "5.6.7.8" not in _scope().get("ips", [])


def test_ai_expand_scope_leaves_in_scope_untouched(client):
    # An in-scope target must NOT be added to scope even when named in the allowlist.
    before = _scope()
    tgt = {"name": "10.0.0.5", "type": "host", "tags": [], "reasons": [],
           "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": ""}]}
    body = _post_expand(client, _ai_result(tgt), ["10.0.0.5"]).json()
    assert body["scope_added"] == 0
    assert _scope().get("ips", []) == before.get("ips", [])


def test_ai_expand_scope_rejects_wildcard_hostname(client):
    # A web-endpoint whose cleaned host is a wildcard must NOT widen scope to a whole suffix.
    tgt = {"name": "https://*.attacker.net/", "type": "web-endpoint", "tags": [], "reasons": [],
           "findings": [{"asset": "*.attacker.net", "title": "x", "severity": "high",
                         "category": "exposure"}]}
    body = _post_expand(client, _ai_result(tgt), ["*.attacker.net"]).json()
    assert body["scope_added"] == 0
    assert "*.attacker.net" not in _scope().get("domains", [])


def test_ai_expand_scope_unconfigured_persists_all_accepted(client_noscope):
    # Regression: on an UNCONFIGURED (fail-closed) scope, BOTH accepted hosts must be persisted +
    # imported — the single-target fallback self-auth must not hide the alphabetically-first one.
    a = {"name": "a.example.net", "type": "host", "tags": [], "reasons": [], "data": {"os": "L"}}
    b = {"name": "b.example.net", "type": "host", "tags": [], "reasons": [], "data": {"os": "L"}}
    body = client_noscope.post("/api/parser/import-to-engagement",
        json={"engagement_id": "e1", "result": _ai_result(a, b),
              "expand_scope_assets": ["a.example.net", "b.example.net"]}).json()
    assert body["scope_added"] == 2
    assert set(body["scope_added_assets"]) == {"a.example.net", "b.example.net"}
    assert body["out_of_scope"] == 0
    nodes = load_funnel("e1").nodes
    assert nodes["a.example.net"].alive and nodes["b.example.net"].alive
    dom = _scope().get("domains", [])
    assert "a.example.net" in dom and "b.example.net" in dom


def test_ai_import_is_idempotent(client):
    tgt = {"name": "10.0.0.5", "type": "host", "tags": [], "reasons": [],
           "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": ""}],
           "data": {"title": "Portal"},
           "findings": [{"asset": "10.0.0.5", "title": "Outdated nginx", "severity": "high",
                         "cvss": 7.5, "cve_ids": ["CVE-2021-23017"], "category": "vulnerability"}]}
    first = _post(client, _ai_result(tgt)).json()
    assert first["findings_new"] == 1
    second = _post(client, _ai_result(tgt)).json()
    assert second["hosts_added"] == 0 and second["ports_added"] == 0 and second["findings_new"] == 0
    assert len(load_funnel("e1").nodes) == 1
    assert len(findings_store.list_findings("e1")) == 1
