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
