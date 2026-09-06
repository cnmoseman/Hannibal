"""Structured open-port surfacing on parsed Targets (feeds the Active-funnel import).

The port shape is the funnel superset {port, proto, service, product, version}; the key is
emitted ONLY when a parser actually saw ports, so every identity parser's finalized dict is
unchanged (byte-identical guarantee for the existing parser tests).
"""
from __future__ import annotations

import json

from src.parsers import analyze_uploads
from src.parsers.common import Target


# ── Target.add_port unit ───────────────────────────────────────────────────────
def test_add_port_dedupe_and_blank_enrich():
    t = Target(name="h", ttype="host", node_id="h")
    t.add_port(445, "tcp", "microsoft-ds", "Samba", "4.6.2")
    t.add_port(445, "tcp", "", "", "")            # duplicate — no new row, keeps values
    assert t.ports == [{"port": 445, "proto": "tcp", "service": "microsoft-ds",
                        "product": "Samba", "version": "4.6.2"}]
    # A later call with fresh detail fills only the blanks it can.
    t2 = Target(name="h2", ttype="host", node_id="h2")
    t2.add_port(80, "tcp", "", "", "")
    t2.add_port(80, "tcp", "http", "", "nginx")
    assert t2.ports == [{"port": 80, "proto": "tcp", "service": "http",
                         "product": "", "version": "nginx"}]
    # UDP vs TCP on the same number are distinct rows.
    t2.add_port(53, "udp", "domain")
    t2.add_port(53, "tcp", "domain")
    assert len([p for p in t2.ports if p["port"] == 53]) == 2


def test_add_port_rejects_junk():
    t = Target(name="h", ttype="host", node_id="h")
    t.add_port(0)
    t.add_port(-1)
    t.add_port("nope")
    t.add_port(None)
    assert t.ports == []


def test_finalize_omits_ports_when_none():
    """Identity parsers never call add_port → no 'ports' key (existing dict is unchanged)."""
    t = Target(name="alice@corp", ttype="user", node_id="S-1-5")
    t.add("Kerberoastable", 20, "high")
    assert "ports" not in t.finalize()


# ── nmap ───────────────────────────────────────────────────────────────────────
_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/>
        <service name="microsoft-ds" product="Samba smbd" version="4.6.2"/>
        <script id="smb-vuln-ms17-010" output="State: VULNERABLE MS17-010"/></port>
      <port protocol="tcp" portid="80"><state state="open"/>
        <service name="http"/></port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_surfaces_structured_ports_with_version():
    res = analyze_uploads([("scan.xml", _NMAP_XML.encode())])
    t = res["targets"][0]
    ports = {p["port"]: p for p in t["ports"]}
    assert set(ports) == {445, 80}
    assert ports[445]["proto"] == "tcp"
    assert ports[445]["service"] == "microsoft-ds"
    assert ports[445]["product"] == "Samba smbd"
    assert ports[445]["version"] == "4.6.2"
    assert ports[80]["service"] == "http"


# ── masscan ────────────────────────────────────────────────────────────────────
def test_masscan_ports_blank_service():
    doc = json.dumps([{"ip": "10.0.0.9", "ports": [
        {"port": 3389, "proto": "tcp", "status": "open"}]}]).encode()
    res = analyze_uploads([("masscan.json", doc)])
    t = res["targets"][0]
    assert t["ports"] == [{"port": 3389, "proto": "tcp", "service": "",
                           "product": "", "version": ""}]


# ── nessus (many items, one port → one row) ───────────────────────────────────
_NESSUS_XML = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="s">
  <ReportHost name="10.0.0.7">
    <HostProperties><tag name="host-ip">10.0.0.7</tag></HostProperties>
    <ReportItem port="443" protocol="tcp" severity="3" pluginName="TLS issue" svc_name="www">
      <cve>CVE-2016-2107</cve></ReportItem>
    <ReportItem port="443" protocol="tcp" severity="2" pluginName="Weak cipher" svc_name="www"/>
  </ReportHost>
</Report></NessusClientData_v2>
"""


def test_nessus_collapses_duplicate_port_items():
    res = analyze_uploads([("scan.nessus", _NESSUS_XML.encode())])
    t = res["targets"][0]
    ports = t["ports"]
    assert len(ports) == 1
    assert ports[0]["port"] == 443 and ports[0]["proto"] == "tcp"
    assert ports[0]["service"] == "www"


# ── httpx (port derived from the URL) ─────────────────────────────────────────
def test_httpx_derives_port_from_url_scheme():
    doc = (json.dumps({"url": "https://web.example.com/admin", "status_code": 200,
                       "webserver": "nginx"}) + "\n").encode()
    res = analyze_uploads([("httpx.jsonl", doc)])
    t = res["targets"][0]
    assert t["type"] == "web-endpoint"
    # The HTTP Server banner is the port's PRODUCT (nginx), not its version — a bare probe has
    # no service version, so version stays blank.
    assert t["ports"] == [{"port": 443, "proto": "tcp", "service": "https",
                           "product": "nginx", "version": ""}]


def test_httpx_explicit_port_wins():
    doc = (json.dumps({"url": "http://web.example.com:8080/", "status_code": 200}) + "\n").encode()
    res = analyze_uploads([("httpx.jsonl", doc)])
    t = res["targets"][0]
    assert t["ports"][0]["port"] == 8080 and t["ports"][0]["service"] == "http"


# ── guard: identity target has no ports key ───────────────────────────────────
def test_bloodhound_user_has_no_ports_key():
    users = json.dumps({"meta": {"type": "users", "count": 1}, "data": [
        {"ObjectIdentifier": "S-1-1", "Properties": {
            "name": "SVC@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "hasspn": True, "serviceprincipalnames": ["MSSQL/sql01"]}}]}).encode()
    res = analyze_uploads([("users.json", users)])
    assert res["targets"], "expected a kerberoastable user target"
    for t in res["targets"]:
        assert "ports" not in t
