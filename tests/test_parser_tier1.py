"""Tier-1 external-file parsers (Nmap XML, Nessus XML, Nuclei JSONL, Certipy JSON).

Exercises each parser standalone with minimal fixtures, then round-trips through
the shared `analyze_uploads` classifier so the routing (XML/JSONL/JSON) works
end-to-end.
"""
from __future__ import annotations

import json

from src.parsers import analyze_uploads, classify_upload
from src.parsers.common import Target


# ── Nmap ─────────────────────────────────────────────────────────────────────
_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94" start="1700000000">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="dc01.corp.local" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Microsoft Windows Server 2008 R2"/>
        <script id="smb-vuln-ms17-010" output="  State: VULNERABLE&#10;  MS17-010"/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open"/>
        <service name="ms-wbt-server"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.0.0.6" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


def test_nmap_parses_up_hosts_and_scores_eternalblue():
    res = analyze_uploads([("scan.xml", _NMAP_XML.encode())])
    assert "Nmap" in res["sources"]
    assert res["target_count"] == 1
    t = res["targets"][0]
    assert t["type"] == "host"
    assert "10.0.0.5" in t["name"] and "dc01" in t["name"]
    # SMB + RDP + EternalBlue → critical band
    assert t["severity"] == "critical"
    assert "eternalblue" in t["tags"]
    reason_texts = " | ".join(r["text"] for r in t["reasons"])
    assert "445/tcp open" in reason_texts and "EternalBlue" in reason_texts
    # ATT&CK label appended for EternalBlue → T1210
    assert any("T1210" in a for a in t["attack"])


def test_nmap_skips_down_hosts():
    res = analyze_uploads([("scan.xml", _NMAP_XML.encode())])
    assert res["stats"]["nmap_hosts_up"] == 1


def test_nmap_classifier_recognizes_xml_by_content():
    # No .xml extension, but the <?xml prolog should still route to the parser.
    assert classify_upload("nmap_out", _NMAP_XML.encode()) == "parser"


# ── Nessus ───────────────────────────────────────────────────────────────────
_NESSUS_XML = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report name="scan">
    <ReportHost name="10.0.0.7">
      <HostProperties>
        <tag name="host-ip">10.0.0.7</tag>
        <tag name="host-fqdn">web01.corp.local</tag>
      </HostProperties>
      <ReportItem port="445" protocol="tcp" severity="4" pluginID="97833" pluginName="MS17-010 EternalBlue">
        <cve>CVE-2017-0143</cve>
        <cvss3_base_score>9.3</cvss3_base_score>
        <exploit_available>true</exploit_available>
        <exploited_by_malware>true</exploited_by_malware>
      </ReportItem>
      <ReportItem port="443" protocol="tcp" severity="2" pluginID="12345" pluginName="TLS 1.0 Enabled">
        <cvss3_base_score>5.3</cvss3_base_score>
      </ReportItem>
      <ReportItem port="0" protocol="tcp" severity="0" pluginID="11219" pluginName="Info banner"/>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""


def test_nessus_scores_by_cvss_and_flags_ItW():
    res = analyze_uploads([("scan.nessus", _NESSUS_XML.encode())])
    assert "Nessus" in res["sources"]
    assert res["target_count"] == 1
    t = res["targets"][0]
    assert t["type"] == "host"
    assert "web01" in t["name"]
    assert t["severity"] == "critical"
    assert "known-cve-critical" in t["tags"] and "known-exploit" in t["tags"]
    texts = " | ".join(r["text"] for r in t["reasons"])
    assert "MS17-010" in texts and "CVE-2017-0143" in texts and "in-the-wild" in texts
    # Info-severity item is dropped (severity=0)
    assert "Info banner" not in texts
    assert res["stats"]["nessus_critical"] == 1


def test_nessus_classifier_dot_nessus_ext():
    assert classify_upload("scan.nessus", _NESSUS_XML.encode()) == "parser"


# ── Nuclei ────────────────────────────────────────────────────────────────────
_NUCLEI_JSONL = "\n".join([
    json.dumps({"template-id": "CVE-2021-44228", "host": "https://a.example.com",
                "info": {"name": "Apache Log4j RCE", "severity": "critical",
                          "tags": ["cve", "rce"],
                          "classification": {"cve-id": ["CVE-2021-44228"]}}}),
    json.dumps({"template-id": "http-missing-security-headers", "host": "https://a.example.com",
                "info": {"name": "Missing headers", "severity": "info"}}),
    json.dumps({"template-id": "subdomain-takeover", "host": "https://b.example.com",
                "info": {"name": "Subdomain takeover — Azure", "severity": "high",
                          "tags": ["takeover"]}}),
    "",
    "not-json{{",
])


def test_nuclei_groups_by_host_and_maps_severity():
    res = analyze_uploads([("out.jsonl", _NUCLEI_JSONL.encode())])
    assert "Nuclei" in res["sources"]
    assert res["target_count"] == 2
    by_host = {t["name"]: t for t in res["targets"]}
    a = by_host["https://a.example.com"]
    assert a["type"] == "web-endpoint"
    assert a["severity"] == "critical"
    assert "known-cve" in a["tags"] and "web-cve" in a["tags"] and "web-rce" in a["tags"]
    assert any("Log4j" in r["text"] for r in a["reasons"])
    b = by_host["https://b.example.com"]
    assert "web-takeover" in b["tags"]
    # Malformed line was skipped, no crash.
    assert res["stats"]["nuclei_findings"] == 3


def test_nuclei_classifier_no_ext():
    # Nuclei often gets piped to a file without .jsonl extension — content sniff must catch.
    assert classify_upload("results", _NUCLEI_JSONL.encode()) == "parser"


# ── Certipy ───────────────────────────────────────────────────────────────────
_CERTIPY = {
    "Certificate Authorities": {"CORP-CA": {"CA Name": "CORP-CA", "DNS Name": "ca.corp.local"}},
    "Certificate Templates": {
        "0": {"Template Name": "User-Enroll-Client", "Enabled": True,
              "Certificate Authorities": ["CORP-CA"],
              "Enrollment Rights": ["CORP\\Domain Users"],
              "[!] Vulnerabilities": {
                  "ESC1": "Enrollee Supplies Subject and CA grants any-purpose EKU"}},
        "1": {"Template Name": "Machine", "Enabled": True,
              "Vulnerabilities": {"ESC8": "Web-enrollment endpoints allow NTLM relay"}},
        "2": {"Template Name": "SafeTemplate", "Enabled": True,
              "Vulnerabilities": {}},
    },
}


def test_certipy_flags_esc_templates_as_critical():
    res = analyze_uploads([("certipy.json", json.dumps(_CERTIPY).encode())])
    assert "Certipy" in res["sources"]
    assert res["target_count"] == 2
    names = sorted(t["name"] for t in res["targets"])
    assert names == ["Machine", "User-Enroll-Client"]
    for t in res["targets"]:
        assert t["type"] == "cert-template"
        assert t["severity"] == "critical"
        assert any(tag.startswith("ADCS-ESC") for tag in t["tags"])
        # Shared ATT&CK mapping: any ADCS-* tag → T1649.
        assert any("T1649" in a for a in t["attack"])
    assert res["stats"]["certipy_esc_findings"] == 2


def test_classifier_recognizes_certipy_json():
    assert classify_upload("cert.json", json.dumps(_CERTIPY).encode()) == "parser"


# ── Cross-cutting: multi-source ingest merges ────────────────────────────────
def test_multi_source_ingest_records_all_sources():
    res = analyze_uploads([
        ("scan.xml", _NMAP_XML.encode()),
        ("scan.nessus", _NESSUS_XML.encode()),
        ("nuclei.jsonl", _NUCLEI_JSONL.encode()),
        ("cert.json", json.dumps(_CERTIPY).encode()),
    ])
    assert set(res["sources"]) == {"Nmap", "Nessus", "Nuclei", "Certipy"}
    # 1 nmap host + 1 nessus host + 2 nuclei endpoints + 2 certipy templates = 6
    assert res["target_count"] == 6


def test_bad_xml_records_warning_not_crash():
    res = analyze_uploads([("bad.xml", b"<?xml version='1.0'?><nmaprun><host>")])
    assert res["target_count"] == 0
    assert any("invalid XML" in w for w in res["warnings"])
