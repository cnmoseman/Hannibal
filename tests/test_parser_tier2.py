"""Tier-2 external-file parsers (PingCastle XML, httpx JSONL, Masscan JSON, Burp XML)."""
from __future__ import annotations

import json

from src.parsers import analyze_uploads, classify_upload


# ── PingCastle ───────────────────────────────────────────────────────────────
_PINGCASTLE = """<?xml version="1.0"?>
<HealthcheckData>
  <DomainFQDN>corp.local</DomainFQDN>
  <DomainNetBIOSName>CORP</DomainNetBIOSName>
  <DomainFunctionalLevel>Windows2016Domain</DomainFunctionalLevel>
  <GlobalScore>65</GlobalScore>
  <RiskRules>
    <HealthcheckRiskRule>
      <RiskId>A-PreWin2000Anonymous</RiskId>
      <Category>Anomalies</Category>
      <Points>45</Points>
      <Model>PreWin2000</Model>
      <Rationale>Pre-Windows 2000 compatibility gives Anonymous access to enumerate users.</Rationale>
    </HealthcheckRiskRule>
    <HealthcheckRiskRule>
      <RiskId>P-AdminEnum</RiskId>
      <Category>PrivilegedAccounts</Category>
      <Points>15</Points>
      <Rationale>Domain admins can be enumerated by any authenticated user.</Rationale>
    </HealthcheckRiskRule>
  </RiskRules>
</HealthcheckData>
"""


def test_pingcastle_scores_domain_and_flags_categories():
    res = analyze_uploads([("ad_hc.xml", _PINGCASTLE.encode())])
    assert "PingCastle" in res["sources"]
    assert res["target_count"] == 1
    t = res["targets"][0]
    assert t["type"] == "ad-domain" and t["name"] == "corp.local"
    assert t["severity"] == "critical"
    tags = set(t["tags"])
    assert "ad-anomaly" in tags and "ad-privileged" in tags
    texts = " | ".join(r["text"] for r in t["reasons"])
    assert "Global Score" in texts and "A-PreWin2000Anonymous" in texts
    assert res["stats"]["pingcastle_rules"] == 2
    # ATT&CK mapping from tag
    assert any("T1078" in a for a in t["attack"])


# ── httpx ────────────────────────────────────────────────────────────────────
_HTTPX_JSONL = "\n".join([
    json.dumps({"url": "https://admin.example.com/admin/", "status_code": 200,
                "title": "Login", "webserver": "Apache/2.2.15 (CentOS)"}),
    json.dumps({"url": "https://dangling.example.com", "status_code": 404,
                "title": "", "cnames": ["target.cloudfront.net"]}),
    json.dumps({"url": "https://normal.example.com", "status_code": 200,
                "title": "Home", "webserver": "nginx"}),
])


def test_httpx_takeover_and_legacy_signals():
    res = analyze_uploads([("httpx.jsonl", _HTTPX_JSONL.encode())])
    assert "httpx" in res["sources"]
    by = {t["name"]: t for t in res["targets"]}
    a = by["https://admin.example.com/admin/"]
    assert "web-legacy" in a["tags"] and "web-exposed" in a["tags"]
    assert a["severity"] in ("high", "medium")
    d = by["https://dangling.example.com"]
    assert "web-takeover" in d["tags"] and d["severity"] == "critical"
    n = by["https://normal.example.com"]
    assert n["severity"] in ("info", "low")


def test_httpx_classifier_no_ext():
    assert classify_upload("scan", _HTTPX_JSONL.encode()) == "parser"


# ── subfinder host list ──────────────────────────────────────────────────────
_HOSTLIST = "\n".join([
    "app.example.com",
    "api.example.com",
    "dev.example.com",
    "# comments allowed",
    "",
])


def test_hostlist_creates_low_signal_targets():
    res = analyze_uploads([("subs.txt", _HOSTLIST.encode())])
    assert "subfinder" in res["sources"]
    assert res["stats"]["subfinder_hosts"] == 3
    for t in res["targets"]:
        assert t["type"] == "web-endpoint"


def test_hostlist_ignored_without_ext_when_not_all_hosts():
    # A .txt that isn't a clean host list must NOT be swallowed.
    junk = b"just some random notes\nnot a domain\n"
    assert classify_upload("notes.txt", junk) == "unknown"


# ── IP list (Lee Baird's Discover: ips.txt / hosts.txt) ───────────────────────
_IPLIST = "\n".join([
    "192.0.2.10",
    "192.0.2.11",
    "198.51.100.5",
    "2001:db8::1",
    "# comments allowed",
    "",
])


def test_iplist_imports_discover_style_ip_inventory():
    # Discover emits one IP per line; this must import like a subfinder host list
    # (the FQDN-only regex used to reject it, so ips.txt was silently dropped).
    res = analyze_uploads([("ips.txt", _IPLIST.encode())])
    assert "subfinder" in res["sources"]
    assert res["stats"]["subfinder_hosts"] == 4
    names = {t["name"] for t in res["targets"]}
    assert "192.0.2.10" in names and "2001:db8::1" in names


def test_mixed_host_and_ip_list_imports():
    mixed = b"app.example.com\n10.0.0.5\napi.example.com\n"
    res = analyze_uploads([("assets.txt", mixed)])
    assert res["stats"]["subfinder_hosts"] == 3


def test_invalid_ip_octets_are_not_treated_as_a_list():
    # 999.x is neither a valid IP nor an FQDN → must not import as targets.
    junk = b"999.999.999.999\n1234.5.6.7\n"
    assert classify_upload("bad.txt", junk) == "unknown"


# ── Masscan ──────────────────────────────────────────────────────────────────
_MASSCAN = json.dumps([
    {"ip": "10.0.0.5", "timestamp": "1", "ports": [
        {"port": 445, "proto": "tcp", "status": "open"},
        {"port": 3389, "proto": "tcp", "status": "open"}]},
    {"ip": "10.0.0.6", "timestamp": "1", "ports": [
        {"port": 22, "proto": "tcp", "status": "open"}]},
])


def test_masscan_groups_by_ip_and_scores_high_value_ports():
    res = analyze_uploads([("masscan.json", _MASSCAN.encode())])
    assert "Masscan" in res["sources"]
    assert res["target_count"] == 2
    by_ip = {t["name"]: t for t in res["targets"]}
    a = by_ip["10.0.0.5"]
    assert "port-smb-exposed" in a["tags"] and "port-rdp-exposed" in a["tags"]
    assert res["stats"]["masscan_ports"] == 3


# ── Burp ─────────────────────────────────────────────────────────────────────
_BURP = """<?xml version="1.0"?>
<issues burpVersion="2024.5">
  <issue>
    <serialNumber>12345</serialNumber>
    <type>1</type>
    <name>SQL injection</name>
    <host>https://target.example.com</host>
    <path>/login</path>
    <severity>High</severity>
    <confidence>Certain</confidence>
  </issue>
  <issue>
    <serialNumber>67890</serialNumber>
    <name>Cross-site scripting (reflected)</name>
    <host>https://target.example.com</host>
    <path>/search</path>
    <severity>Medium</severity>
    <confidence>Tentative</confidence>
  </issue>
  <issue>
    <serialNumber>99999</serialNumber>
    <name>Directory listing</name>
    <host>https://target.example.com</host>
    <path>/backup/</path>
    <severity>Information</severity>
    <confidence>Certain</confidence>
  </issue>
</issues>
"""


def test_burp_groups_by_host_and_tags_by_class():
    # Include a NULL byte to prove strip_nulls is in the ingest path.
    payload = _BURP.encode().replace(b"<name>", b"<name>\x00", 1)
    res = analyze_uploads([("burp.xml", payload)])
    assert "Burp" in res["sources"]
    assert res["target_count"] == 1
    t = res["targets"][0]
    assert "web-sqli" in t["tags"] and "web-xss" in t["tags"]
    assert t["severity"] == "high"
    assert res["stats"]["burp_issues"] == 3
    assert res["stats"]["burp_high"] == 1


def test_burp_confidence_tentative_downshifts():
    # A tentative Medium XSS should not equal a certain Medium XSS in weight.
    # Weight halved + band drops when tentative.
    res = analyze_uploads([("burp.xml", _BURP.encode())])
    t = res["targets"][0]
    xss = next(r for r in t["reasons"] if "Cross-site" in r["text"])
    assert xss["severity"] in ("low",)


# ── Cross-cutting: everything together ───────────────────────────────────────
def test_all_tier2_sources_merge_cleanly():
    res = analyze_uploads([
        ("ad.xml", _PINGCASTLE.encode()),
        ("httpx.jsonl", _HTTPX_JSONL.encode()),
        ("subs.txt", _HOSTLIST.encode()),
        ("masscan.json", _MASSCAN.encode()),
        ("burp.xml", _BURP.encode()),
    ])
    assert set(res["sources"]) == {"PingCastle", "httpx", "subfinder", "Masscan", "Burp"}
