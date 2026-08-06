"""Tier-3 external-file parsers: ZAP, ScoutSuite, Prowler (OCSF), CloudFox, secretsdump."""
from __future__ import annotations

import json

from src.parsers import analyze_uploads, classify_upload


# ── ZAP (JSON) ────────────────────────────────────────────────────────────────
_ZAP_JSON = {
    "@programName": "ZAP",
    "site": [{
        "@name": "https://target.example.com",
        "alerts": [
            {"alert": "SQL Injection", "riskdesc": "High (Medium)", "confidence": "High",
             "instances": [{"uri": "https://target.example.com/login"}]},
            {"alert": "Cross Site Scripting (Reflected)", "riskdesc": "Medium (Low)", "confidence": "Low",
             "instances": [{"uri": "https://target.example.com/search"}]},
        ]
    }]
}


def test_zap_json_flags_web_findings():
    res = analyze_uploads([("zap.json", json.dumps(_ZAP_JSON).encode())])
    assert "ZAP" in res["sources"]
    t = res["targets"][0]
    assert t["type"] == "web-endpoint"
    assert "web-sqli" in t["tags"] and "web-xss" in t["tags"]
    assert t["severity"] in ("high", "medium")


# ── ZAP (XML) ─────────────────────────────────────────────────────────────────
_ZAP_XML = """<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://target.example.com">
    <alerts>
      <alertitem>
        <alert>Path Traversal</alert>
        <riskdesc>High (Medium)</riskdesc>
        <confidence>Medium</confidence>
        <instances><instance><uri>https://target.example.com/file?p=/etc/passwd</uri></instance></instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>
"""


def test_zap_xml_routes_by_root_element():
    res = analyze_uploads([("zap.xml", _ZAP_XML.encode())])
    assert "ZAP" in res["sources"]
    t = res["targets"][0]
    assert "web-lfi" in t["tags"]


# ── ScoutSuite ────────────────────────────────────────────────────────────────
_SCOUT = {
    "provider_code": "aws",
    "provider_name": "Amazon Web Services",
    "last_run": {"time": "2026-07-12T18:00:00Z"},
    "services": {
        "s3": {"findings": {
            "s3-bucket-world-listable": {
                "description": "S3 bucket listable by any AWS user",
                "level": "danger",
                "items": ["arn:aws:s3:::public-bucket"]},
            "s3-bucket-secure-transport-disabled": {
                "description": "Bucket policy does not enforce HTTPS",
                "level": "warning",
                "items": ["arn:aws:s3:::mixed-bucket"]},
        }},
        "iam": {"findings": {
            "iam-user-with-console": {
                "description": "IAM user without MFA",
                "level": "danger",
                "items": ["arn:aws:iam::111:user/admin"]},
        }},
    }
}


def test_scoutsuite_flags_danger_findings():
    res = analyze_uploads([("scout.json", json.dumps(_SCOUT).encode())])
    assert "ScoutSuite" in res["sources"]
    # 2 dangers + 1 warning = 3 resources
    assert res["target_count"] == 3
    dangers = [t for t in res["targets"] if "cloud-danger" in t["tags"]]
    assert len(dangers) == 2
    assert all(t["type"] == "cloud-resource" for t in res["targets"])


def test_scoutsuite_js_wrapper_stripped():
    body = "scoutsuite_results = " + json.dumps(_SCOUT) + ";"
    res = analyze_uploads([("scoutsuite_results.js", body.encode())])
    assert "ScoutSuite" in res["sources"]


# ── Prowler (OCSF) ────────────────────────────────────────────────────────────
_PROWLER = [
    {"metadata": {"product": {"name": "Prowler", "version": "4.5"}},
     "severity": "critical",
     "finding_info": {"title": "S3 bucket public read", "uid": "check.s3.001"},
     "resources": [{"uid": "arn:aws:s3:::exposed-bucket"}]},
    {"metadata": {"product": {"name": "Prowler"}},
     "severity": "medium",
     "finding_info": {"title": "Root MFA missing", "uid": "check.iam.root"},
     "resources": [{"uid": "arn:aws:iam::111:root"}]},
    {"metadata": {"product": {"name": "Prowler"}},
     "severity": "informational",
     "finding_info": {"title": "Info-only check", "uid": "check.info"},
     "resources": [{"uid": "arn:aws:iam::111:user/x"}]},
]


def test_prowler_ocsf_critical_lands_in_critical_band():
    res = analyze_uploads([("prowler.json", json.dumps(_PROWLER).encode())])
    assert "Prowler" in res["sources"]
    by_name = {t["name"]: t for t in res["targets"]}
    exposed = by_name["AWS:arn:aws:s3:::exposed-bucket"]
    assert exposed["severity"] == "critical"
    assert "cloud-danger" in exposed["tags"]


# ── CloudFox ─────────────────────────────────────────────────────────────────
_CLOUDFOX = {
    "command": "role-trusts",
    "account": "111111111111",
    "results": [
        {"Resource": "arn:aws:iam::111:role/AdminRole", "Trust": "*"},
        {"Resource": "arn:aws:iam::111:role/DevRole", "Trust": "222"},
    ],
}


def test_cloudfox_recognizes_command_results():
    res = analyze_uploads([("cf.json", json.dumps(_CLOUDFOX).encode())])
    assert "CloudFox" in res["sources"]
    assert res["target_count"] == 2
    assert all("cloud-danger" in t["tags"] for t in res["targets"])   # role-trusts is high-value


# ── secretsdump ─────────────────────────────────────────────────────────────
# One empty-password account, one shared-hash pair, one normal hash.
_EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
_EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
_SHARED_NT = "aabbccddeeff00112233445566778899"
_SHARED_LM = _EMPTY_LM
_LONE_NT = "9999888877776666555544443333222"  # 31 chars → 32 needed
_LONE_NT = "99998888777766665555444433332222"

_SECRETSDUMP = "\n".join([
    f"Guest:501:{_EMPTY_LM}:{_EMPTY_NT}:::",
    f"alice:1101:{_SHARED_LM}:{_SHARED_NT}:::",
    f"bob:1102:{_SHARED_LM}:{_SHARED_NT}:::",
    f"carol:1103:{_EMPTY_LM}:{_LONE_NT}:::",
])


def test_secretsdump_flags_empty_and_reuse():
    res = analyze_uploads([("dump.txt", _SECRETSDUMP.encode())])
    assert "secretsdump" in res["sources"]
    by = {t["name"]: t for t in res["targets"]}
    assert "password-empty" in by["Guest"]["tags"]
    assert by["Guest"]["severity"] == "critical"
    # alice + bob share hashes → reuse
    assert "password-reuse" in by["alice"]["tags"] and "password-reuse" in by["bob"]["tags"]
    assert "password-reuse" not in by["carol"]["tags"]
    assert res["stats"]["secretsdump_empty_password"] == 1


def test_secretsdump_classifier_by_content():
    # Even without a .secrets extension, the classifier detects the shape.
    assert classify_upload("dump.log", _SECRETSDUMP.encode()) == "parser"


# ── Combined ─────────────────────────────────────────────────────────────────
def test_all_tier3_sources_route_correctly():
    res = analyze_uploads([
        ("zap.json", json.dumps(_ZAP_JSON).encode()),
        ("scout.json", json.dumps(_SCOUT).encode()),
        ("prowler.json", json.dumps(_PROWLER).encode()),
        ("cf.json", json.dumps(_CLOUDFOX).encode()),
        ("dump.txt", _SECRETSDUMP.encode()),
    ])
    assert set(res["sources"]) == {"ZAP", "ScoutSuite", "Prowler", "CloudFox", "secretsdump"}
