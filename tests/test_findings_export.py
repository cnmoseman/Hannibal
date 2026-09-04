"""Pure serializer unit tests for src/findings_export.py — SARIF/JSON/CSV shape,
severity->level mapping, secret scrubbing, and partial-row safety."""
from __future__ import annotations

import csv
import io
import json

from src import findings_export as fx


def _finding(**kw) -> dict:
    base = {
        "id": 7, "fingerprint": "fp-abc", "source": "nuclei", "title": "SQL Injection",
        "description": "User input reaches the query.", "severity": "critical",
        "category": "injection", "asset": "app.acme.com", "endpoint": "https://app.acme.com/login",
        "cve_ids": ["CVE-2021-1", "CVE-2021-2"], "cwe": "89", "cvss": 9.8, "epss": 0.42,
        "port": 443, "tech": "nginx", "verified": True, "false_positive": False,
        "risk_accepted": False, "mitigated": False, "out_of_scope": False,
        "exploitable": True, "promoted": True, "first_seen": "2026-08-01T00:00:00Z",
        "last_seen": "2026-08-10T00:00:00Z", "data_json": "{\"secret\":1}",
    }
    base.update(kw)
    return base


# ── level mapping ────────────────────────────────────────────────────────────
def test_sarif_level_mapping():
    assert fx._sarif_level("critical") == "error"
    assert fx._sarif_level("High") == "error"
    assert fx._sarif_level("medium") == "warning"
    assert fx._sarif_level("low") == "note"
    assert fx._sarif_level("info") == "note"
    assert fx._sarif_level("") == "note"          # unknown -> note
    assert fx._sarif_level(None) == "note"        # None must not raise


# ── JSON ─────────────────────────────────────────────────────────────────────
def test_to_json_envelope_and_fields():
    out = fx.to_json([_finding()], {"engagement_id": "e1", "engagement_name": "Cannae"})
    doc = json.loads(out)
    assert doc["tool"] == "Hannibal" and doc["engagement"] == "e1"
    assert doc["engagement_name"] == "Cannae" and doc["count"] == 1
    assert "generated_at" in doc
    f = doc["findings"][0]
    assert f["fingerprint"] == "fp-abc" and f["cvss"] == 9.8
    assert f["cve_ids"] == ["CVE-2021-1", "CVE-2021-2"]
    # internal data_json blob is dropped by default
    assert "data_json" not in f


def test_to_json_include_raw_keeps_blob():
    out = fx.to_json([_finding()], {"engagement_id": "e1"}, include_raw=True)
    f = json.loads(out)["findings"][0]
    assert f["data_json"] == "{\"secret\":1}"


def test_to_json_empty_findings():
    doc = json.loads(fx.to_json([], {"engagement_id": "e1"}))
    assert doc["count"] == 0 and doc["findings"] == []


# ── CSV ──────────────────────────────────────────────────────────────────────
def test_to_csv_columns_and_values():
    text = fx.to_csv([_finding(title="Comma, in, title")])
    rows = list(csv.reader(io.StringIO(text)))
    assert tuple(rows[0]) == fx._CSV_COLUMNS
    row = dict(zip(rows[0], rows[1]))
    assert row["fingerprint"] == "fp-abc"
    assert row["cve_ids"] == "CVE-2021-1;CVE-2021-2"    # list joined with ';'
    assert row["verified"] == "true" and row["false_positive"] == "false"  # bools stringified
    assert row["title"] == "Comma, in, title"          # comma survived (quote-all)


def test_to_csv_none_becomes_empty():
    text = fx.to_csv([_finding(cvss=None, epss=None, cwe=None)])
    row = dict(zip(*[list(r) for r in csv.reader(io.StringIO(text))][:2]))
    assert row["cvss"] == "" and row["epss"] == "" and row["cwe"] == ""


# ── SARIF ────────────────────────────────────────────────────────────────────
def test_to_sarif_shape():
    out = fx.to_sarif([_finding()], {"engagement_id": "e1"})
    doc = json.loads(out)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Hannibal"
    assert run["tool"]["driver"]["rules"]            # at least one rule
    res = run["results"][0]
    assert res["level"] == "error"                   # critical -> error
    assert res["partialFingerprints"]["hannibalFingerprint"] == "fp-abc"
    # security-severity carries the CVSS string (GitHub code-scanning convention)
    assert res["properties"]["security-severity"] == "9.8"
    assert res["properties"]["cwe"] == "CWE-89"
    assert res["properties"]["exploitable"] is True
    # endpoint -> physical location uri
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "https://app.acme.com/login"


def test_to_sarif_rule_id_and_location_fallbacks():
    # no endpoint, no unique_id, no cve -> ruleId falls to category; uri built from bare asset
    f = _finding(endpoint="", unique_id_from_tool="", cve_ids=[], asset="host.acme.com")
    res = json.loads(fx.to_sarif([f], {}))["runs"][0]["results"][0]
    assert res["ruleId"] == "injection"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "https://host.acme.com"


def test_to_sarif_dedup_rules():
    a = _finding(id=1, fingerprint="a", unique_id_from_tool="RULE-X")
    b = _finding(id=2, fingerprint="b", unique_id_from_tool="RULE-X")
    run = json.loads(fx.to_sarif([a, b], {}))["runs"][0]
    assert len(run["results"]) == 2
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert ids.count("RULE-X") == 1                  # one rule per distinct id


def test_partial_row_never_raises():
    # An almost-empty row must serialize in every format without an exception.
    fx.to_json([{"id": 1}], {})
    fx.to_csv([{"id": 1}])
    doc = json.loads(fx.to_sarif([{"id": 1}], {}))
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "finding"                # last-ditch default
    assert "locations" not in res                    # no asset/endpoint -> no location


# ── secret scrubbing ─────────────────────────────────────────────────────────
def test_scrub_redacts_secret_in_evidence():
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"             # AWS access key shape (assembled: no committed literal)
    f = _finding(evidence=f"leaked key {secret} found", command=f"curl -H 'x: {secret}'")
    scrubbed = fx._scrub(f)
    assert secret not in scrubbed["evidence"]
    assert secret not in scrubbed["command"]
    # original row is not mutated
    assert secret in f["evidence"]


def test_scrub_leaves_clean_text_intact():
    f = _finding(description="A normal finding description with no secrets.")
    assert fx._scrub(f)["description"] == "A normal finding description with no secrets."


def test_scrub_handles_missing_fields():
    # a row without the free-text fields must not raise
    fx._scrub({"id": 1, "title": None})
