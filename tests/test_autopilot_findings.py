"""Slice 5 — receipts-grounded findings + the autopilot run/findings store (ADR 0005).

distill_finding turns one step's raw output into a structured finding, but only if the
finding cites evidence that actually appears in that output (cite-or-omit). The store
persists findings tagged source='autopilot' + run_id, isolated from curated findings.
"""
from __future__ import annotations

import json

import pytest

import src.database as db
from src.autopilot import findings as F


class _StubModel:
    def __init__(self, content):
        self._content = content

    def invoke(self, messages):
        return type("R", (), {"content": self._content})()


OUTPUT = "Found SQL error: you have an error in your SQL syntax near '1''\nparam id is injectable"


def test_distill_emits_finding_when_evidence_is_in_output():
    model = _StubModel(json.dumps({
        "found": True, "title": "SQL injection in id", "severity": "high",
        "target": "http://target.local/p?id=1",
        "evidence": "you have an error in your SQL syntax",
        "description": "Error-based SQLi.",
    }))
    f = F.distill_finding("sqlmap -u http://target.local/p?id=1", OUTPUT, model=model)
    assert f is not None
    assert f["title"] == "SQL injection in id"
    assert f["severity"] == "high"


def test_distill_omits_when_evidence_not_in_output():
    # Model fabricates evidence that does not appear in the raw output -> dropped.
    model = _StubModel(json.dumps({
        "found": True, "title": "RCE", "severity": "critical",
        "target": "http://target.local/", "evidence": "root shell obtained",
        "description": "made up",
    }))
    assert F.distill_finding("nuclei -u http://target.local", OUTPUT, model=model) is None


def test_distill_omits_when_not_found():
    model = _StubModel(json.dumps({"found": False}))
    assert F.distill_finding("whatweb http://target.local", OUTPUT, model=model) is None


def test_distill_omits_on_unparseable_model_output():
    model = _StubModel("not json at all")
    assert F.distill_finding("whatweb http://target.local", OUTPUT, model=model) is None


def test_distill_ignores_whitespace_differences_in_citation():
    model = _StubModel(json.dumps({
        "found": True, "title": "SQLi", "severity": "high", "target": "t",
        "evidence": "error   in your    SQL syntax", "description": "x",
    }))
    assert F.distill_finding("sqlmap", OUTPUT, model=model) is not None


# ---- store round-trip --------------------------------------------------------
@pytest.fixture
def isolated_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")
    return db


def test_run_record_and_findings_round_trip(isolated_db):
    run_id = F.create_run_record("e1", target="target.local", engagement_type="pentest",
                                 step_cap=10, time_cap_secs=60)
    F.record_finding("e1", run_id, {
        "title": "SQLi", "severity": "high", "target": "http://target.local/p?id=1",
        "evidence": "SQL syntax error", "description": "d"})
    rows = F.get_run_findings(run_id)
    assert len(rows) == 1
    assert rows[0]["title"] == "SQLi"
    assert rows[0]["source"] == "autopilot"
    assert rows[0]["run_id"] == run_id

    F.finish_run_record(run_id, status="done")
    run = F.get_run(run_id)
    assert run["status"] == "done"
    assert run["finished_at"]


def test_run_findings_are_scoped_to_their_run(isolated_db):
    r1 = F.create_run_record("e1", target="t", engagement_type="pentest")
    r2 = F.create_run_record("e1", target="t", engagement_type="pentest")
    F.record_finding("e1", r1, {"title": "A", "severity": "low", "target": "t",
                                "evidence": "e", "description": "d"})
    assert len(F.get_run_findings(r1)) == 1
    assert len(F.get_run_findings(r2)) == 0


# ---- provenance (#1) + integrity (#4) ----------------------------------------

def test_evidence_supported_matches_output_whitespace_insensitive():
    assert F.evidence_supported("SQL syntax error", "a SQL   syntax  error here")
    assert not F.evidence_supported("root shell", "nothing interesting")
    assert not F.evidence_supported("", "anything")


def test_distilled_finding_carries_the_producing_command():
    model = _StubModel(json.dumps({
        "found": True, "title": "SQLi", "severity": "high", "target": "t",
        "evidence": "error in your SQL syntax", "description": "d",
    }))
    f = F.distill_finding("sqlmap -u http://target.local/p?id=1", OUTPUT, model=model)
    assert f["command"] == "sqlmap -u http://target.local/p?id=1"   # provenance to the audit trail


def test_command_persists_and_round_trips(isolated_db):
    run_id = F.create_run_record("e1", target="t", engagement_type="pentest")
    F.record_finding("e1", run_id, {"title": "SQLi", "severity": "high", "target": "t",
                                    "evidence": "SQL syntax error", "command": "sqlmap -u x",
                                    "description": "d"})
    rows = F.get_run_findings(run_id)
    assert rows[0]["command"] == "sqlmap -u x"


def test_verify_run_findings_flags_uncited_and_passes_cited(isolated_db):
    run_id = F.create_run_record("e1", target="t", engagement_type="pentest")
    F.record_finding("e1", run_id, {"title": "cited", "severity": "low", "target": "t",
                                    "evidence": "real proof", "command": "nmap x", "description": "d"})
    assert F.verify_run_findings(run_id) == []                      # all findings have provenance
    # A finding written without evidence (e.g. a regression) is flagged as un-provenanced.
    F.record_finding("e1", run_id, {"title": "trust-me", "severity": "high", "target": "t",
                                    "evidence": "", "command": "", "description": "d"})
    flagged = F.verify_run_findings(run_id)
    assert len(flagged) == 1 and flagged[0]["title"] == "trust-me"
