"""operator_agent.sync.read_findings — reading REAL Hannibal findings.

Real Hannibal rows can carry a NULL fingerprint (manual findings in the demo seed);
the Command Post keys dedup on a non-empty fingerprint, so read_findings must
synthesize a stable one rather than emit an empty (server-rejected) finding.
"""

from __future__ import annotations

import sqlite3

from operator_agent.sync import read_findings

_DDL = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY, engagement_id TEXT, fingerprint TEXT, source TEXT,
    severity TEXT, title TEXT, asset TEXT, endpoint TEXT, category TEXT,
    cve_ids TEXT, attack_technique_id TEXT, cvss REAL, exploitable INTEGER, created_at TEXT,
    last_seen TEXT, data_json TEXT,
    active INT, false_positive INT, out_of_scope INT
)
"""


def _seed(path):
    con = sqlite3.connect(path)
    con.execute(_DDL)
    con.executemany(
        "INSERT INTO findings (engagement_id, fingerprint, source, severity, title, "
        "asset, active, false_positive, out_of_scope) VALUES (?,?,?,?,?,?,1,0,0)",
        [
            ("e", None, "manual", "high", "No-fingerprint manual finding", "host-a"),
            ("e", "realfp123", "nuclei", "low", "Has fingerprint", "host-b"),
        ])
    con.commit()
    con.close()


def test_read_findings_synthesizes_missing_fingerprint(tmp_path):
    db = tmp_path / "hannibal.db"
    _seed(str(db))
    fs = read_findings(str(db), "e", "alice")
    assert len(fs) == 2
    assert all(f.fingerprint for f in fs), "no finding may have an empty fingerprint"
    by_title = {f.title: f for f in fs}
    # real fingerprint preserved; missing one synthesized (and different)
    assert by_title["Has fingerprint"].fingerprint == "realfp123"
    synth = by_title["No-fingerprint manual finding"].fingerprint
    assert synth and synth != "realfp123"


def test_synthesized_fingerprint_is_deterministic(tmp_path):
    db = tmp_path / "hannibal.db"
    _seed(str(db))
    a = {f.title: f.fingerprint for f in read_findings(str(db), "e", "alice")}
    b = {f.title: f.fingerprint for f in read_findings(str(db), "e", "bob")}
    # Same identity -> same fingerprint regardless of operator, so two operators
    # reading the same engagement reconcile (cross-operator dedup) on real data.
    assert a == b
