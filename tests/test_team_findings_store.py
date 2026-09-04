"""team_findings_store — the read-only local mirror of the CP's cross-operator findings.

Covers the full-snapshot replace (purge reconcile) and the withdrawn-hiding chokepoint that
keeps a retracted teammate finding from being resurrected locally.
"""
from __future__ import annotations

import pytest

from src import database, team_findings_store


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    return "e1"


def _row(fp, **kw):
    base = {"fingerprint": fp, "source": "nuclei", "severity": "high", "title": f"t-{fp}",
            "asset": "h1", "reported_by": ["alice"], "first_seen": "", "last_seen": "",
            "promoted": False, "withdrawn": False, "withdrawn_by": [], "lead_withdrawn": False,
            "withdrawn_reason": "", "data_json": "{}"}
    base.update(kw)
    return base


def test_replace_and_list_round_trip(db):
    n = team_findings_store.replace_engagement(db, [
        _row("a", severity="critical", reported_by=["alice", "bob"],
             data_json='{"cvss": 9.8}'),
        _row("b", severity="low"),
    ])
    assert n == 2
    out = team_findings_store.list_team_findings(db)
    assert [f["fingerprint"] for f in out] == ["a", "b"]        # severity-ranked
    a = out[0]
    assert a["reported_by"] == ["alice", "bob"] and a["data"] == {"cvss": 9.8}


def test_replace_is_a_full_snapshot_purge(db):
    team_findings_store.replace_engagement(db, [_row("a"), _row("b")])
    # A later snapshot that OMITS 'b' (the CP hard-purged it) drops it from the mirror.
    team_findings_store.replace_engagement(db, [_row("a")])
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings(db)] == ["a"]


def test_withdrawn_hidden_by_default_shown_on_request(db):
    team_findings_store.replace_engagement(db, [
        _row("live"),
        _row("gone", withdrawn=True, withdrawn_reason="false_positive", withdrawn_by=["alice"]),
    ])
    # Default: the retracted finding is hidden (not resurrected).
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings(db)] == ["live"]
    # Explicit: it is shown, marked, with its reason preserved.
    shown = team_findings_store.list_team_findings(db, include_withdrawn=True)
    gone = {f["fingerprint"]: f for f in shown}["gone"]
    assert gone["withdrawn"] is True and gone["withdrawn_reason"] == "false_positive"


def test_blank_fingerprint_rows_skipped(db):
    n = team_findings_store.replace_engagement(db, [_row(""), _row("ok")])
    assert n == 1
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings(db)] == ["ok"]


def test_engagements_are_isolated(db):
    team_findings_store.replace_engagement("e1", [_row("a")])
    team_findings_store.replace_engagement("e2", [_row("b")])
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings("e1")] == ["a"]
    # Replacing e1 must not touch e2's mirror.
    team_findings_store.replace_engagement("e1", [])
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings("e2")] == ["b"]
