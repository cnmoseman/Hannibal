"""Recon Engine P1 — the shared run record (ADR R7).

`autopilot_runs` is generalized into one shared run table via a `kind` column (no parallel
table). Existing autopilot callers are unchanged (kind defaults to 'autopilot'); recon runs
write kind='recon' and record the autonomy level they ran under.
"""
from __future__ import annotations

import pytest

import src.database as db
from src.autopilot import findings as F
from src.recon import runs as R


@pytest.fixture
def isolated_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES ('e1','E1','{}','active','now','now')"
        )
    yield


def test_default_kind_is_autopilot_backcompat(isolated_db):
    # Existing callers that omit kind keep writing autopilot rows unchanged.
    rid = F.create_run_record("e1", target="t", engagement_type="pentest")
    run = F.get_run(rid)
    assert run["kind"] == "autopilot"
    assert run["autonomy"] is None


def test_recon_run_records_kind_and_autonomy(isolated_db):
    rid = F.create_run_record(
        "e1", target="acme.com", engagement_type="recon",
        kind="recon", autonomy="auto-within-scope",
    )
    run = F.get_run(rid)
    assert run["kind"] == "recon"
    assert run["autonomy"] == "auto-within-scope"


def test_get_engagement_runs_filters_by_kind(isolated_db):
    F.create_run_record("e1", target="t", engagement_type="pentest")
    F.create_run_record("e1", target="t", engagement_type="pentest")
    F.create_run_record("e1", target="t", engagement_type="recon", kind="recon")

    assert len(F.get_engagement_runs("e1")) == 2                    # default = autopilot-only
    assert len(F.get_engagement_runs("e1", kind="autopilot")) == 2
    assert len(F.get_engagement_runs("e1", kind="recon")) == 1
    assert len(F.get_engagement_runs("e1", kind=None)) == 3         # explicit all-kinds view


def test_recon_findings_round_trip_scoped_to_run(isolated_db):
    rid = F.create_run_record("e1", target="acme.com", engagement_type="recon", kind="recon")
    F.record_finding("e1", rid, {
        "title": "Exposed admin panel", "severity": "medium",
        "target": "admin.acme.com", "evidence": "HTTP 200 /admin",
        "command": "httpx admin.acme.com", "description": "reachable",
    }, source="recon_run")
    rows = F.get_run_findings(rid, source="recon_run")
    assert len(rows) == 1
    assert rows[0]["title"] == "Exposed admin panel"


# ── recon wrapper: the only path recon code uses (closes the forgotten-kind / mislabeled-
#    source footguns the review flagged) ───────────────────────────────────────────────────
def test_wrapper_pins_kind_recon_and_normalizes_autonomy(isolated_db):
    rid = R.create_recon_run("e1", target="acme.com", autonomy="  Auto-Within-Scope ")
    run = F.get_run(rid)
    assert run["kind"] == "recon"
    assert run["autonomy"] == "auto-within-scope"   # normalized


def test_wrapper_autonomy_garbage_degrades_to_default_not_raises(isolated_db):
    from src.recon.autonomy import DEFAULT_AUTONOMY
    rid = R.create_recon_run("e1", target="acme.com", autonomy="nonsense")
    assert F.get_run(rid)["autonomy"] == DEFAULT_AUTONOMY.value


def test_wrapper_finding_stored_under_recon_source_not_autopilot(isolated_db):
    # Finding 1: a recon finding must NOT be mislabeled source='autopilot'.
    rid = R.create_recon_run("e1", target="acme.com", autonomy="approve-per-phase")
    R.record_recon_finding("e1", rid, {
        "title": "SPF missing", "severity": "low", "target": "acme.com",
        "evidence": "no spf record", "command": "dig txt acme.com", "description": "",
    })
    assert len(R.get_recon_run_findings(rid)) == 1              # visible via recon source
    assert len(F.get_run_findings(rid)) == 0                   # NOT under the autopilot source


def test_get_recon_runs_excludes_autopilot_runs(isolated_db):
    F.create_run_record("e1", target="t", engagement_type="pentest")   # autopilot
    R.create_recon_run("e1", target="acme.com", autonomy="approve-each")
    recon = R.get_recon_runs("e1")
    assert len(recon) == 1
    assert recon[0]["kind"] == "recon"
