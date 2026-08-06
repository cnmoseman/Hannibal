"""Attack-surface persistence: rescore → per-asset osint_findings rows → load → report."""
import json

import pytest

import src.database as db
from src.scoring.persist import rescore_engagement, load_surface
from src.api.routes import report_full as rf


@pytest.fixture
def eng(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E','{}','active','now','now')")
    return "e1"


def _seed_run(events):
    with db.get_conn() as c:
        c.execute("INSERT INTO osint_runs (engagement_id,target,mode,status,started_at,findings_json) "
                  "VALUES ('e1','acme.com','passive','complete','now',?)", (json.dumps(events),))


def test_rescore_persists_per_asset_and_is_idempotent(eng):
    # open S3 bucket → apex gets open_cloud_storage (+20)
    _seed_run([{"type": "finding", "check": "s3scanner",
                "data": {"installed": True, "open_count": 1, "buckets": [{"name": "acme-x"}]}}])

    surface = rescore_engagement("e1")
    assert surface["assets"], "expected the apex asset"
    apex = surface["assets"][0]
    assert apex["host"] == "acme.com" and apex["is_apex"] is True and apex["score"] == 20
    assert surface["report_score"] == 20.0

    with db.get_conn() as c:
        n = c.execute("SELECT COUNT(*) FROM osint_findings "
                      "WHERE engagement_id='e1' AND source='asset_score'").fetchone()[0]
    assert n == len(surface["assets"])

    loaded = load_surface("e1")
    assert loaded["report_score"] == 20.0
    assert loaded["assets"][0]["host"] == "acme.com"

    # re-scoring replaces rather than duplicating
    rescore_engagement("e1")
    with db.get_conn() as c:
        n2 = c.execute("SELECT COUNT(*) FROM osint_findings "
                       "WHERE engagement_id='e1' AND source='asset_score'").fetchone()[0]
    assert n2 == n


def test_leaderboard_renders_in_report(eng):
    _seed_run([{"type": "finding", "check": "s3scanner",
                "data": {"installed": True, "open_count": 2, "buckets": [{"name": "b"}]}}])
    rescore_engagement("e1")
    html = rf._build_report_html({"id": "e1", "name": "E", "scope_json": "{}"}, [], [], commands=[])
    assert "Attack Surface Leaderboard" in html
    assert "acme.com" in html


def test_no_runs_scores_empty(eng):
    surface = rescore_engagement("e1")
    assert surface["assets"] == [] and surface["report_score"] == 0.0
