"""Persistence for the initial-access ranking (store/replace/load + findings-list exclusion)."""
import src.database as db
from src.scoring import persist


def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")


def test_store_and_load_ranking(tmp_path):
    _seed(tmp_path)
    result = {"analysis_mode": "vision", "warning": None,
              "targets": [{"host": "a.acme.com", "tier": "high", "priority": 80}], "count": 1}
    persist.store_ranking("e1", result)
    loaded = persist.load_ranking("e1")
    assert loaded["analysis_mode"] == "vision"
    assert loaded["count"] == 1
    assert loaded["targets"][0]["host"] == "a.acme.com"
    assert "ranked_at" in loaded


def test_rerun_replaces_prior_ranking(tmp_path):
    _seed(tmp_path)
    persist.store_ranking("e1", {"analysis_mode": "vision", "warning": None,
                                 "targets": [{"host": "x"}], "count": 1})
    persist.store_ranking("e1", {"analysis_mode": "metadata_only", "warning": "w",
                                 "targets": [], "count": 0})
    loaded = persist.load_ranking("e1")
    assert loaded["analysis_mode"] == "metadata_only" and loaded["count"] == 0
    with db.get_conn() as c:
        n = c.execute("SELECT COUNT(*) FROM osint_findings WHERE source='initial_access'").fetchone()[0]
    assert n == 1                                   # replaced, not appended


def test_load_ranking_empty_when_none(tmp_path):
    _seed(tmp_path)
    assert persist.load_ranking("nope") == {"analysis_mode": None, "warning": None,
                                             "targets": [], "count": 0}


def test_report_renders_initial_access_section(tmp_path):
    from src.api.routes.report_full import _build_report_html
    _seed(tmp_path)
    persist.store_ranking("e1", {
        "analysis_mode": "metadata_only", "warning": "metadata only — no vision",
        "targets": [{"host": "vpn.acme.com", "tier": "critical", "priority": 90,
                     "reason": "VPN login portal exposed", "angle": "password-spray",
                     "is_web": True, "screenshot_file": "", "url": "", "ports": [], "surface_score": 0}],
        "count": 1})
    page = _build_report_html({"id": "e1", "name": "Acme"}, [], [])
    assert "Initial Access Targets" in page
    assert "vpn.acme.com" in page
    assert "password-spray" in page
    assert "metadata only — no vision" in page          # warning surfaced in report


def test_ranking_row_excluded_from_findings_list(tmp_path):
    _seed(tmp_path)
    persist.store_ranking("e1", {"analysis_mode": "vision", "warning": None, "targets": [], "count": 0})
    with db.get_conn() as c:
        c.execute("INSERT INTO osint_findings (engagement_id,source,finding_type,title,data_json,created_at) "
                  "VALUES ('e1','shodan','x','t','{}','now')")
        # mirrors the findings-list endpoint's filter
        rows = c.execute("SELECT source FROM osint_findings WHERE engagement_id='e1' "
                         "AND source NOT IN ('asset_score','initial_access')").fetchall()
    assert [r["source"] for r in rows] == ["shodan"]
