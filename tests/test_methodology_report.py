"""The approved methodology must appear in the generated report (and only once approved)."""
import pytest

import src.database as db
import src.methodology as m
from src.api.routes import report_full as rf

ENG = {"id": "e1", "name": "E", "scope_json": "{}"}


@pytest.fixture
def eng(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E','{}','active','now','now')")
    return "e1"


def test_approved_methodology_renders_in_report(eng):
    m.save_draft("e1", "## 1. Recon\n- enumerate subdomains\n## 2. Reporting")
    m.set_review("e1", True, [])
    m.approve("e1", m.config_hash({}))

    html = rf._build_report_html(ENG, [], [], commands=[])
    assert ">Methodology<" in html
    assert "<li>enumerate subdomains</li>" in html
    assert "Recon" in html


def test_unapproved_methodology_is_absent_from_report(eng):
    m.save_draft("e1", "## SECRET draft plan")          # draft only, never approved
    html = rf._build_report_html(ENG, [], [], commands=[])
    assert "SECRET draft plan" not in html
    # No methodology section header when nothing is approved
    assert ">Methodology<" not in html
