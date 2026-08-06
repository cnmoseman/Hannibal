"""Regression: deleting an engagement that has rows in a FK-child table must succeed.

FKs are enforced (PRAGMA foreign_keys=ON) but not cascading, so the delete clears
dependent rows first. A hardcoded cascade list silently went stale — it omitted
`report_overrides`, so any engagement with a saved report override could not be
deleted: DELETE raised FOREIGN KEY constraint failed, the frontend swallowed the
error, and the engagement reappeared on the next poll. The cascade now discovers
child tables from the schema so this can't recur.
"""
import pytest
from fastapi import HTTPException

import src.database as db
from src.osint import report_overrides as ro
from src.api.routes.engagement import delete_engagement


@pytest.fixture
def eng_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E','{}','active','now','now')")
    return "e1"


def test_delete_engagement_with_report_override_succeeds(eng_db):
    ro.save_overrides("e1", {"title": "X"})           # row in a FK-child table
    with db.get_conn() as c:
        assert c.execute(
            "SELECT COUNT(*) FROM report_overrides WHERE engagement_id='e1'").fetchone()[0] == 1

    delete_engagement("e1")                            # must NOT raise IntegrityError

    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM engagements WHERE id='e1'").fetchone()[0] == 0
        # dependent rows are gone too (no orphans)
        assert c.execute(
            "SELECT COUNT(*) FROM report_overrides WHERE engagement_id='e1'").fetchone()[0] == 0


def test_delete_missing_engagement_404(eng_db):
    with pytest.raises(HTTPException) as exc:
        delete_engagement("does-not-exist")
    assert exc.value.status_code == 404
