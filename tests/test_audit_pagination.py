"""Audit-log pagination + whole-log search (the Load-more / Settings page-size feature).

The audit view pages the log (`limit`/`offset`) and searches the FULL log server-side (`q`),
scoped to a view's event kinds (`event_types`). These lock in that the query is correct.
"""
from __future__ import annotations

import src.database as db
from src.safeguards import audit_trail


def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    audit_trail.configure(str(tmp_path / "audit.log"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")
    # 25 executed rows (nmap on host N), 3 proposed, in a known order.
    for i in range(25):
        audit_trail.record_executed("e1", "operator", f"nmap -sV 10.0.0.{i}", "out", 0,
                                    target=f"10.0.0.{i}")
    for i in range(3):
        audit_trail.record_proposed("e1", "agent", f"nikto -h 10.0.0.{i}", target=f"10.0.0.{i}")


def test_limit_and_offset_page_through_newest_first(tmp_path):
    _seed(tmp_path)
    page1 = audit_trail.get_audit_log("e1", limit=10, offset=0, event_types=["executed"])
    page2 = audit_trail.get_audit_log("e1", limit=10, offset=10, event_types=["executed"])
    assert len(page1) == 10 and len(page2) == 10
    # newest first: the last-inserted executed row (10.0.0.24) leads page 1.
    assert "10.0.0.24" in page1[0]["command"]
    # no overlap between the two pages
    assert not ({r["id"] for r in page1} & {r["id"] for r in page2})


def test_event_types_scopes_the_view(tmp_path):
    _seed(tmp_path)
    execs = audit_trail.get_audit_log("e1", limit=100, event_types=["executed"])
    both = audit_trail.get_audit_log("e1", limit=100, event_types=["proposed", "executed"])
    assert len(execs) == 25
    assert len(both) == 28
    assert all(r["event_type"] == "executed" for r in execs)


def test_search_covers_the_whole_log_not_just_a_page(tmp_path):
    _seed(tmp_path)
    # A term that matches ONE row deep in the log is found even with a tiny page size — proof the
    # search hits the DB, not just the loaded page.
    hits = audit_trail.get_audit_log("e1", limit=5, q="10.0.0.3", event_types=["executed"])
    assert [h["command"] for h in hits] == ["nmap -sV 10.0.0.3"]


def test_search_matches_command_target_and_operator(tmp_path):
    _seed(tmp_path)
    assert len(audit_trail.get_audit_log("e1", limit=100, q="nmap", event_types=["executed"])) == 25
    assert len(audit_trail.get_audit_log("e1", limit=100, q="operator", event_types=["executed"])) == 25
    assert audit_trail.get_audit_log("e1", limit=100, q="no-such-thing") == []
