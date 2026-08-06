"""Methodology store + review state machine.

Covers the gate's state transitions: draft → review(pass/fail) → approve, plus the
config-hash staleness rule that re-locks an approved methodology when scope changes.
"""
import pytest

import src.database as db
import src.methodology as m


@pytest.fixture
def eng(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E','{\"domains\":[\"acme.com\"]}','active','now','now')")
    return "e1"


def test_empty_load_is_draft(eng):
    rec = m.load("e1")
    assert rec["status"] == m.STATUS_DRAFT
    assert rec["content"] == ""
    assert rec["exists"] is False


def test_full_happy_path_draft_review_approve(eng):
    m.save_draft("e1", "1. Recon\n2. Exploit")
    assert m.load("e1")["status"] == m.STATUS_DRAFT

    # AI review passes → awaiting human approval, not yet runnable
    m.set_review("e1", approved=True, issues=[])
    assert m.load("e1")["status"] == m.STATUS_AI_OK
    h = m.config_hash({"domains": ["acme.com"]})
    assert m.is_approved("e1", h) is False        # AI ok != approved

    # Human approves → runnable
    m.approve("e1", h)
    assert m.load("e1")["status"] == m.STATUS_APPROVED
    assert m.is_approved("e1", h) is True


def test_failed_review_requests_changes(eng):
    m.save_draft("e1", "thin plan")
    m.set_review("e1", approved=False, issues=["missing recon phase", "touches out-of-scope host"])
    rec = m.load("e1")
    assert rec["status"] == m.STATUS_CHANGES
    assert "missing recon phase" in rec["review"]["issues"]
    # Cannot approve from changes_requested
    assert m.approve("e1", "anyhash") is None


def test_editing_invalidates_prior_approval(eng):
    h = m.config_hash({"domains": ["acme.com"]})
    m.save_draft("e1", "plan")
    m.set_review("e1", True, [])
    m.approve("e1", h)
    assert m.is_approved("e1", h) is True

    m.save_draft("e1", "edited plan")              # any edit resets to draft
    assert m.load("e1")["status"] == m.STATUS_DRAFT
    assert m.is_approved("e1", h) is False


def test_scope_change_makes_approval_stale(eng):
    h_old = m.config_hash({"domains": ["acme.com"]})
    m.save_draft("e1", "plan")
    m.set_review("e1", True, [])
    m.approve("e1", h_old)

    h_new = m.config_hash({"domains": ["acme.com", "evil.com"]})   # scope changed
    assert m.is_approved("e1", h_new) is False
    assert m.is_stale("e1", h_new) is True


def test_approve_requires_ai_pass(eng):
    m.save_draft("e1", "plan")
    # No review yet → cannot approve straight from draft
    assert m.approve("e1", "h") is None
    assert m.load("e1")["status"] == m.STATUS_DRAFT
