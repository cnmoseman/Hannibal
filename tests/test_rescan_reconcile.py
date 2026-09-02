"""reconcile_resolved + the withdraw-never-delete composition to the Command Post (W6).

A takeover fixed between rescans is CLOSED (active=0 + mitigated) — not deleted — and the sync
payload for that finding then carries withdrawn=True, proving the CP hides it with NO CP-side
change. reconcile is scoped to explicit source names, so other sources are never deactivated."""
from __future__ import annotations

import pytest

from src import database, findings_store
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel
from src.team_server.sync import _finding_to_wire


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    return "e1"


def _funnel(eid="e1", takeover=True):
    f = Funnel(eid)
    f.seed(["blog.acme.com"], [])
    n = f.nodes["blog.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
        n.advance_to(s)
    n.data.update({"scheme": "https", "cname": "acme.github.io"})
    if takeover:
        n.data["takeover"] = {"service": "github-pages", "confidence": "confirmed",
                              "detail": "unclaimed", "cname": "acme.github.io"}
    with database.get_conn() as c:
        save_funnel(f, c)
    return f


def _row(engagement_id, source):
    return next(r for r in findings_store.list_findings(engagement_id, active_only=False)
                if r["source"] == source)


def test_fixed_takeover_is_closed_not_deleted_and_withdrawn(db):
    _funnel(takeover=True)
    findings_store.collect(db)
    row = _row(db, "funnel-takeover")
    assert row["active"] is True and row["mitigated"] is False

    # Rescan: the takeover has been fixed (host no longer dangling) → collect re-derives without
    # it, and reconcile_resolved closes the now-absent funnel-takeover finding.
    _funnel(takeover=False)
    delta = findings_store.collect(db)
    assert delta["resolved"] == 1

    closed = _row(db, "funnel-takeover")
    assert closed["active"] is False           # closed, NOT deleted (row still present)
    assert closed["mitigated"] is True
    assert closed["mitigated_at"]

    # The CP wire payload now carries the withdrawal — no CP-side change needed.
    wire = _finding_to_wire(closed, db, "op-1")
    assert wire["withdrawn"] is True
    assert wire["withdrawn_reason"] == "inactive"


def test_reconcile_is_scoped_to_named_source_only(db):
    # A manual finding and a takeover finding both active.
    findings_store.add_manual(db, title="hand-authored", asset="blog.acme.com")
    _funnel(takeover=True)
    findings_store.collect(db)
    assert _row(db, "manual")["active"] is True
    assert _row(db, "funnel-takeover")["active"] is True

    # Reconcile ONLY the takeover source against an empty present set → takeover closes,
    # the manual finding (a different source) is untouched.
    closed = findings_store.reconcile_resolved(db, "funnel-takeover", [])
    assert closed == 1
    assert _row(db, "funnel-takeover")["active"] is False
    assert _row(db, "manual")["active"] is True         # never deactivated — contract preserved


def test_reappearing_finding_reactivates_unless_do_not_reactivate(db):
    _funnel(takeover=True)
    findings_store.collect(db)
    # Fix it → closed.
    _funnel(takeover=False)
    findings_store.collect(db)
    assert _row(db, "funnel-takeover")["active"] is False

    # It comes back → upsert reactivates it on the next collect.
    _funnel(takeover=True)
    findings_store.collect(db)
    assert _row(db, "funnel-takeover")["active"] is True

    # Operator flags do_not_reactivate, it is closed again, then reappears — it must STAY closed.
    fp = _row(db, "funnel-takeover")["fingerprint"]
    with database.get_conn() as c:
        c.execute("UPDATE findings SET do_not_reactivate=1 WHERE engagement_id=? AND fingerprint=?",
                  (db, fp))
    _funnel(takeover=False)
    findings_store.collect(db)
    assert _row(db, "funnel-takeover")["active"] is False
    _funnel(takeover=True)
    findings_store.collect(db)
    assert _row(db, "funnel-takeover")["active"] is False   # do_not_reactivate respected
