"""Finding retraction propagation (gap #1) + lead-facing withdrawal (gap #2).

Withdraw-never-delete: a retraction is an appended, per-operator fact; visibility is a
derived flag (lead_withdrawn OR reported_by <= withdrawn_by). reported_by is never shrunk.
"""

from __future__ import annotations

import importlib

import pytest

from core.fingerprint import Finding, merge, _derive_withdrawn


def _f(**kw) -> Finding:
    base = dict(
        engagement_id="e", fingerprint="fp", source="nuclei", severity="high",
        title="RCE", asset="10.0.0.5", operator_id="alice",
        last_seen="2026-08-10T10:00:00Z", data={},
    )
    base.update(kw)
    return Finding(**base)


# ── merge semantics (unit) ──────────────────────────────────────────────────────

def test_single_operator_withdraw_hides_but_keeps_the_row():
    m, _ = merge({}, [_f()])                       # alice reports
    m, delta = merge(m, [_f(withdrawn=True, withdrawn_reason="false_positive")])
    agg = m[("e", "fp")]
    assert agg.reported_by == {"alice"}            # never shrunk
    assert agg.withdrawn_by == {"alice"}
    assert agg.withdrawn is True                   # all reporters withdrew -> hidden
    assert agg.withdrawn_reason == "false_positive"
    assert "fp" in delta["changed"]


def test_multi_operator_stays_visible_until_all_withdraw():
    m, _ = merge({}, [_f(operator_id="alice"), _f(operator_id="bob")])
    # alice withdraws — bob still asserts it, so it stays VISIBLE
    m, _ = merge(m, [_f(operator_id="alice", withdrawn=True)])
    agg = m[("e", "fp")]
    assert agg.reported_by == {"alice", "bob"} and agg.withdrawn_by == {"alice"}
    assert agg.withdrawn is False
    # now bob withdraws too -> hidden
    m, _ = merge(m, [_f(operator_id="bob", withdrawn=True)])
    assert m[("e", "fp")].withdrawn is True


def test_reassertion_unhides_and_does_not_flap():
    m, _ = merge({}, [_f()])
    m, _ = merge(m, [_f(withdrawn=True)])
    assert m[("e", "fp")].withdrawn is True
    # alice re-scans / re-activates -> removed from withdrawn_by, reappears
    m, delta = merge(m, [_f(withdrawn=False)])
    agg = m[("e", "fp")]
    assert agg.withdrawn_by == set() and agg.withdrawn is False
    assert "fp" in delta["changed"]
    # a repeated identical re-assert is a no-op (no flap)
    m, delta = merge(m, [_f(withdrawn=False)])
    assert delta["changed"] == []


def test_new_finding_can_arrive_already_withdrawn():
    m, delta = merge({}, [_f(withdrawn=True, withdrawn_reason="out_of_scope")])
    agg = m[("e", "fp")]
    assert agg.reported_by == {"alice"} and agg.withdrawn_by == {"alice"}
    assert agg.withdrawn is True and "fp" in delta["changed"]


def test_data_owner_withdrawal_clears_ownership_when_co_reporter_remains():
    m, _ = merge({}, [_f(operator_id="alice", data={"host": {"tech": ["wp"]}})])
    m, _ = merge(m, [_f(operator_id="bob")])
    assert m[("e", "fp")].data_operator == "alice"
    m, _ = merge(m, [_f(operator_id="alice", withdrawn=True)])
    agg = m[("e", "fp")]
    assert agg.data_operator == ""          # ownership cleared so enrichment can be reclaimed
    assert agg.withdrawn is False           # bob still asserts it


def test_derive_helper_edges():
    from core.fingerprint import AggFinding
    a = AggFinding("e", "fp", "s", "high", "t", "a", set(), "", "", {})
    assert _derive_withdrawn(a) is False                       # no reporters -> not withdrawn
    a.reported_by = {"x"}; a.withdrawn_by = {"x"}
    assert _derive_withdrawn(a) is True
    a.lead_withdrawn = True; a.withdrawn_by = set()
    assert _derive_withdrawn(a) is True                        # lead flag hides regardless


# ── endpoint / store behavior ───────────────────────────────────────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _push(c, findings):
    return c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": findings})


def test_pushed_withdrawal_hides_from_list_but_get_annotates(monkeypatch):
    c = _client(monkeypatch)
    assert _push(c, [{"fingerprint": "fpA", "severity": "high", "title": "t", "asset": "h", "source": "s"}]).status_code == 200
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()["count"] == 1
    # operator retracts it -> next push carries withdrawn
    _push(c, [{"fingerprint": "fpA", "severity": "high", "title": "t", "asset": "h", "source": "s", "withdrawn": True, "withdrawn_reason": "false_positive"}])
    body = c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    assert body["count"] == 0                                  # hidden from the active list
    one = c.get("/v1/findings/fpA", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    assert one["withdrawn"] is True and one["withdrawn_by"] == ["alice"]   # get annotates, not 404


def test_lead_withdraw_and_restore(monkeypatch):
    c = _client(monkeypatch)
    _push(c, [{"fingerprint": "fpB", "severity": "high", "title": "t", "asset": "h", "source": "s"}])
    # unauth is rejected; unknown fp is 404
    assert c.post("/admin/findings/fpB/withdraw", json={"engagement_id": "eng-1"}).status_code == 401
    assert c.post("/admin/findings/nope/withdraw", json={"engagement_id": "eng-1"}, auth=_LEAD).status_code == 404
    # lead hides it
    r = c.post("/admin/findings/fpB/withdraw", json={"engagement_id": "eng-1", "reason": "dup"}, auth=_LEAD)
    assert r.status_code == 200 and r.json()["lead_withdrawn"] is True
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()["count"] == 0
    # an operator re-push must NOT un-hide a lead-withdrawn finding (sticky)
    _push(c, [{"fingerprint": "fpB", "severity": "high", "title": "t", "asset": "h", "source": "s"}])
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()["count"] == 0
    # lead restores -> reappears (operators still assert it)
    assert c.post("/admin/findings/fpB/restore", json={"engagement_id": "eng-1"}, auth=_LEAD).status_code == 200
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()["count"] == 1


def test_engagement_archive_hides_from_roster(monkeypatch):
    c = _client(monkeypatch)
    _push(c, [{"fingerprint": "fpD", "severity": "high", "title": "t", "asset": "h", "source": "s"}])
    assert any(e["id"] == "eng-1" for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"])
    assert c.post("/admin/engagements/eng-1/archive").status_code == 401       # lead-only
    assert c.post("/admin/engagements/eng-1/archive", auth=_LEAD).status_code == 200
    assert not any(e["id"] == "eng-1" for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"])
    # include_archived reveals it, flagged; per-engagement metrics stay reachable
    shown = c.get("/v1/metrics", params={"include_archived": True}, auth=_LEAD).json()["engagements"]
    assert next(x for x in shown if x["id"] == "eng-1")["archived"] is True
    assert c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_LEAD).status_code == 200
    # unarchive -> back on the active roster
    assert c.post("/admin/engagements/eng-1/unarchive", auth=_LEAD).status_code == 200
    assert any(e["id"] == "eng-1" for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"])


def test_archive_is_sticky_across_meta_repush(monkeypatch):
    c = _client(monkeypatch)
    _push(c, [{"fingerprint": "fpE", "severity": "high", "title": "t", "asset": "h", "source": "s"}])
    c.post("/admin/engagements/eng-1/archive", auth=_LEAD)
    # an HC meta re-push (name/type/phase) must NOT clear the lead's archive decision
    c.app.state.store.upsert_engagement("eng-1", name="Eng One", engagement_type="pentest", phase="recon")
    assert not any(e["id"] == "eng-1" for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"])


def test_withdrawal_push_is_not_swallowed_as_replay(monkeypatch):
    c = _client(monkeypatch)
    base = {"fingerprint": "fpC", "severity": "high", "title": "t", "asset": "h", "source": "s"}
    _push(c, [base])
    # same content but withdrawn + a status stamp -> distinct idempotency key -> applied, not replayed
    r = _push(c, [{**base, "withdrawn": True, "status_updated_at": "2026-08-30T01:00:00Z"}])
    assert r.json().get("idempotent_replay") is not True
    assert c.get("/v1/findings", params={"engagement_id": "eng-1"}, auth=_LEAD).json()["count"] == 0
