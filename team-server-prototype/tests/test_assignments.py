"""Assignments — the lead directs (POST /admin/assignments), the operator sees and
advances only their OWN (GET/PATCH /v1/assignments over mTLS). MemoryStore.
"""

from __future__ import annotations

import importlib

import pytest

from core import assignments as A

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "bbcc", "x-ssl-client-s-dn": "CN=operator:bob"}
_EVE = {"x-ssl-client-fingerprint": "zzzz", "x-ssl-client-s-dn": "CN=operator:eve"}
_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _assign(c, operator_id="alice", **kw):
    body = {"operator_id": operator_id, "engagement_id": "eng-1",
            "target_type": "cve", "target_value": "CVE-2021-26855"}
    body.update(kw)
    return c.post("/admin/assignments", json=body, auth=_LEAD)


def test_lead_creates_assignment(monkeypatch):
    c = _client(monkeypatch)
    r = _assign(c, note="check exchange")
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["operator_id"] == "alice" and a["target_value"] == "CVE-2021-26855"
    assert a["status"] == "assigned" and a["assigned_by"] == "lead-user"
    assert a["note"] == "check exchange"


def test_create_requires_lead_and_valid_fields(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/admin/assignments", json={"operator_id": "alice", "engagement_id": "eng-1",
                                              "target_type": "cve", "target_value": "x"}).status_code == 401
    assert _assign(c, target_type="banana").status_code == 400
    assert _assign(c, operator_id="bad id").status_code == 400
    assert c.post("/admin/assignments", json={"operator_id": "alice", "engagement_id": "eng-1",
                                              "target_type": "cve"}, auth=_LEAD).status_code == 400


def test_assign_rejects_unenrolled_engagement(monkeypatch):
    c = _client(monkeypatch)
    # alice is enrolled in eng-1 (RBAC), not eng-99 -> assigning there is refused.
    r = _assign(c, operator_id="alice", engagement_id="eng-99")
    assert r.status_code == 409


def test_operator_status_cannot_go_back_to_assigned(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice").json()["id"]
    c.patch(f"/v1/assignments/{aid}", json={"status": "done"}, headers=_ALICE)
    # An operator may advance/reopen (in_progress|done) but never set 'assigned'.
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "assigned"},
                   headers=_ALICE).status_code == 400
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "in_progress"},
                   headers=_ALICE).status_code == 200


def test_operator_sees_only_their_own(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice", target_value="CVE-1")
    _assign(c, operator_id="bob", target_value="CVE-2")
    alice = c.get("/v1/assignments", headers=_ALICE).json()["assignments"]
    assert [a["target_value"] for a in alice] == ["CVE-1"]
    bob = c.get("/v1/assignments", headers=_BOB).json()["assignments"]
    assert [a["target_value"] for a in bob] == ["CVE-2"]


def test_operator_read_requires_trusted_cert(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/assignments").status_code == 403          # no client cert
    assert c.get("/v1/assignments", headers=_EVE).status_code == 403  # untrusted fp


def test_operator_updates_only_own_status(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice").json()["id"]
    r = c.patch(f"/v1/assignments/{aid}", json={"status": "in_progress"}, headers=_ALICE)
    assert r.status_code == 200 and r.json()["status"] == "in_progress"
    # bob cannot advance alice's assignment
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "done"}, headers=_BOB).status_code == 404
    # invalid status rejected
    assert c.patch(f"/v1/assignments/{aid}", json={"status": "nope"}, headers=_ALICE).status_code == 400


def test_lead_lists_and_filters(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice")
    _assign(c, operator_id="bob")
    all_a = c.get("/admin/assignments", auth=_LEAD).json()["assignments"]
    assert len(all_a) == 2
    alice_only = c.get("/admin/assignments", params={"operator_id": "alice"}, auth=_LEAD).json()["assignments"]
    assert len(alice_only) == 1 and alice_only[0]["operator_id"] == "alice"
    assert c.get("/admin/assignments").status_code == 401


def test_assignment_annotates_coverage_metrics(monkeypatch):
    # End-to-end Phase 3: alice pushes a finding on 1.1.1.1, the lead assigns her to
    # it, and /v1/metrics badges her onto the asset + reports her in coverage. (A lead
    # is also a viewer, so _LEAD auth reaches the metrics read.)
    c = _client(monkeypatch)
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "critical", "title": "RCE",
         "asset": "1.1.1.1", "source": "nuclei"}]})
    r = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1")
    assert r.status_code == 201, r.text
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    top = {a["asset"]: a for a in m["top_assets"]}
    assert top["1.1.1.1"]["operators"] == ["alice"]
    assert m["coverage"]["by_operator"][0]["operator"] == "alice"
    assert m["coverage"]["assigned_assets"] == 1


# ── auto-advance on push (the pure matching rule) ─────────────────────────────

def test_touched_targets_extracts_assets_and_cves():
    from core.fingerprint import Finding
    fs = [Finding(engagement_id="e", fingerprint="f1", source="s", severity="high",
                  title="t", asset="1.1.1.1", operator_id="alice",
                  last_seen="2026-01-01T00:00:00+00:00", data={"cve_ids": ["cve-1"]})]
    assets, cves = A.touched_targets(fs)
    assert assets == {"1.1.1.1"} and cves == {"CVE-1"}  # normalized: asset lower, cve upper


def test_assignments_to_advance_matches_and_filters():
    rows = [
        {"id": 1, "operator_id": "a", "target_type": "ip", "target_value": "1.1.1.1", "status": "assigned"},
        {"id": 2, "operator_id": "a", "target_type": "cve", "target_value": "cve-1", "status": "assigned"},
        {"id": 3, "operator_id": "a", "target_type": "host", "target_value": "other", "status": "assigned"},
        {"id": 4, "operator_id": "a", "target_type": "ip", "target_value": "1.1.1.1", "status": "done"},
        {"id": 5, "operator_id": "a", "target_type": "asset", "target_value": "  ", "status": "assigned"},
    ]
    # ip + cve match (case-insensitive); NOT #3 (no match), #4 (done, never reopened), #5 (blank).
    assert A.assignments_to_advance(rows, {"1.1.1.1"}, {"CVE-1"}) == [1, 2]


# ── auto-advance on push (end-to-end over the push endpoint) ──────────────────

_FIND_1 = {"fingerprint": "fp1", "severity": "high", "title": "x", "asset": "1.1.1.1", "source": "nuclei"}


def test_push_auto_advances_matching_assignment(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1").json()["id"]
    r = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [_FIND_1]})
    assert r.status_code == 200 and r.json()["advanced_assignments"] == [aid]
    mine = {a["id"]: a["status"] for a in c.get("/v1/assignments", headers=_ALICE).json()["assignments"]}
    assert mine[aid] == "in_progress"


def test_push_leaves_unrelated_assignment_assigned(monkeypatch):
    c = _client(monkeypatch)
    hit = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1").json()["id"]
    miss = _assign(c, operator_id="alice", target_type="ip", target_value="2.2.2.2").json()["id"]
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [_FIND_1]})
    st = {a["id"]: a["status"] for a in c.get("/v1/assignments", headers=_ALICE).json()["assignments"]}
    assert st[hit] == "in_progress" and st[miss] == "assigned"


def test_push_does_not_advance_another_operators_assignment(monkeypatch):
    c = _client(monkeypatch)
    bobs = _assign(c, operator_id="bob", target_type="ip", target_value="1.1.1.1").json()["id"]
    # alice pushes the finding; bob's assignment on the same target must NOT move.
    r = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [_FIND_1]})
    assert r.json()["advanced_assignments"] == []
    bob = {a["id"]: a["status"] for a in c.get("/v1/assignments", headers=_BOB).json()["assignments"]}
    assert bob[bobs] == "assigned"


def test_replay_push_does_not_re_advance(monkeypatch):
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1").json()["id"]
    # A STABLE last_seen (what the real HC sends) makes the resend byte-identical in stored
    # effect, so it is a genuine replay. Without it the server stamps a fresh _now() each
    # request, which is a real last_seen bump — not a replay — and the state-aware idempotency
    # gate (a seen key is only a replay when re-merging changes nothing) correctly re-applies it.
    body = {"engagement_id": "eng-1",
            "findings": [{**_FIND_1, "last_seen": "2026-08-10T10:00:00Z"}]}
    hdr = {**_ALICE, "Idempotency-Key": "batch-1"}
    assert c.post("/v1/push", headers=hdr, json=body).json()["advanced_assignments"] == [aid]
    # operator completes it, then the identical batch replays (idempotent) — status must hold.
    c.patch(f"/v1/assignments/{aid}", json={"status": "done"}, headers=_ALICE)
    r2 = c.post("/v1/push", headers=hdr, json=body)
    assert r2.json().get("idempotent_replay") is True
    mine = {a["id"]: a["status"] for a in c.get("/v1/assignments", headers=_ALICE).json()["assignments"]}
    assert mine[aid] == "done"  # replay short-circuits before auto-advance; not reopened


def test_touched_targets_tolerates_non_dict_data():
    # A finding whose data is a list (malformed) must not raise — it just yields no CVEs.
    class _F:
        asset = "h1"
        data = ["not-a-dict"]
    assets, cves = A.touched_targets([_F()])
    assert assets == {"h1"} and cves == set()


def test_push_with_non_dict_finding_data_still_advances(monkeypatch):
    # A malformed finding whose `data` is a list must break neither auto-advance nor
    # the metrics read: data is coerced to {} at ingestion; the asset match still works.
    c = _client(monkeypatch)
    aid = _assign(c, operator_id="alice", target_type="ip", target_value="1.1.1.1").json()["id"]
    r = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "high", "title": "x", "asset": "1.1.1.1",
         "source": "nuclei", "data": ["not", "a", "dict"]}]})
    assert r.status_code == 200 and r.json()["advanced_assignments"] == [aid]
    assert c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_LEAD).status_code == 200


# ── deconfliction map (Phase 4: who's on what, collisions) ────────────────────

def _d(operator_id, value, *, engagement_id="e", target_type="ip", status="assigned"):
    return {"engagement_id": engagement_id, "operator_id": operator_id,
            "target_type": target_type, "target_value": value, "status": status}


def test_deconfliction_groups_and_flags_collisions():
    rows = [_d("alice", "8.8.8.8"), _d("bob", "8.8.8.8", status="in_progress"),
            _d("alice", "solo", target_type="host", status="done")]
    d = A.deconfliction(rows)
    assert d[0]["value"] == "8.8.8.8" and d[0]["collision"] is True   # collision sorts first
    assert {o["operator"] for o in d[0]["operators"]} == {"alice", "bob"}
    assert d[1]["value"] == "solo" and d[1]["collision"] is False


def test_deconfliction_scopes_collision_per_engagement():
    # The same IP under two engagements is NOT a collision.
    rows = [_d("alice", "1.1.1.1", engagement_id="e1"),
            _d("bob", "1.1.1.1", engagement_id="e2")]
    d = A.deconfliction(rows)
    assert len(d) == 2 and all(not r["collision"] for r in d)


def test_deconfliction_case_folds_and_skips_blank_targets():
    rows = [_d("alice", "Web-01", target_type="host"),
            _d("bob", "web-01", target_type="host"),
            _d("cara", "   ", target_type="host")]  # blank -> not a target
    d = A.deconfliction(rows)
    assert len(d) == 1 and d[0]["collision"] is True and len(d[0]["operators"]) == 2


def test_admin_assignments_includes_deconfliction(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice", target_type="ip", target_value="8.8.8.8")
    _assign(c, operator_id="bob", target_type="ip", target_value="8.8.8.8")
    d = c.get("/admin/assignments", auth=_LEAD).json()
    assert "deconfliction" in d
    assert d["deconfliction"][0]["value"] == "8.8.8.8" and d["deconfliction"][0]["collision"] is True


def test_team_deconfliction_map_visible_to_enrolled_operator(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice", target_type="ip", target_value="8.8.8.8")
    _assign(c, operator_id="bob", target_type="ip", target_value="8.8.8.8")
    # an enrolled operator sees the WHOLE team map (all operators), read-only.
    r = c.get("/v1/assignments/team", headers=_ALICE, params={"engagement_id": "eng-1"})
    assert r.status_code == 200
    top = r.json()["targets"][0]
    assert top["value"] == "8.8.8.8" and top["collision"] is True
    assert {o["operator"] for o in top["operators"]} == {"alice", "bob"}


def test_team_deconfliction_requires_trust_and_enrollment(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/assignments/team", params={"engagement_id": "eng-1"}).status_code == 403  # no cert
    assert c.get("/v1/assignments/team", headers=_EVE, params={"engagement_id": "eng-1"}).status_code == 403  # untrusted
    assert c.get("/v1/assignments/team", headers=_ALICE).status_code == 400  # engagement required
    # alice is enrolled in eng-1, not eng-9 -> no cross-engagement peek.
    assert c.get("/v1/assignments/team", headers=_ALICE, params={"engagement_id": "eng-9"}).status_code == 403


# ── deconfliction CSV export (lead report artifact) ─────────────────────────────
def test_deconfliction_csv_header_only_when_empty():
    out = A.deconfliction_csv([])
    assert out == ("engagement_id,target,target_types,operator_count,"
                   "collision,operators\n")


def test_deconfliction_csv_rows_preserve_order_and_shape():
    rows = A.deconfliction([_d("alice", "8.8.8.8"), _d("bob", "8.8.8.8", status="in_progress"),
                            _d("alice", "solo", target_type="host", status="done")])
    lines = A.deconfliction_csv(rows).splitlines()
    assert lines[0].startswith("engagement_id,target,")
    # collision row sorts first, mirrors deconfliction() order
    assert lines[1] == "e,8.8.8.8,ip,2,yes,alice:assigned; bob:in_progress"
    assert lines[2] == "e,solo,host,1,no,alice:done"


def test_deconfliction_csv_quotes_values_with_commas():
    # a target or operator id carrying a comma must not break the column count.
    rows = A.deconfliction([_d("al,ice", "a,b", target_type="host")])
    line = A.deconfliction_csv(rows).splitlines()[1]
    assert '"a,b"' in line and '"al,ice:assigned"' in line


def test_export_endpoint_returns_csv_attachment(monkeypatch):
    c = _client(monkeypatch)
    _assign(c, operator_id="alice", target_type="ip", target_value="8.8.8.8")
    _assign(c, operator_id="bob", target_type="ip", target_value="8.8.8.8")
    r = c.get("/admin/assignments/export", params={"engagement_id": "eng-1"}, auth=_LEAD)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert 'filename="deconfliction-eng-1.csv"' in r.headers["content-disposition"]
    body = r.text.splitlines()
    assert body[0].startswith("engagement_id,target,")
    assert body[1] == "eng-1,8.8.8.8,ip,2,yes,alice:assigned; bob:assigned"


def test_export_requires_lead(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/admin/assignments/export").status_code == 401  # no auth
    assert c.get("/admin/assignments/export",
                 auth=("admin", "changeme")).status_code == 401   # viewer is not a lead


def test_export_rejects_unknown_format(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/admin/assignments/export", params={"format": "pdf"}, auth=_LEAD)
    assert r.status_code == 400 and r.json()["supported"] == ["csv"]


def test_export_filename_slug_is_header_safe(monkeypatch):
    c = _client(monkeypatch)
    # a hostile engagement id can never smuggle CRLF/quotes into Content-Disposition.
    r = c.get("/admin/assignments/export",
              params={"engagement_id": 'e"1\r\nX: y'}, auth=_LEAD)
    assert r.status_code == 200
    cd = r.headers["content-disposition"]
    assert "\r" not in cd and "\n" not in cd
    assert cd == 'attachment; filename="deconfliction-e_1__X__y.csv"'
