"""core.metrics compute + the /v1/activity and /v1/metrics endpoints."""

from __future__ import annotations

import importlib

import pytest

from core import metrics as M


def _f(sev, asset="h", source="nuclei", ops=("alice",), promoted=False, **data):
    return {"severity": sev, "asset": asset, "source": source,
            "reported_by": list(ops), "promoted": promoted, "data": data}


def _c(agent="recon", exit_code=0, blocked=False, ts="2026-07-14T10:00:00Z", ops=("alice",)):
    return {"agent_name": agent, "exit_code": exit_code, "blocked": blocked,
            "ts": ts, "reported_by": list(ops)}


# ── pure compute ────────────────────────────────────────────────────────────────

def test_kpis_and_severity():
    findings = [_f("critical", technique="T1190", cve_ids=["CVE-1"], kev=True),
                _f("high", asset="h2", ops=("alice", "bob"), promoted=True),
                _f("low", source="funnel-path")]
    m = M.compute_metrics(findings, [_c(), _c(blocked=True, exit_code=1)])
    k = m["kpis"]
    assert k["findings"] == 3 and k["critical_high"] == 2 and k["kev"] == 1
    assert k["assets"] == 2 and k["commands"] == 2 and k["operators"] == 2 and k["promoted"] == 1
    assert [s["name"] for s in m["severity"]] == ["critical", "high", "low"]


def test_attack_tactics_ordered_by_killchain():
    # T1552 = Credential Access (later), T1190 = Initial Access (earlier)
    m = M.compute_metrics([_f("high", technique="T1552"), _f("high", technique="T1190")], [])
    assert [a["tactic"] for a in m["attack"]] == ["Initial Access", "Credential Access"]
    assert m["kpis"]["techniques"] == 2 and m["kpis"]["tactics"] == 2


def test_unknown_technique_folds_to_other_but_not_counted_in_tactics():
    # T9999 is unmapped -> "Other" bucket, but must NOT inflate the "/14" tactic count.
    m = M.compute_metrics([_f("low", technique="T1190"), _f("low", technique="T9999")], [])
    tactics = {a["tactic"] for a in m["attack"]}
    assert "Other" in tactics
    assert m["kpis"]["techniques"] == 2       # both are real techniques
    assert m["kpis"]["tactics"] == 1          # only Initial Access counts, not Other


def test_noncanonical_severity_coerced_to_unknown():
    # "moderate" is not a canonical band; it must show in the ring as unknown, not vanish.
    m = M.compute_metrics([_f("critical"), _f("moderate"), _f("moderate")], [])
    ring = {s["name"]: s["count"] for s in m["severity"]}
    assert ring.get("unknown") == 2 and ring.get("critical") == 1
    assert sum(s["count"] for s in m["severity"]) == m["kpis"]["findings"]  # ring == total


def test_cve_kev_and_command_tempo():
    m = M.compute_metrics(
        [_f("critical", cve_ids=["CVE-1"], kev=True), _f("high", cve_ids=["CVE-2"])],
        [_c(), _c(agent="surus"), _c(blocked=True, exit_code=1)])
    assert m["cve"]["count"] == 2 and m["cve"]["kev"] == 1
    assert m["cve"]["top"][0]["kev"] is True  # KEV sorts first
    assert m["commands"] == {"total": 3, "ok": 2, "blocked": 1,
                             "by_agent": [{"agent": "recon", "count": 1}, {"agent": "surus", "count": 1}]} \
        or (m["commands"]["total"] == 3 and m["commands"]["ok"] == 2 and m["commands"]["blocked"] == 1)


def test_cve_ids_case_normalized_for_dedup():
    # The same CVE in mixed case is ONE CVE (identity normalized upper), consistent
    # with the coverage/auto-advance matching rule.
    m = M.compute_metrics([_f("high", cve_ids=["CVE-2021-1234"]),
                           _f("high", cve_ids=["cve-2021-1234"])], [])
    assert m["cve"]["count"] == 1
    assert m["cve"]["top"][0]["id"] == "CVE-2021-1234"


def test_kev_counts_unique_cves_not_findings():
    # The SAME known-exploited CVE seen on three assets is ONE known-exploited CVE, not
    # three — kev must de-dup on the same normalized identity the CVE count uses, so the
    # scorecard never reads an inconsistent "1 CVE, 3 known-exploited".
    findings = [_f("critical", asset="a1", cve_ids=["CVE-2021-26855"], kev=True),
                _f("high", asset="a2", cve_ids=["cve-2021-26855"], kev=True),
                _f("high", asset="a3", cve_ids=["CVE-2021-26855"], kev=True)]
    m = M.compute_metrics(findings, [])
    assert m["cve"]["count"] == 1 and m["cve"]["kev"] == 1  # one unique KEV CVE
    assert m["kpis"]["kev"] == 1                            # kpis mirrors the same value
    assert [r["id"] for r in m["cve"]["top"]] == ["CVE-2021-26855"]
    assert m["cve"]["top"][0]["kev"] is True


def test_kev_flag_stamped_from_any_occurrence():
    # A CVE first seen NON-KEV then later marked KEV is still known-exploited: the top
    # row's kev must reflect ANY occurrence, not just the de-duped first one.
    findings = [_f("high", asset="a1", cve_ids=["CVE-7"]),          # first occurrence, not KEV
                _f("critical", asset="a2", cve_ids=["CVE-7"], kev=True)]
    m = M.compute_metrics(findings, [])
    assert m["cve"]["count"] == 1 and m["cve"]["kev"] == 1
    assert m["cve"]["top"][0]["id"] == "CVE-7" and m["cve"]["top"][0]["kev"] is True


def test_command_blocked_trusts_stored_flag():
    # metrics trusts the ingest-computed `blocked` (single source of truth) and does
    # NOT re-derive it from exit_code — a command explicitly blocked=False is counted ok.
    m = M.compute_metrics([], [_c(exit_code=7, blocked=False)])
    assert m["commands"]["blocked"] == 0 and m["commands"]["ok"] == 1


def test_exploitability_tristate():
    m = M.compute_metrics([
        _f("critical", exploitable=True), _f("high", exploitable=True),
        _f("medium", exploitable=False), _f("low"),  # low = unassessed (no key)
    ], [])
    assert m["kpis"]["exploitable"] == 2
    assert m["exploitability"] == {"exploitable": 2, "not_exploitable": 1, "unassessed": 1}


def test_timeline_buckets_by_day():
    m = M.compute_metrics([_f("low", created_at="2026-07-14T01:00:00Z")],
                          [_c(ts="2026-07-14T02:00:00Z"), _c(ts="2026-08-06T02:00:00Z")])
    days = {d["day"]: d for d in m["timeline"]}
    assert days["2026-07-14"]["findings"] == 1 and days["2026-07-14"]["commands"] == 1
    assert days["2026-08-06"]["commands"] == 1


# ── assignment coverage (Phase 3) ────────────────────────────────────────────────

def _a(operator_id="bob", target_type="ip", target_value="1.1.1.1", status="assigned"):
    return {"operator_id": operator_id, "target_type": target_type,
            "target_value": target_value, "status": status}


def test_coverage_badges_operator_on_named_asset():
    findings = [_f("critical", asset="1.1.1.1"), _f("low", asset="2.2.2.2")]
    m = M.compute_metrics(findings, [], assignments=[_a()])
    top = {a["asset"]: a for a in m["top_assets"]}
    assert top["1.1.1.1"]["operators"] == ["bob"]     # badged
    assert top["2.2.2.2"]["operators"] == []          # nobody on it
    cov = m["coverage"]
    assert cov["assigned_assets"] == 1 and cov["total_assets"] == 2
    assert cov["by_operator"] == [{
        "operator": "bob",
        "targets": [{"type": "ip", "value": "1.1.1.1", "status": "assigned"}],
        "total": 1, "done": 0}]


def test_coverage_case_insensitive_asset_match():
    # a host assignment matches the asset name regardless of case.
    m = M.compute_metrics([_f("high", asset="Web-01")],
                          [], assignments=[_a(target_type="host", target_value="web-01")])
    assert {a["asset"]: a["operators"] for a in m["top_assets"]}["Web-01"] == ["bob"]


def test_coverage_cve_assignment_lands_on_every_carrying_asset():
    findings = [_f("high", asset="web1", cve_ids=["CVE-2021-26855"]),
                _f("high", asset="web2", cve_ids=["CVE-2021-26855"]),
                _f("medium", asset="web3", cve_ids=["CVE-9"])]
    # lower-case target_value proves the CVE match normalizes.
    m = M.compute_metrics(findings, [], assignments=[
        _a(operator_id="dana", target_type="cve", target_value="cve-2021-26855",
           status="in_progress")])
    top = {a["asset"]: a for a in m["top_assets"]}
    assert top["web1"]["operators"] == ["dana"] and top["web2"]["operators"] == ["dana"]
    assert top["web3"]["operators"] == []
    assert m["coverage"]["assigned_assets"] == 2


def test_coverage_unassigned_priority_gaps():
    findings = [_f("critical", asset="crit-box"), _f("high", asset="high-box"),
                _f("low", asset="low-box"), _f("critical", asset="covered"),
                _f("critical", asset="(unattributed)")]  # unnamed -> never a "gap"
    m = M.compute_metrics(findings, [], assignments=[
        _a(target_type="asset", target_value="covered")])
    gaps = [g["asset"] for g in m["coverage"]["unassigned_priority"]]
    assert "crit-box" in gaps and "high-box" in gaps
    assert "low-box" not in gaps         # not critical/high
    assert "covered" not in gaps         # has an operator
    assert "(unattributed)" not in gaps  # excluded
    # the coverage ratio counts named assets only on BOTH sides — the (unattributed)
    # bucket never inflates the denominator (4 named: crit/high/low-box + covered).
    assert m["coverage"]["total_assets"] == 4 and m["coverage"]["assigned_assets"] == 1


def test_coverage_groups_by_operator_and_counts_done():
    findings = [_f("high", asset="a1"), _f("high", asset="a2")]
    m = M.compute_metrics(findings, [], assignments=[
        _a(target_type="asset", target_value="a1", status="done"),
        _a(target_type="asset", target_value="a2", status="assigned")])
    bob = m["coverage"]["by_operator"][0]
    assert bob["operator"] == "bob" and bob["total"] == 2 and bob["done"] == 1


def test_coverage_empty_without_assignments():
    m = M.compute_metrics([_f("low", asset="x")], [])
    cov = m["coverage"]
    assert cov["by_operator"] == [] and cov["assigned_assets"] == 0
    assert cov["unassigned_priority"] == []  # a low asset is not a priority gap
    # top_assets still carries an (empty) operators list so the renderer can badge.
    assert m["top_assets"][0]["operators"] == []


def test_coverage_badges_all_case_variant_assets():
    # Two findings-assets differing only in case must BOTH get the badge — a host
    # assignment can't badge one and leave the other looking like an unassigned gap.
    findings = [_f("critical", asset="web-01"), _f("critical", asset="Web-01")]
    m = M.compute_metrics(findings, [], assignments=[
        _a(target_type="host", target_value="WEB-01")])
    ops = {a["asset"]: a["operators"] for a in m["top_assets"]}
    assert ops["web-01"] == ["bob"] and ops["Web-01"] == ["bob"]
    assert m["coverage"]["unassigned_priority"] == []          # neither variant is a gap
    # case-variants collapse to ONE covered asset in the ratio.
    assert m["coverage"]["total_assets"] == 1 and m["coverage"]["assigned_assets"] == 1


def test_coverage_counts_assigned_but_unscanned_targets():
    # A host assigned before it is ever scanned (no finding yet) still reads as covered.
    findings = [_f("low", asset="scanned-1")]
    m = M.compute_metrics(findings, [], assignments=[
        _a(operator_id="bob", target_type="host", target_value="unscanned-2")])
    cov = m["coverage"]
    assert cov["total_assets"] == 2 and cov["assigned_assets"] == 1  # unscanned target counts
    assert cov["by_operator"][0]["targets"][0]["value"] == "unscanned-2"


def test_coverage_skips_blank_target_assignment():
    findings = [_f("high", asset="a1")]
    m = M.compute_metrics(findings, [], assignments=[
        _a(operator_id="bob", target_type="asset", target_value="a1"),
        _a(operator_id="bob", target_type="asset", target_value="   "),  # blank -> ignored
    ])
    bob = m["coverage"]["by_operator"][0]
    assert bob["total"] == 1                                   # the blank target is not counted
    assert [t["value"] for t in bob["targets"]] == ["a1"]      # and renders no empty chip


# ── endpoints ───────────────────────────────────────────────────────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_VIEWER = ("admin", "changeme")
# The engagement roster (unscoped /v1/metrics) is lead-only (S8); the plain viewer cred is
# NOT a lead, so picker reads authenticate as the named lead.
_LEAD = ("cp-lead", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "cp-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _seed(c):
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "critical", "title": "RCE", "asset": "h1",
         "source": "funnel-cve", "data": {"technique": "T1190", "cve_ids": ["CVE-1"], "kev": True}},
        {"fingerprint": "fp2", "severity": "low", "title": "path", "asset": "h2", "source": "funnel-path"},
    ]})


def test_activity_requires_operator_cert(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/activity", json={"engagement_id": "eng-1", "commands": []})
    assert r.status_code == 403  # no client identity


def test_metrics_requires_viewer_auth(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/metrics", params={"engagement_id": "eng-1"}).status_code == 401


def test_metrics_lists_engagements(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    d = c.get("/v1/metrics", auth=_LEAD).json()
    assert any(e["id"] == "eng-1" for e in d["engagements"])


def test_metrics_picker_is_lead_only_not_leaked_to_viewer(monkeypatch):
    # S8: the unscoped roster enumerates every engagement id -> lead-only. A plain viewer
    # must not enumerate engagements, but may still read one it is handed the id for.
    c = _client(monkeypatch)
    _seed(c)
    assert any(e["id"] == "eng-1"
               for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"])
    assert c.get("/v1/metrics", auth=_VIEWER).json()["engagements"] == []  # no leak
    scoped = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER)
    assert scoped.status_code == 200 and scoped.json()["kpis"]["findings"] == 2


def test_security_headers_present_on_response(monkeypatch):
    # S4: every response carries the anti-clickjacking / nosniff / CSP baseline.
    c = _client(monkeypatch)
    r = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER)
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_push_sanitizes_over_long_and_control_char_fields(monkeypatch):
    # S5 (review-hardened): an over-length / control-bearing DISPLAY field is SANITIZED, not
    # rejected — a client re-pushing its full log must never be permanently wedged by one bad
    # field, so every push succeeds.
    c = _client(monkeypatch)
    over = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "low", "title": "A" * 5000,
         "asset": "h", "source": "s"}]})
    assert over.status_code == 200
    ctrl = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp2", "severity": "low", "title": "ok\x00bad",
         "asset": "h", "source": "s"}]})
    assert ctrl.status_code == 200
    ok = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp3", "severity": "low", "title": "fine",
         "asset": "h", "source": "s"}]})
    assert ok.status_code == 200


def test_bounded_field_sanitizes_and_never_raises():
    from command_post.app import _MAX_FIELD_LEN, _bounded_field
    assert _bounded_field("A" * (_MAX_FIELD_LEN + 100), "t") == "A" * _MAX_FIELD_LEN  # truncated
    assert _bounded_field("ok\x00\x1bbad", "t") == "okbad"        # C0 control chars stripped
    assert _bounded_field("keep\ttab\nnl", "t") == "keep\ttab\nnl"  # tab/newline/CR kept
    assert _bounded_field(123, "t") == "123"                      # non-string coerced, not rejected
    assert _bounded_field(None, "t") == ""


def test_activity_stores_long_command_verbatim_not_rejected(monkeypatch):
    # The command log is a full-resync path — a long / encoded command must be accepted and
    # stored verbatim (rejecting it would wedge the operator's sync).
    c = _client(monkeypatch)
    _seed(c)
    long_cmd = "powershell -enc " + "Q" * 6000
    r = c.post("/v1/activity", headers=_ALICE, json={"engagement_id": "eng-1", "commands": [
        {"ts": "2026-07-14T10:00:00Z", "agent_name": "recon", "command": long_cmd, "exit_code": 0}]})
    assert r.status_code == 200 and r.json()["accepted"] == 1


def test_activity_and_metrics_flow(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.post("/v1/activity", headers=_ALICE, json={"engagement_id": "eng-1", "commands": [
        {"ts": "2026-07-14T10:00:00Z", "agent_name": "recon", "command": "subfinder -d x", "exit_code": 0},
        {"ts": "2026-07-14T10:05:00Z", "agent_name": "recon", "command": "nmap x", "exit_code": 1},
    ]})
    assert r.status_code == 200 and r.json()["accepted"] == 2
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["kpis"]["findings"] == 2 and m["kpis"]["commands"] == 2
    assert m["kpis"]["kev"] == 1 and m["kpis"]["techniques"] == 1
    assert m["commands"]["ok"] == 1 and m["commands"]["blocked"] == 1
    assert m["attack"][0]["tactic"] == "Initial Access"


def test_activity_deduped_across_operators(monkeypatch):
    # bob also enrolled; both push the same command -> one row.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    _bob = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
    cmd = {"ts": "2026-07-14T10:00:00Z", "agent_name": "recon", "command": "subfinder", "exit_code": 0}
    c.post("/v1/activity", headers=_ALICE, json={"engagement_id": "eng-1", "commands": [cmd]})
    c.post("/v1/activity", headers=_bob, json={"engagement_id": "eng-1", "commands": [cmd]})
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["kpis"]["commands"] == 1  # same command deduped, not double-counted


# ── engagement metadata store twins (MemoryStore; PgStore twin is docker e2e) ──────
from command_post.app import MemoryStore  # noqa: E402


def test_upsert_engagement_insert_then_update_is_idempotent():
    s = MemoryStore()
    assert s.list_engagements() == {}                       # empty to start
    s.upsert_engagement("eng-1", name="Cannae", engagement_type="red_team", phase="recon")
    assert s.list_engagements() == {
        "eng-1": {"name": "Cannae", "engagement_type": "red_team", "phase": "recon"}}
    # Re-upsert (HC re-pushes every sync): same id overwrites in place, never duplicates.
    s.upsert_engagement("eng-1", name="Cannae", engagement_type="pentest", phase="reporting")
    assert s.list_engagements() == {
        "eng-1": {"name": "Cannae", "engagement_type": "pentest", "phase": "reporting"}}


def test_upsert_engagement_ignores_blank_id():
    s = MemoryStore()
    s.upsert_engagement("", name="nope")
    assert s.list_engagements() == {}


# ── /v1/meta write endpoint ───────────────────────────────────────────────────────
_META = {"engagement_id": "eng-1", "engagement_name": "Cannae",
         "engagement_type": "red_team", "engagement_phase": "recon"}


def test_meta_untrusted_is_403(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/meta", json=_META)                      # no client identity
    assert r.status_code == 403


def test_meta_body_operator_mismatch_is_403(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/meta", headers=_ALICE, json={**_META, "operator_id": "bob"})
    assert r.status_code == 403


def test_meta_not_enrolled_is_403(monkeypatch):
    c = _client(monkeypatch)                                # alice enrolled in eng-1 only
    r = c.post("/v1/meta", headers=_ALICE, json={**_META, "engagement_id": "eng-9"})
    assert r.status_code == 403


def test_meta_happy_path_populates_picker(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/meta", headers=_ALICE, json=_META)
    assert r.status_code == 200
    d = c.get("/v1/metrics", auth=_LEAD).json()
    row = next(e for e in d["engagements"] if e["id"] == "eng-1")
    assert row["name"] == "Cannae" and row["engagement_type"] == "red_team"
    assert row["current_phase"] == "recon"


def test_meta_missing_fields_default_empty(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/meta", headers=_ALICE, json={"engagement_id": "eng-1"})
    assert r.status_code == 200
    d = c.get("/v1/metrics", auth=_LEAD).json()
    row = next(e for e in d["engagements"] if e["id"] == "eng-1")
    assert row["name"] == "" and row["engagement_type"] == "" and row["current_phase"] == ""


# ── metrics picker: unscoped list carries metadata + enrolled-empty engagements ────
def test_metrics_unscoped_entries_include_metadata_fields(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    d = c.get("/v1/metrics", auth=_LEAD).json()
    row = next(e for e in d["engagements"] if e["id"] == "eng-1")
    # Every entry carries the metadata keys even before HC has pushed any (id-only fallback).
    assert set(row) >= {"id", "findings", "name", "engagement_type", "current_phase"}
    assert row["name"] == "" and row["engagement_type"] == "" and row["current_phase"] == ""


def test_metrics_lists_enrolled_but_empty_engagement_at_zero(monkeypatch):
    # alice enrolled in eng-1 AND eng-2 but has pushed nothing: BOTH appear at findings:0.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1|eng-2")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "cp-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    d = c.get("/v1/metrics", auth=_LEAD).json()
    by_id = {e["id"]: e for e in d["engagements"]}
    assert by_id["eng-1"]["findings"] == 0 and by_id["eng-2"]["findings"] == 0


def test_metrics_metadata_populated_after_meta_upsert(monkeypatch):
    # Enrolled-empty engagement first shows id-only, then gains badges after a /v1/meta push.
    c = _client(monkeypatch)
    before = {e["id"]: e for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"]}
    assert before["eng-1"]["engagement_type"] == ""         # id-only fallback
    c.post("/v1/meta", headers=_ALICE, json=_META)
    after = {e["id"]: e for e in c.get("/v1/metrics", auth=_LEAD).json()["engagements"]}
    assert after["eng-1"]["name"] == "Cannae"
    assert after["eng-1"]["engagement_type"] == "red_team"
    assert after["eng-1"]["current_phase"] == "recon"


# ── ITEM 9: presence surfaced in metrics ──────────────────────────────────────

def test_compute_metrics_echoes_presence():
    pres = [{"operator_id": "alice", "state": "online"}]
    m = M.compute_metrics([], [], presence=pres)
    assert m["presence"] == pres
    # default (no presence passed) is a clean None, so the badge can fall back.
    assert M.compute_metrics([], [])["presence"] is None


def test_metrics_response_carries_presence_key(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)   # alice pushes -> she is marked present on eng-1
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert "presence" in m
    ops = {o["operator_id"]: o for o in (m["presence"] or [])}
    assert ops.get("alice", {}).get("state") == "online"
