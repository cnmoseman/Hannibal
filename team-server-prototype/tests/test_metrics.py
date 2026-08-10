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


# ── endpoints ───────────────────────────────────────────────────────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_VIEWER = ("admin", "changeme")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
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
    d = c.get("/v1/metrics", auth=_VIEWER).json()
    assert any(e["id"] == "eng-1" for e in d["engagements"])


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
