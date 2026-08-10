"""Regression tests for the four adversarial-review findings on the P0 core.

Each test pins a fixed defect so it can't silently come back:
  HIGH   body-supplied operator_id must not override the cert identity.
  MEDIUM a content update to the same fingerprints must not be dropped as a replay.
  MEDIUM freshest-wins must compare last_seen by instant, not raw string order,
         and an implausible-future timestamp must be clamped (poison guard).
"""

from __future__ import annotations

import os

import pytest

from core.fingerprint import Finding, merge, parse_instant
from core.idempotency import idempotency_key


def _f(fp: str, *, severity: str = "low", last_seen: str = "2026-08-10T09:00:00Z",
       operator: str = "alice", title: str = "t", data: dict | None = None) -> Finding:
    return Finding(
        engagement_id="eng-1", fingerprint=fp, source="nuclei", severity=severity,
        title=title, asset="host-1", operator_id=operator, last_seen=last_seen,
        data=data or {},
    )


# ── MEDIUM: idempotency is content-sensitive, not fingerprint-set-only ──────────

def test_idempotency_key_stable_under_reorder():
    a, b = _f("fp1"), _f("fp2")
    assert idempotency_key("alice", "eng-1", [a, b]) == \
           idempotency_key("alice", "eng-1", [b, a])


def test_idempotency_key_changes_when_a_finding_is_updated():
    before = idempotency_key("alice", "eng-1", [_f("fp1", severity="low")])
    after = idempotency_key("alice", "eng-1", [_f("fp1", severity="critical")])
    assert before != after, "a severity update on the same fingerprint must not " \
                            "collapse to the same key (would be dropped as a replay)"


def test_idempotency_key_changes_on_data_or_last_seen():
    base = idempotency_key("alice", "eng-1", [_f("fp1")])
    newer = idempotency_key("alice", "eng-1", [_f("fp1", last_seen="2026-08-10T10:00:00Z")])
    richer = idempotency_key("alice", "eng-1", [_f("fp1", data={"k": "v"})])
    assert base != newer and base != richer


# ── MEDIUM: freshest-wins compares INSTANTS, and resists poison ────────────────

def test_merge_freshest_wins_by_instant_across_offsets():
    # fp1 at true 05:00Z arrives as "+05:00" (wall clock 10:00) — lexically greater
    # but chronologically EARLIER than the plain 09:00Z sighting. The 09:00Z one
    # (later instant) must win; a lexical compare would wrongly pick the +05:00 one.
    earlier_true = _f("fp1", severity="low", last_seen="2026-08-10T10:00:00+05:00")   # =05:00Z
    later_true = _f("fp1", severity="critical", last_seen="2026-08-10T09:00:00Z")
    m1, _ = merge({}, [earlier_true])
    m2, _ = merge(m1, [later_true])
    agg = m2[("eng-1", "fp1")]
    assert agg.severity == "critical"
    assert parse_instant(agg.last_seen) == parse_instant("2026-08-10T09:00:00Z")


def test_merge_unparseable_last_seen_never_wins():
    good = _f("fp1", severity="high", last_seen="2026-08-10T09:00:00Z")
    junk = _f("fp1", severity="info", last_seen="not-a-timestamp")
    m1, _ = merge({}, [good])
    m2, _ = merge(m1, [junk])
    assert m2[("eng-1", "fp1")].severity == "high"


# ── The app-layer fixes (need FastAPI + httpx TestClient) ──────────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402


import importlib


def _app_module():
    # `command_post.app` the ATTRIBUTE is the FastAPI instance (the package exposes
    # `app`), so import the real submodule via sys.modules, not attribute access.
    return importlib.import_module("command_post.app")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1|eng-2,bob:eng-2")
    # create_app() re-reads trust/rbac from the env on every call — no reload needed.
    return TestClient(_app_module().create_app())


_ALICE_HEADERS = {"x-ssl-client-fingerprint": "AABB",
                  "x-ssl-client-s-dn": "CN=operator:alice"}


def _push_body(operator_id=None, engagement_id="eng-1"):
    body = {"engagement_id": engagement_id,
            "findings": [{"fingerprint": "fp1", "severity": "low", "title": "t",
                          "asset": "host-1", "source": "nuclei"}]}
    if operator_id is not None:
        body["operator_id"] = operator_id
    return body


# HIGH: alice's cert may not push AS bob by putting operator_id in the body.
def test_body_operator_id_cannot_override_cert(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/push", headers=_ALICE_HEADERS,
               json=_push_body(operator_id="bob", engagement_id="eng-2"))
    assert r.status_code == 403, r.text


def test_matching_operator_id_is_accepted(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/push", headers=_ALICE_HEADERS, json=_push_body(operator_id="alice"))
    assert r.status_code == 200, r.text


def test_absent_operator_id_uses_cert_identity(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/push", headers=_ALICE_HEADERS, json=_push_body())
    assert r.status_code == 200, r.text


def test_untrusted_cert_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/push",
               headers={"x-ssl-client-fingerprint": "dead", "x-ssl-client-s-dn": "CN=operator:alice"},
               json=_push_body())
    assert r.status_code == 403, r.text


# MEDIUM poison guard: an implausible-future / unparseable last_seen is clamped.
def test_clamp_future_timestamp(monkeypatch):
    from datetime import datetime, timezone

    appmod = _app_module()
    clamped = parse_instant(appmod._clamp_future("9999-12-31T23:59:59Z"))
    # now() taken AFTER the clamp so the clamp's own internal now() can't be later.
    assert clamped is not None and clamped <= datetime.now(timezone.utc)
    # unparseable -> now-ish (parseable), not passed through as junk
    assert parse_instant(appmod._clamp_future("garbage")) is not None
    # a sane recent timestamp is left untouched
    ok = "2026-08-10T09:00:00Z"
    assert appmod._clamp_future(ok) == ok
