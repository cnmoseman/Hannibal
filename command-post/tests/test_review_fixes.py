"""Regression tests for the code-review findings on the P0 wiring.

  #1 HIGH  a client-injected X-SSL-Client-Fingerprint must NOT override the real
           PEM-derived fingerprint (trust-anchor bypass).
  #3 MED   GET /v1/pull enforces cert-trust + engagement RBAC (not just push).
  #4 LOW   a malformed cursor is a clean 400, not a 500.
"""

from __future__ import annotations

import base64
import hashlib
from urllib.parse import quote

import pytest

from command_post import mtls


# ── #1: PEM-derived fingerprint is authoritative over the injectable header ─────

class _Headers(dict):
    def get(self, key, default=None):  # case-insensitive, like Starlette Headers
        for k, v in self.items():
            if k.lower() == key.lower():
                return v
        return default


class _Req:
    def __init__(self, headers: dict) -> None:
        self.headers = _Headers(headers)
        self.scope = {}


# _fingerprint_from_pem sha256s the DER decoded from the PEM body — any base64
# body works for the test (no real cert needed). "QUJDRA==" -> b"ABCD".
_FAKE_PEM = "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n"
_PEM_FP = hashlib.sha256(base64.b64decode("QUJDRA==")).hexdigest()


def test_pem_fingerprint_beats_injected_header():
    # A valid forwarded PEM AND a spoofed fingerprint header both present.
    req = _Req({
        "X-SSL-Client-Cert": quote(_FAKE_PEM),
        "X-SSL-Client-Fingerprint": "deadbeefspoofed",
    })
    _subject, fp = mtls.client_identity(req)
    assert fp == _PEM_FP, "the real PEM must win"
    assert fp != "deadbeefspoofed", "the injected header must NOT be trusted"


def test_fingerprint_header_only_used_without_a_cert():
    # No PEM/TLS-ext present -> the header is the last-resort fallback (a proxy that
    # forwards a fingerprint and strips client-supplied ones). nginx clears it in prod.
    req = _Req({"X-SSL-Client-Fingerprint": "AABB"})
    _subject, fp = mtls.client_identity(req)
    assert fp == "aabb"


# ── #3 + #4: pull enforces trust/RBAC and rejects a bad cursor ─────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
import importlib  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1|eng-2,bob:eng-2")
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_pull_rejects_untrusted(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/pull", params={"engagement_id": "eng-1"})  # no client identity
    assert r.status_code == 403, r.text


def test_pull_enforces_engagement_rbac(monkeypatch):
    c = _client(monkeypatch)
    # alice IS trusted but NOT enrolled in eng-9 -> 403 (no cross-engagement read).
    r = c.get("/v1/pull", headers=_ALICE, params={"engagement_id": "eng-9"})
    assert r.status_code == 403, r.text


def test_pull_allows_enrolled(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/pull", headers=_ALICE, params={"engagement_id": "eng-1"})
    assert r.status_code == 200, r.text


def test_pull_malformed_cursor_is_400(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/pull", headers=_ALICE,
              params={"engagement_id": "eng-1", "cursor": "@@@not-base64@@@"})
    assert r.status_code == 400, r.text


# ── #1: PushClient maps the server's actual replay key ─────────────────────────

def test_pushclient_maps_idempotent_replay():
    from core.fingerprint import Finding
    from operator_agent.client import PushClient

    class _Resp:
        status_code = 200
        content = b"{}"
        def raise_for_status(self):  # noqa: E301
            pass
        def json(self):  # noqa: E301
            return {"delta": {"new": 0}, "idempotent_replay": True}

    class _FakeHttp:
        def post(self, *a, **k):
            return _Resp()

    client = PushClient("https://x")           # no cert -> no ssl context / httpx import
    client._client = _FakeHttp()               # inject: push() uses this, no network
    f = Finding(engagement_id="eng-1", fingerprint="fp", source="s", severity="low",
                title="t", asset="a", operator_id="alice", last_seen="2026-01-01T00:00:00+00:00")
    pr = client.push("alice", "eng-1", [f])
    assert pr.replayed is True, "server's idempotent_replay must map to PushResult.replayed"


# ── #4: explicit null on NOT NULL fields coerces; null fingerprint -> 400 ───────

def test_finding_from_dict_coerces_explicit_null():
    appmod = importlib.import_module("command_post.app")
    f = appmod._finding_from_dict("eng-1", "alice",
                                  {"fingerprint": "x", "severity": None, "source": None,
                                   "title": None, "asset": None})
    assert f.severity == "unknown" and f.source == "" and f.title == "" and f.asset == ""


def test_finding_from_dict_null_fingerprint_raises():
    appmod = importlib.import_module("command_post.app")
    for bad in ({"fingerprint": None}, {}, {"fingerprint": ""}):
        with pytest.raises(KeyError):
            appmod._finding_from_dict("eng-1", "alice", bad)


def test_push_null_fingerprint_is_400_not_500(monkeypatch):
    c = _client(monkeypatch)
    body = {"engagement_id": "eng-1", "findings": [{"fingerprint": None, "severity": "low"}]}
    r = c.post("/v1/push", headers=_ALICE, json=body)
    assert r.status_code == 400, r.text


# ── coverage-metrics pass review fixes ─────────────────────────────────────────

def test_push_malformed_body_is_400_not_500(monkeypatch):
    # A trusted client sending a non-JSON body OR a top-level array -> clean 400
    # (body.get() would otherwise 500 on a list / the json() call would raise).
    c = _client(monkeypatch)
    assert c.post("/v1/push", headers=_ALICE, content="not json").status_code == 400
    assert c.post("/v1/push", headers=_ALICE, json=[1, 2, 3]).status_code == 400


def test_activity_malformed_body_is_400_not_500(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/activity", headers=_ALICE, content="not json").status_code == 400
    assert c.post("/v1/activity", headers=_ALICE, json=[1, 2, 3]).status_code == 400


_SYNC_DDL = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY, engagement_id TEXT, fingerprint TEXT, source TEXT,
    severity TEXT, title TEXT, asset TEXT, endpoint TEXT, category TEXT,
    cve_ids TEXT, attack_technique_id TEXT, cvss REAL, exploitable INTEGER, created_at TEXT,
    last_seen TEXT, data_json TEXT, active INT, false_positive INT, out_of_scope INT
)
"""


class _StubResult:
    def __init__(self, count: int, replayed: bool) -> None:
        self.count = count
        self.replayed = replayed
        self.delta = {"new": count}


class _StubClient:
    def __init__(self, replayed: bool) -> None:
        self._replayed = replayed

    def push(self, operator_id, engagement_id, batch):
        return _StubResult(len(batch), self._replayed)


def test_sync_pushed_excludes_replayed_batches():
    # SyncResult.pushed must count only findings the server NEWLY applied; a replayed
    # (idempotent) batch is `replayed`, never also `pushed` — else a retry double-counts.
    import sqlite3

    from operator_agent.sync import AgentConfig, SyncAgent

    con = sqlite3.connect(":memory:")
    con.execute(_SYNC_DDL)
    con.execute(
        "INSERT INTO findings (engagement_id, fingerprint, source, severity, title, "
        "asset, active, false_positive, out_of_scope) VALUES ('e','fp','nuclei','low','t','a',1,0,0)")
    con.commit()
    cfg = AgentConfig(operator_id="alice", engagement_id="e", db_path=":memory:", base_url="https://x")

    replay = SyncAgent(cfg, client=_StubClient(replayed=True)).run_once(conn=con, pull=False)
    assert replay.pushed == 0 and replay.replayed == 1  # replay counts once, as replayed

    fresh = SyncAgent(cfg, client=_StubClient(replayed=False)).run_once(conn=con, pull=False)
    assert fresh.pushed == 1 and fresh.replayed == 0    # a real push counts under pushed


# ── idempotency must not mask a genuine divergence (host-edit revert) ───────────

def _host_agg(store, fp):
    """The stored aggregate's host blob for fingerprint `fp` (or None)."""
    for agg in store.aggregates.values():
        if agg.fingerprint == fp:
            return (agg.data or {}).get("host")
    return None


def test_revert_after_host_edit_is_applied_not_swallowed_as_replay(monkeypatch):
    """A host-blob edit reverted to an EXACT earlier state (same content AND
    last_seen, so the idempotency key collides with the earlier push) must still
    propagate. The stored aggregate has diverged in between — treating the collided
    key as a network retry keeps the stale intermediate state forever (the real bug:
    an operator-added CVE could not be removed). The replay short-circuit must be
    state-aware: a seen key is only a retry when re-merging changes nothing NOW.

    Timestamps are held EQUAL across the three pushes — this is the real flow, where
    adding/removing a CVE mutates data.host but not the carrier finding's last_seen.
    """
    c = _client(monkeypatch)
    store = c.app.state.store
    ts = "2026-08-10T10:00:00Z"

    def push(host):
        return c.post("/v1/push", headers=_ALICE, json={
            "engagement_id": "eng-1",
            "findings": [{"fingerprint": "fp1", "severity": "high", "asset": "web01",
                          "last_seen": ts, "data": {"host": host}}],
        })

    clean = {"ports": [80, 443]}
    with_cve = {"ports": [80, 443], "cve_ids": ["CVE-2099-0001"]}

    # S0: clean host.  S1: operator adds a CVE (reflects, per f671621).
    assert push(clean).status_code == 200
    assert push(with_cve).status_code == 200
    assert _host_agg(store, "fp1") == with_cve, "CVE add must reflect"

    # Revert to the exact S0 content+timestamp -> collides with S0's idempotency key.
    r = push(clean)
    assert r.status_code == 200
    body = r.json()
    assert not body.get("idempotent_replay"), \
        "a revert-after-divergence must NOT be swallowed as an idempotent replay"
    assert "fp1" in body["delta"]["changed"], "the revert must be reported as a change"
    assert _host_agg(store, "fp1") == clean, "the CVE must actually be gone after revert"


def test_true_network_retry_is_still_a_replay(monkeypatch):
    """The state-aware gate must NOT weaken real retry dedup: an identical batch
    resent while stored state is unchanged is still a no-op replay (no double-count,
    no duplicate event)."""
    c = _client(monkeypatch)
    ts = "2026-08-10T10:00:00Z"
    body = {"engagement_id": "eng-1",
            "findings": [{"fingerprint": "fpX", "severity": "low", "asset": "a",
                          "last_seen": ts, "data": {"host": {"ports": [22]}}}]}

    first = c.post("/v1/push", headers=_ALICE, json=body)
    assert first.status_code == 200 and not first.json().get("idempotent_replay")

    retry = c.post("/v1/push", headers=_ALICE, json=body)
    assert retry.status_code == 200
    assert retry.json().get("idempotent_replay") is True, "an unchanged resend is a replay"
