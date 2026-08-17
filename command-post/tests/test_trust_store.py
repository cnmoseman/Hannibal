"""Live, DB-backed trust store (Phase 1, commit 1).

Trust and engagement-RBAC are a property of the STORE, read live on every
request, not a snapshot frozen into app.state at boot. These tests pin two
things: the store's own trust decisions (MemoryStore, delegating to the pure
core.certs helpers), and — the whole point of the change — that a runtime
add/revoke takes effect on the NEXT request with no app rebuild/restart.

The PgStore twin (operator_certs table) has the same contract but needs a live
Postgres; it is exercised by the docker E2E (`make e2e`), not here.
"""

from __future__ import annotations

import importlib

import pytest

from command_post.app import MemoryStore


# ── store-level trust decisions ────────────────────────────────────────────────

def test_seeded_fingerprint_trusted_unknown_rejected():
    s = MemoryStore(trusted={"aabb"}, rbac={"alice": {"eng-1"}})
    assert s.is_trusted_fingerprint("aabb") is True
    assert s.is_trusted_fingerprint("AABB") is True   # case-insensitive match
    assert s.is_trusted_fingerprint("zzzz") is False
    assert s.is_trusted_fingerprint("") is False       # default-deny


def test_enrollment_is_engagement_scoped():
    s = MemoryStore(trusted={"aabb"}, rbac={"alice": {"eng-1"}})
    assert s.is_enrolled("alice", "eng-1") is True
    assert s.is_enrolled("alice", "eng-2") is False
    assert s.is_enrolled("bob", "eng-1") is False
    assert s.is_enrolled("", "eng-1") is False


def test_add_operator_is_trusted_and_enrolled_live():
    s = MemoryStore()
    assert s.is_trusted_fingerprint("ccdd") is False
    s.add_operator("carol", "CCDD", ["eng-9"])
    assert s.is_trusted_fingerprint("ccdd") is True    # stored lower-cased
    assert s.is_enrolled("carol", "eng-9") is True


def test_revoke_fingerprint_is_immediate_and_idempotent():
    s = MemoryStore(trusted={"aabb"}, rbac={"alice": {"eng-1"}})
    assert s.is_trusted_fingerprint("aabb") is True
    assert s.revoke_fingerprint("aabb") is True
    assert s.is_trusted_fingerprint("aabb") is False
    assert s.revoke_fingerprint("aabb") is False        # already revoked -> no-op


# ── end-to-end: the running app reads trust LIVE (no restart) ──────────────────

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_CAROL = {"x-ssl-client-fingerprint": "CCDD", "x-ssl-client-s-dn": "CN=operator:carol"}


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _push(c: TestClient, headers: dict, engagement_id: str = "eng-1"):
    return c.post("/v1/push", headers=headers, json={
        "engagement_id": engagement_id,
        "findings": [{"fingerprint": "f1", "severity": "high", "title": "t", "asset": "a"}],
    })


def test_revoke_takes_effect_without_restart(monkeypatch):
    c = _client(monkeypatch)
    assert _push(c, _ALICE).status_code == 200
    # Revoke on the live store — no new create_app(), no reboot.
    assert c.app.state.store.revoke_fingerprint("aabb") is True
    assert _push(c, _ALICE).status_code == 403


def test_add_operator_enrolls_without_restart(monkeypatch):
    c = _client(monkeypatch)
    # Carol is unknown: untrusted cert -> 403.
    assert _push(c, _CAROL, "eng-7").status_code == 403
    c.app.state.store.add_operator("carol", "ccdd", ["eng-7"])
    assert _push(c, _CAROL, "eng-7").status_code == 200


# ── trust.json -> DB bootstrap (the Postgres deployment keeps working) ─────────
# resolve_operators() is what _make_store() feeds to PgStore.seed_operators on the
# first boot of a Postgres deployment; the seeding itself is covered by `make e2e`.

def test_resolve_operators_parses_trust_file(tmp_path, monkeypatch):
    import json as _json

    from command_post import config

    tf = tmp_path / "trust.json"
    tf.write_text(_json.dumps({"operators": {
        "alice": {"fp": "AABB", "engagements": ["eng-1", "eng-2"]},   # upper -> lower
        "bob": {"fp": "ccdd", "engagements": ["eng-1"]},
        "nofp": {"engagements": ["eng-3"]},                            # no fp -> skipped
    }}))
    monkeypatch.setenv("COMMAND_POST_TRUST_FILE", str(tf))
    roster = {op: (fp, engs) for op, fp, engs in config.resolve_operators()}
    assert roster["alice"] == ("aabb", {"eng-1", "eng-2"})
    assert roster["bob"] == ("ccdd", {"eng-1"})
    assert "nofp" not in roster


def test_resolve_operators_none_without_trust_file(tmp_path, monkeypatch):
    from command_post import config

    monkeypatch.setenv("COMMAND_POST_TRUST_FILE", str(tmp_path / "does-not-exist.json"))
    assert config.resolve_operators() is None
