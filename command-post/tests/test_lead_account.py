"""Lead self-service account changes: POST /admin/account.

A lead changes their OWN username and/or password from the dashboard Settings. Covers
the lead-auth gate, the current-password re-verify, password change, username rename,
combined change, and the validation/collision rejects, and confirms the NEW credentials
actually authenticate afterward (and the old ones stop working). MemoryStore-backed.
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from core import leads  # noqa: E402

_AUTH = ("alice-lead", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "alice-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_requires_lead_auth(monkeypatch):
    c = _client(monkeypatch)
    body = {"current_password": "lead-pw", "new_password": "brandnew-lead-pw"}
    assert c.post("/admin/account", json=body).status_code == 401
    assert c.post("/admin/account", json=body, auth=("alice-lead", "wrong")).status_code == 401


def test_change_password(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_password": "brandnew-lead-pw"}, auth=_AUTH)
    assert r.status_code == 200, r.text
    assert r.json()["renamed"] is False
    # old password no longer authenticates; the new one does
    assert c.get("/admin/operators", auth=("alice-lead", "lead-pw")).status_code == 401
    assert c.get("/admin/operators", auth=("alice-lead", "brandnew-lead-pw")).status_code == 200


def test_wrong_current_password_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "nope", "new_password": "brandnew-lead-pw"}, auth=_AUTH)
    assert r.status_code == 403
    # nothing changed: the original password still works
    assert c.get("/admin/operators", auth=_AUTH).status_code == 200


def test_change_username_keeps_password(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "bob-lead"}, auth=_AUTH)
    assert r.status_code == 200, r.text
    assert r.json() == {"ok": True, "username": "bob-lead", "renamed": True}
    assert c.get("/admin/operators", auth=("alice-lead", "lead-pw")).status_code == 401
    assert c.get("/admin/operators", auth=("bob-lead", "lead-pw")).status_code == 200


def test_change_username_and_password(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "bob-lead",
                     "new_password": "brandnew-lead-pw"}, auth=_AUTH)
    assert r.status_code == 200, r.text
    assert c.get("/admin/operators", auth=("bob-lead", "brandnew-lead-pw")).status_code == 200


def test_nothing_to_change_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account", json={"current_password": "lead-pw"}, auth=_AUTH)
    assert r.status_code == 400


def test_own_username_no_password_is_noop(monkeypatch):
    # Typing your OWN current username with no new password is not a change (normalized to
    # "nothing to change"), and it must not hit the store's rename path (twin divergence).
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "alice-lead"}, auth=_AUTH)
    assert r.status_code == 400


def test_change_is_audited(monkeypatch):
    # A self-service credential change is a lead mutation, so it must land in the append-only
    # management chain (attributed to the actor), with no secret in the payload.
    c = _client(monkeypatch)
    before = len(c.app.state.store.audit)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "bob-lead",
                     "new_password": "brandnew-lead-pw"}, auth=_AUTH)
    assert r.status_code == 200
    chain = c.app.state.store.audit
    assert len(chain) == before + 1
    assert chain[-1].action == "lead_account_update"
    assert chain[-1].operator_id == "alice-lead"  # attributed to who made the change


def test_short_password_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_password": "short"}, auth=_AUTH)
    assert r.status_code == 400
    assert c.get("/admin/operators", auth=_AUTH).status_code == 200  # unchanged


def test_invalid_username_rejected(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "bad name!"}, auth=_AUTH)
    assert r.status_code == 400


def test_username_collision_rejected(monkeypatch):
    c = _client(monkeypatch)
    # seed a second lead so a rename onto it must be refused
    c.app.state.store.create_lead("bob-lead", leads.hash_password("other-pw"))
    r = c.post("/admin/account",
               json={"current_password": "lead-pw", "new_username": "bob-lead"}, auth=_AUTH)
    assert r.status_code == 409
    # the original account is untouched
    assert c.get("/admin/operators", auth=_AUTH).status_code == 200


def test_memorystore_update_lead_unit(monkeypatch):
    from command_post.app import MemoryStore
    s = MemoryStore()
    s.create_lead("a", leads.hash_password("pw-a"))
    s.create_lead("b", leads.hash_password("pw-b"))
    assert s.update_lead("missing", new_password_hash=leads.hash_password("x")) is False
    assert s.update_lead("a") is False  # nothing to change (twins PgStore empty-SET -> False)
    assert s.update_lead("a", new_username="a") is False  # same-name, no password = no change
    assert s.update_lead("a", new_username="b") is False  # collision
    assert s.update_lead("a", new_username="c") is True
    assert s.find_lead("a") is None and s.find_lead("c") is not None
    assert s.update_lead("c", new_password_hash=leads.hash_password("new")) is True
    assert leads.verify_password("new", s.find_lead("c")["password_hash"])
