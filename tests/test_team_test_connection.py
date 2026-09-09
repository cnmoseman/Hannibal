"""test_connection now exercises the CP's TRUST of this operator's cert via GET /v1/whoami (not a
bare /healthz probe), so a CA-signed-but-untrusted / unenrolled cert FAILS — the point of the fix.
Covers the sync driver (ok / rejected / bad-config) and the route that surfaces the result.
"""
from __future__ import annotations

import pytest

from src.config import CommandPostConfig
from src.team_server import sync
from src.team_server.client import PushError


def _cfg(**kw):
    base = {"base_url": "https://cp:8443", "operator_id": "bob", "client_cert": "/c.crt",
            "client_key": "/c.key", "ca_cert": "/ca.crt", "verify_tls": True}
    base.update(kw)
    return CommandPostConfig(**base)


class _FakeClient:
    def __init__(self, ident=None, exc=None):
        self._ident = ident
        self._exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def whoami(self):
        if self._exc:
            raise self._exc
        return self._ident


# ── sync.test_connection ────────────────────────────────────────────────────────

def test_test_connection_ok(monkeypatch):
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(
        ident={"operator_id": "bob", "fingerprint": "AB:CD", "enrollments": ["e1", "e2"]}))
    res = sync.test_connection(_cfg())
    assert res["status"] == "ok"
    assert res["operator_id"] == "bob"
    assert res["enrollments"] == ["e1", "e2"]


def test_test_connection_untrusted_cert(monkeypatch):
    # A CA-signed-but-untrusted cert 403s at whoami -> status error carrying the friendly detail.
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(
        exc=PushError("Command Post rejected the client cert (403): it is not trusted")))
    res = sync.test_connection(_cfg())
    assert res["status"] == "error" and "not trusted" in res["detail"]


def test_test_connection_not_enrolled(monkeypatch):
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(
        exc=PushError("Command Post rejected the push (403): bob not enrolled.")))
    res = sync.test_connection(_cfg())
    assert res["status"] == "error" and "not enrolled" in res["detail"]


def test_test_connection_bad_config_does_not_raise():
    res = sync.test_connection(_cfg(operator_id=""))
    assert res["status"] == "error" and "operator id" in res["detail"]


# ── route: POST /api/team-server/test surfaces the result ───────────────────────

def _client():
    from fastapi.testclient import TestClient
    from src.main import create_app
    return TestClient(create_app(), client=("127.0.0.1", 5))


def test_route_test_surfaces_identity(monkeypatch):
    import src.api.routes.team_server as ts_routes
    monkeypatch.setattr(ts_routes.sync, "test_connection",
                        lambda cp: {"status": "ok", "operator_id": "bob", "enrollments": ["e1"]})
    body = _client().post("/api/team-server/test").json()
    assert body["reachable"] is True
    assert body["operator_id"] == "bob" and body["enrollments"] == ["e1"]


def test_route_test_surfaces_error(monkeypatch):
    import src.api.routes.team_server as ts_routes
    monkeypatch.setattr(ts_routes.sync, "test_connection",
                        lambda cp: {"status": "error", "detail": "untrusted client certificate"})
    body = _client().post("/api/team-server/test").json()
    assert body["reachable"] is False and "untrusted" in body["error"]
