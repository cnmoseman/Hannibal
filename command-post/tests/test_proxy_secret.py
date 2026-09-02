"""The nginx->app shared secret (X-CP-Proxy-Auth) that binds trust of forwarded
client-cert identity headers to the mTLS path.

Without it, anyone who can reach the app's plain-HTTP :8000 door directly can forge
X-SSL-Client-* headers and impersonate any operator using only a PUBLIC cert. With a
secret configured, cert-identity headers are honoured ONLY on requests that also carry
the matching X-CP-Proxy-Auth (which only nginx injects, on the verified mTLS path).
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

# The identity headers an attacker would forge on the direct :8000 door.
_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_SECRET = "n0t-a-guessable-proxy-secret"


def _client(monkeypatch, *, secret: str | None) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    if secret is None:
        monkeypatch.delenv("COMMAND_POST_PROXY_SECRET", raising=False)
    else:
        monkeypatch.setenv("COMMAND_POST_PROXY_SECRET", secret)
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_forged_headers_without_proxy_secret_are_rejected(monkeypatch):
    # Attacker hits the app directly with a trusted fingerprint + a spoofed operator DN
    # but cannot supply the proxy secret -> no identity -> 403, no impersonation.
    c = _client(monkeypatch, secret=_SECRET)
    r = c.get("/v1/assignments", headers=_ALICE)
    assert r.status_code == 403


def test_wrong_proxy_secret_is_rejected(monkeypatch):
    c = _client(monkeypatch, secret=_SECRET)
    r = c.get("/v1/assignments", headers={**_ALICE, "x-cp-proxy-auth": "wrong"})
    assert r.status_code == 403


def test_correct_proxy_secret_admits_the_operator(monkeypatch):
    # nginx's real header value -> identity is trusted, the operator is served.
    c = _client(monkeypatch, secret=_SECRET)
    r = c.get("/v1/assignments", headers={**_ALICE, "x-cp-proxy-auth": _SECRET})
    assert r.status_code == 200
    assert r.json() == {"assignments": []}


def test_push_is_gated_by_the_proxy_secret(monkeypatch):
    c = _client(monkeypatch, secret=_SECRET)
    body = {"engagement_id": "eng-1", "findings": []}
    assert c.post("/v1/push", json=body, headers=_ALICE).status_code == 403
    ok = c.post("/v1/push", json=body, headers={**_ALICE, "x-cp-proxy-auth": _SECRET})
    assert ok.status_code == 200


def test_no_secret_configured_preserves_legacy_behavior(monkeypatch):
    # Tests / no-proxy dev: with no secret set, forwarded headers work as before, so
    # the whole existing suite (which never sets the secret) is unaffected.
    c = _client(monkeypatch, secret=None)
    assert c.get("/v1/assignments", headers=_ALICE).status_code == 200


def test_production_refuses_to_boot_on_default_secrets(monkeypatch):
    monkeypatch.setenv("COMMAND_POST_ENV", "production")
    monkeypatch.setenv("COMMAND_POST_PROXY_SECRET", "changeit-proxy-dev-only")  # default
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "changeit-lead-dev-only")      # default
    with pytest.raises(RuntimeError) as e:
        importlib.import_module("command_post.app").create_app()
    assert "production" in str(e.value) and "COMMAND_POST_PROXY_SECRET" in str(e.value)


def test_production_boots_when_all_secrets_are_set(monkeypatch):
    monkeypatch.setenv("COMMAND_POST_ENV", "production")
    monkeypatch.setenv("COMMAND_POST_PROXY_SECRET", "a-real-random-proxy-secret")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "a-real-lead-password")
    monkeypatch.setenv("COMMAND_POST_SIGNER_TOKEN", "a-real-signer-token")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "a-real-viewer-password")
    monkeypatch.setenv("POSTGRES_PASSWORD", "a-real-postgres-password")
    monkeypatch.setenv("STEPCA_INIT_PASSWORD", "a-real-stepca-password")
    # Should not raise.
    app = importlib.import_module("command_post.app").create_app()
    assert app is not None
