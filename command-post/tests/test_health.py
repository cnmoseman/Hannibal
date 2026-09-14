"""Lead-only, read-only /v1/health operational rollup.

Mirrors tests/test_admin_operators.py: a TestClient(create_app()) with the named
lead account set + a fake signer injected. Asserts the auth gate, the response
shape (status/generated_at/checks/runbook), and - via inspect.getsource - that the
handler introduces no shell-out / container-socket call.
"""

from __future__ import annotations

import base64
import importlib
import inspect

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from command_post.signer_client import SignedCert  # noqa: E402

_FAKE_CERT = ("-----BEGIN CERTIFICATE-----\n"
              + base64.b64encode(b"carol-leaf-der").decode() + "\n"
              + "-----END CERTIFICATE-----\n")
_FAKE_CA = ("-----BEGIN CERTIFICATE-----\n"
            + base64.b64encode(b"ca").decode() + "\n-----END CERTIFICATE-----\n")

_LEAD = ("alice-lead", "lead-pw")


class _FakeSigner:
    def sign(self, csr_pem: str, operator_id: str) -> SignedCert:
        return SignedCert(cert_pem=_FAKE_CERT, ca_pem=_FAKE_CA)


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "alice-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    c.app.state.signer = _FakeSigner()
    return c


def test_health_requires_lead_auth(monkeypatch):
    c = _client(monkeypatch)
    # No creds -> 401 (never a public liveness leak like /healthz).
    assert c.get("/v1/health").status_code == 401
    # Wrong password -> 401.
    assert c.get("/v1/health", auth=("alice-lead", "wrong")).status_code == 401
    # The shared viewer cred is NOT a lead.
    assert c.get("/v1/health", auth=("admin", "changeme")).status_code == 401


def test_health_shape_and_rollup(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/health", auth=_LEAD)
    assert r.status_code == 200, r.text
    body = r.json()

    # Top-level contract keys.
    for key in ("status", "generated_at", "checks", "runbook"):
        assert key in body, key

    assert body["status"] in ("healthy", "degraded", "unhealthy")

    checks = body["checks"]
    assert isinstance(checks, list) and checks, "checks must be a non-empty list"
    for c_ in checks:
        assert "key" in c_ and "status" in c_
        assert c_["status"] in ("ok", "warn", "bad", "off", "unknown")

    # The fixed check ordering / identity.
    assert [c_["key"] for c_ in checks] == [
        "database", "config", "encryption", "audit_chain",
        "mirror", "notifier", "ca_bundle",
    ]

    # runbook self-heal one-liner.
    assert "make doctor" in body["runbook"]["command"]
    assert "make doctor-check" in body["runbook"]["diagnose_command"]


def test_health_encryption_dek_missing_is_unhealthy(monkeypatch):
    # Regression: at-rest encryption ENABLED but the DEK not loaded means stored blobs
    # cannot be decrypted - a critical data-availability failure that must roll up to
    # "unhealthy", not a soft "degraded". The rollup is driven by each check's own
    # `critical` flag, so this also guards that the encryption check declares itself
    # critical rather than relying on a separate allowlist of key names.
    import types

    c = _client(monkeypatch)  # built with encryption OFF, so the store's DEK is None
    assert getattr(c.app.state.store, "_dek", None) is None
    # Flip only what the request-time rollup sees; patching before build would make
    # dek_client.load() fail closed at construction.
    from command_post import config as cp_config
    monkeypatch.setattr(cp_config, "blob_encryption_config",
                        lambda: types.SimpleNamespace(enabled=True))

    body = c.get("/v1/health", auth=_LEAD).json()
    enc = next(x for x in body["checks"] if x["key"] == "encryption")
    assert enc["status"] == "bad"
    assert enc.get("critical") is True
    assert body["status"] == "unhealthy"


def test_health_never_leaks_secret_values(monkeypatch):
    c = _client(monkeypatch)
    body = c.get("/v1/health", auth=_LEAD).json()
    cfg = next(x for x in body["checks"] if x["key"] == "config")
    # config problems are reported by env-var NAME only, never a secret value.
    for p in cfg.get("problems", []):
        assert "lead-pw" not in p


def test_health_handler_has_no_shellout(monkeypatch):
    # Static guard: the installed handler must not shell out or touch a container
    # socket. Inspect the real source of the route function.
    app_mod = importlib.import_module("command_post.app")
    app = app_mod.create_app()
    route = next(r for r in app.router.routes
                 if getattr(r, "path", None) == "/v1/health")
    src = inspect.getsource(route.endpoint).lower()
    for token in ("subprocess", "docker", "os.system", "os.popen"):
        assert token not in src, token
