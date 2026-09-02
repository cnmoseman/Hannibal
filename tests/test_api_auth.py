"""Contract tests for the local-API auth layer (audit Critical #1, second half).

Two defense layers: L1 Host allowlist (anti-DNS-rebinding, on every path) and L2
token cookie (anti-local-process, on protected paths). conftest.py disables auth for
the rest of the suite; every AUTH-ON test here re-enables it via monkeypatch and pins
a known token, then builds the client with a loopback base_url so Host passes.
"""
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


def _app():
    from src.main import create_app
    return create_app()


def _on(monkeypatch, token="testtoken123"):
    """Turn auth on and pin the token."""
    monkeypatch.setenv("HANNIBAL_API_AUTH", "on")
    monkeypatch.setenv("HANNIBAL_API_TOKEN", token)


def _client():
    # base_url on 127.0.0.1 makes TestClient send a loopback Host header.
    return TestClient(_app(), base_url="http://127.0.0.1:8000")


# ---- L2 token check ---------------------------------------------------------

def test_api_without_cookie_is_401(monkeypatch):
    _on(monkeypatch)
    r = _client().get("/api/tools/health")
    assert r.status_code == 401


def test_api_with_valid_cookie_is_200(monkeypatch):
    _on(monkeypatch)
    c = _client()
    c.cookies.set("hb_auth", "testtoken123")
    r = c.get("/api/tools/health")
    assert r.status_code == 200


def test_fail_closed_no_token_configured_denies(monkeypatch):
    # With NO token anywhere (env unset, no cached file token) the server must deny
    # everything, even with a cookie — fail closed, never fail open.
    monkeypatch.setenv("HANNIBAL_API_AUTH", "on")
    monkeypatch.delenv("HANNIBAL_API_TOKEN", raising=False)
    monkeypatch.setattr("src.api.auth._api_token", None)
    c = _client()
    c.cookies.set("hb_auth", "anything")
    for path in ("/api/tools/health", "/api/engagements"):
        assert c.get(path).status_code == 401


def test_empty_env_token_is_treated_as_unset(monkeypatch):
    # An accidental empty HANNIBAL_API_TOKEN must NOT lock out the API: it falls through
    # to the persisted/cached token instead of being taken as a real (empty) override.
    monkeypatch.setenv("HANNIBAL_API_AUTH", "on")
    monkeypatch.setenv("HANNIBAL_API_TOKEN", "")        # empty override -> ignored
    monkeypatch.setattr("src.api.auth._api_token", "filetok")  # cached file token
    c = _client()
    c.cookies.set("hb_auth", "filetok")
    assert c.get("/api/tools/health").status_code == 200


def test_empty_token_file_self_heals(monkeypatch, tmp_path):
    # A 0-byte / truncated token file (crash mid-write, an operator `touch`) must NOT
    # cache the empty value and fail-close login forever — it regenerates over it.
    import src.api.auth as auth
    f = tmp_path / "api_token"
    f.write_text("")
    monkeypatch.setattr(auth, "TOKEN_FILE", f)
    monkeypatch.delenv("HANNIBAL_API_TOKEN", raising=False)
    monkeypatch.setattr(auth, "_api_token", None)
    tok = auth.ensure_api_token()
    assert tok and len(tok) > 20
    assert f.read_text().strip() == tok  # a fresh token was written over the empty file


def test_is_loopback_host_edge_cases():
    from src.api.auth import is_loopback_host as f
    # False-accept guard: a spoofed ":port.suffix" must not strip down to "localhost".
    assert f("localhost:5173.evil.com") is False
    assert f("127.0.0.1.evil.com") is False
    assert f("localhost.evil.com") is False
    # False-reject guard: a bare IPv6 loopback (no brackets, no port) is loopback.
    assert f("::1") is True
    assert f("[::1]:8000") is True
    assert f("127.0.0.1:8000") is True
    assert f(None) is False and f("") is False


# ---- bootstrap grant --------------------------------------------------------

def test_bootstrap_correct_k_sets_cookie_and_redirects(monkeypatch):
    _on(monkeypatch)
    # follow_redirects off so we can inspect the 302 + Set-Cookie itself.
    r = _client().get("/api/auth/bootstrap", params={"k": "testtoken123"},
                      follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/"
    assert r.headers.get("referrer-policy") == "no-referrer"
    setc = r.headers["set-cookie"].lower()
    assert "hb_auth=" in setc
    assert "httponly" in setc
    assert "samesite=strict" in setc
    assert "path=/" in setc
    assert "max-age=" in setc
    assert "secure" not in setc     # plain http on loopback
    assert "domain=" not in setc    # host-only cookie


def test_bootstrap_wrong_k_is_401_no_cookie(monkeypatch):
    _on(monkeypatch)
    r = _client().get("/api/auth/bootstrap", params={"k": "wrong"},
                      follow_redirects=False)
    assert r.status_code == 401
    assert "set-cookie" not in {k.lower() for k in r.headers}


# ---- L1 Host allowlist ------------------------------------------------------

def test_bootstrap_evil_host_is_400_no_cookie(monkeypatch):
    _on(monkeypatch)
    c = TestClient(_app(), base_url="http://evil.com")
    r = c.get("/api/auth/bootstrap", params={"k": "testtoken123"},
              follow_redirects=False)
    assert r.status_code == 400
    assert "set-cookie" not in {k.lower() for k in r.headers}


def test_normal_get_evil_host_is_400(monkeypatch):
    _on(monkeypatch)
    c = TestClient(_app(), base_url="http://evil.com")
    c.cookies.set("hb_auth", "testtoken123")
    assert c.get("/api/tools/health").status_code == 400


def test_missing_host_is_denied(monkeypatch):
    _on(monkeypatch)
    # Explicitly blank Host header — Host guard fails closed.
    c = _client()
    c.cookies.set("hb_auth", "testtoken123")
    r = c.get("/api/tools/health", headers={"host": ""})
    assert r.status_code == 400


def test_loopback_host_variants_allowed(monkeypatch):
    _on(monkeypatch)
    c = _client()
    c.cookies.set("hb_auth", "testtoken123")
    for host in ("localhost:5173", "[::1]"):
        r = c.get("/api/tools/health", headers={"host": host})
        assert r.status_code == 200, host


# ---- status probe -----------------------------------------------------------

def test_status_without_cookie_is_false(monkeypatch):
    _on(monkeypatch)
    r = _client().get("/api/auth/status")
    assert r.status_code == 200
    assert r.json() == {"authenticated": False}


# ---- tokenless SPA shell (Host-checked only) --------------------------------

def test_spa_shell_reachable_without_cookie_when_auth_on(monkeypatch):
    _on(monkeypatch)
    c = _client()  # no cookie
    # "/" and "/assets/x" are the tokenless shell: 401 would mean the token gate
    # wrongly covered them. They may 200 or 404 (frontend may be unbuilt) but never 401.
    assert c.get("/").status_code != 401
    assert c.get("/assets/app.js").status_code != 401


# ---- WebSocket gate ---------------------------------------------------------

# The TestClient WS handshake sends Host: testserver regardless of base_url, so we
# pass an explicit loopback Host to isolate the token layer from the Host layer.
_WS_HOST = {"host": "127.0.0.1:8000"}


def test_ws_without_cookie_closed_1008(monkeypatch):
    _on(monkeypatch)
    c = _client()  # no cookie
    with pytest.raises(WebSocketDisconnect) as ei:
        with c.websocket_connect("/ws/chat", headers=_WS_HOST):
            pass
    assert ei.value.code == 1008


def test_ws_with_valid_cookie_connects(monkeypatch):
    _on(monkeypatch)
    c = _client()
    c.cookies.set("hb_auth", "testtoken123")
    with c.websocket_connect("/ws/chat", headers=_WS_HOST) as ws:
        assert ws is not None
