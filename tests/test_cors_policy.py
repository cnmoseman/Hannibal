"""Audit H1: the API must NOT use a wildcard, credentialed CORS policy. The bundled
frontend is same-origin (relative /api), so CORS only needs to cover loopback origins
— never "*", which with credentials reflects every origin and lets any visited page
drive this unauthenticated API cross-origin."""
from starlette.middleware.cors import CORSMiddleware

from src.main import create_app


def _cors_options(app) -> dict:
    for mw in app.user_middleware:
        if mw.cls is CORSMiddleware:
            return mw.kwargs
    raise AssertionError("CORSMiddleware is not installed")


def test_cors_is_not_wildcard_and_not_credentialed():
    opts = _cors_options(create_app())
    origins = opts.get("allow_origins", [])
    assert "*" not in origins, "wildcard origin reflects every site — H1"
    # Credentialed wildcard is the dangerous combination; with a real allowlist we
    # do not need credentials at all.
    assert opts.get("allow_credentials") is False
    # Default policy still admits the app's own loopback origins so same-machine
    # cross-port (e.g. a dev server) keeps working.
    assert any("127.0.0.1" in o or "localhost" in o for o in origins)


def test_evil_origin_is_not_reflected():
    """A cross-origin preflight from an untrusted site is not granted."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    opts = _cors_options(create_app())
    app = FastAPI()
    app.add_middleware(CORSMiddleware, **opts)

    @app.get("/api/ping")
    def _ping():
        return {"ok": True}

    client = TestClient(app)
    r = client.get("/api/ping", headers={"Origin": "http://evil.example"})
    # Starlette only echoes access-control-allow-origin for an allowed origin;
    # an untrusted origin must not be reflected.
    assert r.headers.get("access-control-allow-origin") != "http://evil.example"
