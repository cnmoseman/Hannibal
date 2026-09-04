"""DefectDojo client tests — endpoint/headers, import-vs-reimport toggle, form fields,
and transport/HTTP error translation. Uses httpx.MockTransport so no network is touched."""
from __future__ import annotations

import httpx
import pytest

from src.integrations.defectdojo import DefectDojoClient, DefectDojoError, _friendly


def _client_with(handler, **kw) -> DefectDojoClient:
    """A DefectDojoClient whose underlying httpx.Client is pre-wired to a MockTransport.
    Because _client is already set, _ensure() returns it as-is (no real socket)."""
    dd = DefectDojoClient("https://dojo.test", "SECRET-TOKEN", **kw)
    dd._client = httpx.Client(
        base_url="https://dojo.test", transport=httpx.MockTransport(handler),
        headers={"Authorization": f"Token {dd.api_key}", "User-Agent": "hannibal-client/1"},
    )
    return dd


def test_ensure_sets_token_auth_header():
    dd = DefectDojoClient("https://dojo.test/", "SECRET-TOKEN")
    client = dd._ensure()
    assert client.headers["Authorization"] == "Token SECRET-TOKEN"
    assert dd.base_url == "https://dojo.test"          # trailing slash stripped
    dd.close()


def test_import_scan_hits_import_endpoint_with_form_and_file():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["content"] = request.content
        seen["auth"] = request.headers.get("Authorization")
        return httpx.Response(201, json={"test_id": 42, "engagement_id": 5, "created": 3})

    dd = _client_with(handler)
    out = dd.import_scan("<sarif/>", product_name="Acme", engagement_name="Cannae")
    assert seen["path"] == "/api/v2/import-scan/"
    assert seen["auth"] == "Token SECRET-TOKEN"
    body = seen["content"]
    assert b"Acme" in body and b"Cannae" in body          # form fields present
    assert b"hannibal.sarif" in body and b"<sarif/>" in body  # file part present
    assert b"SARIF" in body and b"auto_create_context" in body
    assert out["test_id"] == 42 and out["engagement_id"] == 5
    assert out["status_code"] == 201 and out["reimport"] is False
    assert out["created"] == 3
    dd.close()


def test_reimport_toggle_hits_reimport_endpoint():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        return httpx.Response(201, json={"test_id": 9})

    dd = _client_with(handler)
    out = dd.import_scan("<sarif/>", product_name="P", engagement_name="E", reimport=True)
    assert seen["path"] == "/api/v2/reimport-scan/"
    assert out["reimport"] is True
    dd.close()


def test_import_scan_encodes_flags():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["content"] = request.content
        return httpx.Response(201, json={})

    dd = _client_with(handler)
    dd.import_scan("<sarif/>", product_name="P", engagement_name="E",
                   active=False, verified=True, close_old_findings=True,
                   minimum_severity="High")
    body = seen["content"]
    assert b"High" in body
    # booleans encoded as the lowercase strings DefectDojo expects
    assert b"true" in body and b"false" in body
    dd.close()


def test_import_scan_translates_http_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "Invalid token."})

    dd = _client_with(handler)
    with pytest.raises(DefectDojoError) as ei:
        dd.import_scan("<sarif/>", product_name="P", engagement_name="E")
    msg = str(ei.value)
    assert "401" in msg and "Invalid token" in msg
    dd.close()


def test_import_scan_translates_connect_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    dd = _client_with(handler)
    with pytest.raises(DefectDojoError) as ei:
        dd.import_scan("<sarif/>", product_name="P", engagement_name="E")
    assert "Could not connect" in str(ei.value)
    dd.close()


def test_import_scan_surfaces_drf_field_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"scan_type": ["Unsupported scan type."]})

    dd = _client_with(handler)
    with pytest.raises(DefectDojoError) as ei:
        dd.import_scan("<sarif/>", product_name="P", engagement_name="E")
    assert "Unsupported scan type" in str(ei.value)
    dd.close()


def test_test_connection_ok():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/product_types/"
        return httpx.Response(200, json={"count": 1, "results": []})

    dd = _client_with(handler)
    out = dd.test_connection()
    assert out == {"ok": True, "status_code": 200}
    dd.close()


def test_test_connection_translates_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Forbidden"})

    dd = _client_with(handler)
    with pytest.raises(DefectDojoError):
        dd.test_connection()
    dd.close()


def test_friendly_timeout_and_generic():
    assert "timeout" in _friendly(httpx.TimeoutException("t")).lower()
    assert "push failed" in _friendly(RuntimeError("boom")).lower()


def test_context_manager_closes():
    dd = DefectDojoClient("https://dojo.test", "T")
    with dd as c:
        assert c is dd
        c._ensure()
    assert dd._client is None                          # __exit__ closed it
