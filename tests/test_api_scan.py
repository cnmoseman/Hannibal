"""API + GraphQL scanner (Discover dev-api-scanner, reimplemented native).

Pure helpers are unit-tested; orchestration uses an injected request fn (no network).
All checks are read-only (GET / introspection POST / OPTIONS) — Tier 1.
"""
from __future__ import annotations

from src.webscan import api_scan as A


# ---- API doc classification ---------------------------------------------------
def test_classify_doc_hit_openapi_json():
    assert A.classify_doc_hit("openapi.json", 200, "application/json",
                              '{"openapi":"3.0.0","paths":{}}') == "openapi-spec"


def test_classify_doc_hit_swagger_ui_html():
    assert A.classify_doc_hit("swagger-ui.html", 200, "text/html",
                              "<html>swagger-ui</html>") == "swagger-ui"


def test_classify_doc_hit_miss_on_404():
    assert A.classify_doc_hit("openapi.json", 404, "application/json", "{}") is None


def test_classify_doc_hit_miss_on_html_login_page():
    # A 200 HTML page that isn't a doc UI shouldn't count.
    assert A.classify_doc_hit("api", 200, "text/html", "<html>login</html>") is None


# ---- GraphQL introspection ----------------------------------------------------
def test_graphql_introspection_enabled_true():
    body = '{"data":{"__schema":{"types":[{"name":"User"}]}}}'
    assert A.graphql_introspection_enabled(body) is True


def test_graphql_introspection_disabled_when_errors():
    assert A.graphql_introspection_enabled('{"errors":[{"message":"introspection disabled"}]}') is False


def test_graphql_introspection_false_on_non_json():
    assert A.graphql_introspection_enabled("<html>not graphql</html>") is False


# ---- CORS ---------------------------------------------------------------------
def test_cors_reflected_origin_with_credentials_is_high():
    f = A.cors_finding("https://evil.example.com", "https://evil.example.com", "true")
    assert f is not None and "credential" in f.lower()


def test_cors_wildcard_is_flagged_low():
    f = A.cors_finding("https://evil.example.com", "*", None)
    assert f is not None and "wildcard" in f.lower()


def test_cors_clean_when_no_acao():
    assert A.cors_finding("https://evil.example.com", None, None) is None


def test_cors_clean_when_origin_not_reflected():
    assert A.cors_finding("https://evil.example.com", "https://trusted.site", None) is None


# ---- HTTP methods -------------------------------------------------------------
def test_risky_methods_picks_dangerous():
    assert A.risky_methods("GET, POST, PUT, DELETE, TRACE") == ["PUT", "DELETE", "TRACE"]


def test_risky_methods_empty_when_safe():
    assert A.risky_methods("GET, POST, HEAD, OPTIONS") == []


# ---- orchestration with injected request --------------------------------------
async def test_scan_finds_everything():
    async def fake_request(method, url, headers, json):
        # CORS probe (GET with an Origin) — the server reflects the arbitrary Origin.
        if method == "GET" and headers and "Origin" in headers:
            origin = headers["Origin"]
            return 200, {"access-control-allow-origin": origin,
                         "access-control-allow-credentials": "true"}, ""
        if method == "GET" and url.endswith("openapi.json"):
            return 200, {"content-type": "application/json"}, '{"openapi":"3.0.0"}'
        if method == "POST" and url.endswith("/graphql"):
            return 200, {"content-type": "application/json"}, '{"data":{"__schema":{"types":[]}}}'
        if method == "OPTIONS":
            return 200, {"allow": "GET, POST, DELETE"}, ""
        return 404, {}, ""

    res = await A.scan("http://target.local", request=fake_request)
    assert any(kind == "openapi-spec" for _, kind in res.api_docs)
    assert res.graphql is not None and res.graphql[1] is True  # introspection enabled
    assert res.cors_issues  # reflected-origin issue recorded
    assert "DELETE" in res.methods
    assert "finding" in res.summary().lower()


async def test_scan_clean_target_reports_nothing():
    async def fake_request(method, url, headers, json):
        return 404, {}, ""

    res = await A.scan("http://target.local", request=fake_request)
    assert res.api_docs == [] and res.graphql is None
    assert res.cors_issues == [] and res.methods == []
    assert "no api" in res.summary().lower()
