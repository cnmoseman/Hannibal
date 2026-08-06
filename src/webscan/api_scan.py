"""API + GraphQL security scanner — reimplemented from leebaird/discover's
dev-api-scanner (MIT) as a native, testable module.

Read-only checks only (Tier 1 / vuln_scan stage):
  - API/Swagger/OpenAPI documentation discovery (curated path list)
  - GraphQL endpoint discovery + introspection-enabled check (read-only introspection POST)
  - CORS misconfiguration (arbitrary-Origin reflection, wildcard, credentials)
  - HTTP method exposure via OPTIONS (flags risky advertised verbs)

No destructive verbs (PUT/DELETE/PATCH bodies) are ever sent — only OPTIONS is used to read
the advertised method set. Invoked by the autopilot as ``hannibal-apiscan <url>``.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import urlsplit

from src.osint import http_client

# Curated documentation / API-root paths to probe (GET).
API_DOC_PATHS: list[str] = [
    "openapi.json", "openapi.yaml", "swagger.json", "swagger/v1/swagger.json",
    "v1/swagger.json", "v2/swagger.json", "api/v1/swagger.json",
    "api/swagger.json", "v2/api-docs", "v3/api-docs", "api-docs", "api-docs.json",
    "swagger-ui.html", "swagger-ui/", "swagger/index.html", "swagger-resources",
    "redoc", "docs", "api/docs", ".well-known/openapi",
    "api", "api/v1", "api/v2", "v1", "v2",
]
# GraphQL endpoint paths to probe (introspection POST).
GRAPHQL_PATHS: list[str] = [
    "graphql", "api/graphql", "v1/graphql", "graphql/console", "graphiql", "query",
]
INTROSPECTION_QUERY = "query{__schema{queryType{name} types{name}}}"
_EVIL_ORIGIN = "https://evil.example.com"
_RISKY_METHODS = ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT")
_DOC_TOKENS = ("openapi", "swagger", '"paths"', "redoc", "graphql")

# request(method, url, headers, json) -> (status, headers_lowercased, text). Injected for tests.
Request = Callable[[str, str, Optional[dict], Any], Awaitable[tuple[int, dict, str]]]


@dataclass
class ApiScanResult:
    base_url: str
    api_docs: list[tuple[str, str]] = field(default_factory=list)   # (url, kind)
    graphql: Optional[tuple[str, bool]] = None                      # (url, introspection_enabled)
    cors_issues: list[tuple[str, str]] = field(default_factory=list)  # (url, reason)
    methods: list[str] = field(default_factory=list)               # risky advertised verbs

    def finding_count(self) -> int:
        n = len(self.api_docs) + len(self.cors_issues) + (1 if self.methods else 0)
        if self.graphql is not None:
            n += 1
        return n

    def summary(self) -> str:
        host = urlsplit(self.base_url).netloc or self.base_url
        if self.finding_count() == 0:
            return f"[API] {host} — no API exposure or issues found"
        lines = [f"[API] {host} — {self.finding_count()} finding(s):"]
        for url, kind in self.api_docs:
            lines.append(f"  doc: {kind} @ {url}")
        if self.graphql is not None:
            url, introspection = self.graphql
            state = "introspection ENABLED" if introspection else "endpoint present (introspection off)"
            lines.append(f"  graphql: {state} @ {url}")
        for url, reason in self.cors_issues:
            lines.append(f"  cors: {reason} @ {url}")
        if self.methods:
            lines.append(f"  methods: risky verbs advertised — {', '.join(self.methods)}")
        return "\n".join(lines)


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def classify_doc_hit(path: str, status: int, content_type: str, body: str) -> Optional[str]:
    """Label a probed path as an API doc, or None. Read-only heuristic."""
    if status != 200:
        return None
    ct = (content_type or "").lower()
    text = (body or "").lower()
    p = path.lower()
    # Swagger/ReDoc UI pages.
    if ("swagger-ui" in p or "redoc" in p or "graphiql" in p) and "html" in ct:
        return "swagger-ui"
    # OpenAPI/Swagger specification documents.
    if "json" in ct or "yaml" in ct or "yml" in ct:
        if any(tok in text for tok in ('"openapi"', '"swagger"', '"paths"', "openapi:", "swagger:")):
            return "openapi-spec"
        if p.endswith((".json", ".yaml", ".yml")) and ("api" in p or "swagger" in p or "openapi" in p):
            return "api-spec"
    return None


def graphql_introspection_enabled(body: str) -> bool:
    """True when a GraphQL introspection response actually returns a schema."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return False
    if not isinstance(data, dict):
        return False
    payload = data.get("data")
    return isinstance(payload, dict) and bool(payload.get("__schema"))


def graphql_endpoint_present(status: int, body: str) -> bool:
    """A GraphQL endpoint exists (even with introspection disabled) if it responds like one."""
    text = (body or "").lower()
    if status in (200, 400) and ("__schema" in text or '"errors"' in text or "graphql" in text):
        return True
    return False


def cors_finding(origin_sent: str, acao: Optional[str], acac: Optional[str]) -> Optional[str]:
    """Classify an Access-Control-Allow-Origin response against the Origin we sent."""
    if not acao:
        return None
    creds = (acac or "").strip().lower() == "true"
    if acao == "*":
        return "permissive wildcard CORS (*) with credentials" if creds else "permissive wildcard CORS (*)"
    if acao == origin_sent:
        return ("reflects arbitrary Origin WITH credentials (high)" if creds
                else "reflects arbitrary Origin (no credentials)")
    return None


def risky_methods(allow_header: str) -> list[str]:
    """Risky verbs advertised in an Allow header, in a stable order."""
    advertised = {m.strip().upper() for m in (allow_header or "").split(",") if m.strip()}
    return [m for m in _RISKY_METHODS if m in advertised]


async def _default_request(method: str, url: str, headers: Optional[dict], json_body: Any):
    async with http_client.async_client(follow_redirects=True, headers=headers) as client:
        r = await client.request(method, url, json=json_body)
        low = {k.lower(): v for k, v in r.headers.items()}
        return r.status_code, low, r.text[:20000]


async def scan(base_url: str, *, request: Optional[Request] = None,
               max_cors_targets: int = 5) -> ApiScanResult:
    """Run the read-only API/GraphQL checks against base_url."""
    req = request or _default_request
    res = ApiScanResult(base_url=base_url)

    # 1. Documentation / API-root discovery.
    for path in API_DOC_PATHS:
        url = _join(base_url, path)
        try:
            status, headers, text = await req("GET", url, None, None)
        except Exception:
            continue
        kind = classify_doc_hit(path, status, headers.get("content-type", ""), text)
        if kind:
            res.api_docs.append((url, kind))
        await http_client.jitter(0.03, 0.12)

    # 2. GraphQL introspection.
    for path in GRAPHQL_PATHS:
        url = _join(base_url, path)
        try:
            status, headers, text = await req(
                "POST", url, {"Content-Type": "application/json"},
                {"query": INTROSPECTION_QUERY})
        except Exception:
            continue
        if graphql_introspection_enabled(text):
            res.graphql = (url, True)
            break
        if res.graphql is None and graphql_endpoint_present(status, text):
            res.graphql = (url, False)  # keep looking for an introspection-enabled one

    # 3. CORS — test arbitrary-Origin reflection on discovered docs (or the base URL).
    targets = [u for u, _ in res.api_docs] or [base_url]
    for url in targets[:max_cors_targets]:
        try:
            _, headers, _ = await req("GET", url, {"Origin": _EVIL_ORIGIN}, None)
        except Exception:
            continue
        reason = cors_finding(_EVIL_ORIGIN,
                              headers.get("access-control-allow-origin"),
                              headers.get("access-control-allow-credentials"))
        if reason:
            res.cors_issues.append((url, reason))

    # 4. Advertised HTTP methods (OPTIONS only — never sends a destructive verb).
    try:
        _, headers, _ = await req("OPTIONS", base_url, None, None)
        res.methods = risky_methods(headers.get("allow", ""))
    except Exception:
        pass

    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-apiscan",
        description="Discover API docs/GraphQL and check CORS + advertised methods (read-only).")
    ap.add_argument("url", help="target base URL or host (http:// assumed if no scheme)")
    args = ap.parse_args(argv)
    url = args.url if "://" in args.url else "http://" + args.url
    try:
        res = asyncio.run(scan(url))
    except Exception as exc:  # noqa: BLE001 — CLI should fail soft
        print(f"[API] error scanning {url}: {exc}", file=sys.stderr)
        return 1
    print(res.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
