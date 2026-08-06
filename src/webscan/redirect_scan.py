"""Open-redirect scanner — reimplemented from leebaird/discover's openredirect-scanner.py
(MIT) as a native, testable module.

Tests redirect-prone query parameters with a set of bypass payloads pointing at a fixed
external canary host, then confirms the app actually sends the browser off-site via a 3xx
`Location` header (or a client-side meta-refresh / JS redirect in the body). Read-only:
only GET requests with crafted query strings are sent — nothing destructive.

Invoked by the autopilot as ``hannibal-redirectscan <url>``.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from src.osint import http_client

# Fixed off-site host the payloads aim at. Reserved (RFC 2606), so a redirect to it is an
# unambiguous open-redirect signal and never reaches a real third party.
CANARY = "evil.example.com"
REDIRECT_CODES = (301, 302, 303, 307, 308)

# Most-abused redirect parameter names (curated subset of Discover's list).
COMMON_PARAMS: list[str] = [
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "url", "next", "next_url",
    "return", "returnurl", "return_url", "returnto", "dest", "destination", "continue",
    "goto", "redir", "target", "callback", "callback_url", "r", "u", "link", "out", "to",
]

# Bypass payloads; "{c}" is the canary host. Pre-encoded variants are intentionally raw.
_PAYLOAD_TEMPLATES: list[str] = [
    "https://{c}", "http://{c}", "//{c}", "/\\{c}", "\\\\{c}", "https:/{c}", "https:\\{c}",
    "https://legit.test@{c}", "//{c}/%2e%2e", "%2F%2F{c}", "https://{c}%2F",
    "////{c}", "https://{c}/", "https://{c}#@legit.test",
]


def payloads(canary: str = CANARY) -> list[str]:
    return [t.replace("{c}", canary) for t in _PAYLOAD_TEMPLATES]


Request = Callable[[str], Awaitable[tuple[int, dict, str]]]  # url -> (status, headers_lower, body)


@dataclass
class RedirectScanResult:
    base_url: str
    hits: list[tuple[str, str, str]] = field(default_factory=list)  # (param, payload, evidence)

    def finding_count(self) -> int:
        return len(self.hits)

    def summary(self) -> str:
        host = urlsplit(self.base_url).netloc or self.base_url
        if not self.hits:
            return f"[REDIRECT] {host} — no open redirect found"
        lines = [f"[REDIRECT] {host} — {len(self.hits)} open-redirect finding(s):"]
        for param, payload, evidence in self.hits:
            lines.append(f"  param '{param}' via {payload} → {evidence}")
        return "\n".join(lines)


def location_is_offsite(location: str, canary: str = CANARY) -> Optional[str]:
    """Return a reason if a `Location` value sends the browser to the canary host, else None.

    Catches scheme://canary, protocol-relative //canary (incl. backslash variants that
    browsers fold to '/'), single-slash scheme:/canary, and userinfo legit@canary bypasses.
    """
    if not location:
        return None
    norm = location.strip().replace("\\", "/").lower()
    c = canary.lower()
    if (norm.startswith("//" + c)        # //evil  (and /\evil, \\evil after folding)
            or "://" + c in norm          # https://evil
            or ":/" + c in norm           # https:/evil
            or "@" + c in norm):          # legit@evil
        return f"Location → {location[:120]}"
    return None


def body_redirect(body: str, canary: str = CANARY) -> Optional[str]:
    """Detect a client-side redirect to the canary in HTML (meta refresh / JS)."""
    if not body:
        return None
    low = body.lower()
    c = canary.lower()
    if re.search(r"<meta[^>]+http-equiv=['\"]?refresh['\"]?[^>]+" + re.escape(c), low):
        return "meta-refresh redirect"
    if re.search(r"(?:window\.|document\.)?location(?:\.href)?\s*=\s*['\"][^'\"]*" + re.escape(c), low):
        return "JavaScript location redirect"
    return None


def detect(status: int, headers: dict, body: str, canary: str = CANARY) -> Optional[str]:
    """Confirm an open redirect from one probe response. Returns evidence or None."""
    if status in REDIRECT_CODES:
        reason = location_is_offsite(headers.get("location", ""), canary)
        if reason:
            return reason
    return body_redirect(body, canary)


def _build(url: str, param: str, raw_value: str) -> str:
    """Set `param` to a RAW (un-re-encoded) payload, preserving the URL's other params."""
    parts = urlsplit(url)
    keep = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    pairs = [f"{quote(k)}={quote(v)}" for k, v in keep] + [f"{quote(param)}={raw_value}"]
    return urlunsplit(parts._replace(query="&".join(pairs)))


async def _default_request(url: str) -> tuple[int, dict, str]:
    # follow_redirects=False so we can read the raw Location header.
    async with http_client.async_client(follow_redirects=False) as client:
        r = await client.get(url)
        low = {k.lower(): v for k, v in r.headers.items()}
        return r.status_code, low, r.text[:20000]


async def scan(base_url: str, *, request: Optional[Request] = None,
               max_params: int = 25, canary: str = CANARY) -> RedirectScanResult:
    """Probe redirect params on base_url with bypass payloads; confirm off-site redirects."""
    req = request or _default_request
    polite = request is None  # only pace real network requests, not injected (test) ones
    res = RedirectScanResult(base_url=base_url)

    existing = [k for k, _ in parse_qsl(urlsplit(base_url).query, keep_blank_values=True)]
    seen: set[str] = set()
    params: list[str] = []
    for p in existing + COMMON_PARAMS:        # existing query params first (most likely)
        if p not in seen:
            seen.add(p)
            params.append(p)
    params = params[:max_params]

    pls = payloads(canary)
    for param in params:
        for pl in pls:
            try:
                status, headers, body = await req(_build(base_url, param, pl))
            except Exception:
                continue
            evidence = detect(status, headers, body, canary)
            if evidence:
                res.hits.append((param, pl, evidence))
                break  # one confirmation per param is enough
            if polite:
                await http_client.jitter(0.02, 0.08)
    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-redirectscan",
        description="Test a URL's redirect parameters for open-redirect (read-only GET probes).")
    ap.add_argument("url", help="target URL (http:// assumed if no scheme); include a "
                                "?param= if you know the redirect param")
    ap.add_argument("--max-params", type=int, default=25, help="cap parameters tested")
    args = ap.parse_args(argv)
    url = args.url if "://" in args.url else "http://" + args.url
    try:
        res = asyncio.run(scan(url, max_params=args.max_params))
    except Exception as exc:  # noqa: BLE001 — CLI fails soft
        print(f"[REDIRECT] error scanning {url}: {exc}", file=sys.stderr)
        return 1
    print(res.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
