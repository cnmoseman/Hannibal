"""Web response signals — cheap, high-signal weaknesses read straight off an HTTP
response: directory listings, debug/error pages, software version disclosure, and
error-status exposure.

``classify_response`` is pure and unit-tested over an already-fetched response;
``check()`` takes an injected ``fetch`` fn so tests skip the network.

Feeds the attack-surface scorer (``src/scoring/asset_score.py``):
  - dir_listing        directory autoindex enabled (Exposure, +10)
  - debug_pages        debug / stack-trace / phpinfo pages exposed (Hygiene, +8)
  - version_disclosure server/framework version leaked in a header or body (Hygiene, +5)
  - http_403           403-gated content present (Exposure, +4)
  - http_5xx           5xx server errors (Exposure, +4)

CLI: ``hannibal-exposure [urls_file]``.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from src.osint import http_client

# Directory autoindex markers (Apache / nginx / IIS).
_DIR_LISTING = (
    re.compile(r"<title>\s*index of /", re.I),
    re.compile(r"<h1>\s*index of /", re.I),
    re.compile(r"\[to parent directory\]", re.I),   # IIS
)
# Debug / stack-trace / info pages.
_DEBUG_MARKERS = (
    "whoops, looks like something went wrong",       # Laravel
    "werkzeug debugger",                             # Flask
    "traceback (most recent call last)",             # Python
    "django version",                                # Django debug 500
    "<title>phpinfo()",                              # phpinfo
    "phpinfo()",
    "exception stack trace",
    "org.apache.catalina",                           # Tomcat stack trace
    "system.web.httpexception",                      # ASP.NET
)
# A version number attached to a product token in a header value.
_VERSION_RE = re.compile(r"[a-z][a-z0-9_+.-]*/\d+\.\d+", re.I)  # e.g. Apache/2.4, PHP/7.4
_PHP_VERSION_RE = re.compile(r"php version \d+\.\d+", re.I)

Fetch = Callable[[str], Awaitable[tuple[Optional[int], dict, str]]]


@dataclass(frozen=True)
class ResponseSignals:
    url: str
    status: Optional[int]
    signals: frozenset[str]
    notes: tuple[str, ...]


def classify_response(*, url: str, status: Optional[int], headers: dict,
                      body: str) -> ResponseSignals:
    """Extract scorer signals from a single HTTP response (pure)."""
    body = body or ""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    signals: set[str] = set()
    notes: list[str] = []

    if any(rx.search(body) for rx in _DIR_LISTING):
        signals.add("dir_listing")
        notes.append("directory autoindex enabled")

    body_l = body.lower()
    if any(m in body_l for m in _DEBUG_MARKERS):
        signals.add("debug_pages")
        notes.append("debug / stack-trace page exposed")

    server = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    if _VERSION_RE.search(server) or _VERSION_RE.search(powered) or _PHP_VERSION_RE.search(body_l):
        signals.add("version_disclosure")
        leak = server or powered or "phpinfo"
        notes.append(f"version disclosed: {leak[:60]}")

    if status == 403:
        signals.add("http_403")
    elif status is not None and 500 <= status < 600:
        signals.add("http_5xx")

    return ResponseSignals(url=url, status=status, signals=frozenset(signals),
                           notes=tuple(notes))


async def _default_fetch(url: str) -> tuple[Optional[int], dict, str]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text[:40000]


async def check(url: str, *, fetch: Optional[Fetch] = None) -> ResponseSignals:
    """Fetch *url* and classify the response. A fetch failure yields no signals."""
    fetch = fetch or _default_fetch
    try:
        status, headers, body = await fetch(url)
    except Exception:
        return ResponseSignals(url=url, status=None, signals=frozenset(), notes=())
    return classify_response(url=url, status=status, headers=headers, body=body)


async def scan(urls: list[str], *, fetch: Optional[Fetch] = None,
               concurrency: int = 20) -> list[ResponseSignals]:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(u: str) -> ResponseSignals:
        async with sem:
            return await check(u, fetch=fetch)

    return await asyncio.gather(*(run(u) for u in urls if u.strip()))


def render(results: list[ResponseSignals]) -> str:
    hits = [r for r in results if r.signals]
    if not hits:
        return f"[WEBSIGNALS] {len(results)} URL(s) checked: nothing notable"
    out = [f"[WEBSIGNALS] {len(results)} URL(s) checked: {len(hits)} with findings"]
    for r in hits:
        detail = ", ".join(r.notes) if r.notes else ", ".join(sorted(r.signals))
        out.append(f"    {r.url} — {detail}")
    return "\n".join(out)


def _read_urls(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-exposure",
        description="Read directory-listing / debug-page / version-disclosure signals off URLs.")
    ap.add_argument("urls_file", nargs="?", default="-",
                    help="file of newline-separated URLs, or '-' / omitted to read stdin")
    args = ap.parse_args(argv)
    urls = [u for u in _read_urls(args.urls_file) if u.strip()]
    print(render(asyncio.run(scan(urls))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
