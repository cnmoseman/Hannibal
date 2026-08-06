"""Server hygiene — two weaknesses read off an HTTP response header set:

  - end-of-life server/framework software disclosed in Server / X-Powered-By, and
  - an HTTPS→HTTP downgrade redirect (a 3xx that sends the browser back to plaintext).

Both classifiers are pure and unit-tested; ``check()`` takes an injected ``fetch`` fn.

Feeds the attack-surface scorer's Hygiene bucket (``src/scoring/asset_score.py``):
``eol_servers`` (+10), ``downgrade_redirect`` (+6).

The EOL table is a point-in-time snapshot (2026-07) and is intentionally conservative
— only software whose version is *unambiguously* out of support is flagged, to keep
false positives near zero. Tune ``MIN_SUPPORTED`` as products age.

CLI: ``hannibal-serverhygiene [urls_file]``.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

from src.osint import http_client

# product token (lowercased) → minimum still-supported (major, minor). Anything below
# is flagged EOL. Products NOT listed are never flagged (avoids rolling-release FPs).
MIN_SUPPORTED: dict[str, tuple[int, int]] = {
    "apache": (2, 4),
    "httpd": (2, 4),
    "php": (8, 1),
    "openssl": (3, 0),
    "microsoft-iis": (10, 0),
    "iis": (10, 0),
    "tomcat": (9, 0),
    "coyote": (9, 0),          # Apache-Coyote (Tomcat connector)
    "jetty": (9, 4),
}

REDIRECT_CODES = (301, 302, 303, 307, 308)
_PRODUCT_RE = re.compile(r"([A-Za-z][A-Za-z0-9_+.-]*)/(\d+)\.(\d+)")

Fetch = Callable[[str], Awaitable[tuple[Optional[int], dict]]]


@dataclass(frozen=True)
class ServerHygiene:
    url: str
    signals: frozenset[str]
    notes: tuple[str, ...]


def detect_eol(server: str, powered_by: str = "") -> Optional[str]:
    """Return a note naming the first end-of-life product found across the Server /
    X-Powered-By values, or None. Scans every ``product/major.minor`` token."""
    for value in (server or "", powered_by or ""):
        for m in _PRODUCT_RE.finditer(value):
            product = m.group(1).lower()
            floor = MIN_SUPPORTED.get(product)
            if floor is None:
                continue
            ver = (int(m.group(2)), int(m.group(3)))
            if ver < floor:
                return f"{m.group(0)} is end-of-life (supported ≥ {floor[0]}.{floor[1]})"
    return None


def detect_downgrade(url: str, status: Optional[int], location: str) -> bool:
    """True if an HTTPS request 3xx-redirects to a plaintext HTTP URL on the same host."""
    if status not in REDIRECT_CODES or not location:
        return False
    origin = urlparse(url if "://" in url else f"https://{url}")
    if origin.scheme != "https":
        return False
    loc = urlparse(location)
    if loc.scheme != "http":
        return False
    return loc.hostname is None or loc.hostname == origin.hostname


def classify_response(*, url: str, status: Optional[int], headers: dict) -> ServerHygiene:
    """Extract EOL + downgrade signals from one HTTP response (pure)."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    signals: set[str] = set()
    notes: list[str] = []

    eol = detect_eol(hdrs.get("server", ""), hdrs.get("x-powered-by", ""))
    if eol:
        signals.add("eol_servers")
        notes.append(eol)

    if detect_downgrade(url, status, hdrs.get("location", "")):
        signals.add("downgrade_redirect")
        notes.append("HTTPS→HTTP downgrade redirect")

    return ServerHygiene(url=url, signals=frozenset(signals), notes=tuple(notes))


async def _default_fetch(url: str) -> tuple[Optional[int], dict]:
    # Don't follow redirects: we need to see the 3xx + Location for downgrade detection.
    async with http_client.async_client(follow_redirects=False) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}


async def check(url: str, *, fetch: Optional[Fetch] = None) -> ServerHygiene:
    """Fetch *url* and classify. A fetch failure yields no signals."""
    fetch = fetch or _default_fetch
    try:
        status, headers = await fetch(url)
    except Exception:
        return ServerHygiene(url=url, signals=frozenset(), notes=())
    return classify_response(url=url, status=status, headers=headers)


async def scan(urls: list[str], *, fetch: Optional[Fetch] = None,
               concurrency: int = 20) -> list[ServerHygiene]:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(u: str) -> ServerHygiene:
        async with sem:
            return await check(u, fetch=fetch)

    return await asyncio.gather(*(run(u) for u in urls if u.strip()))


def render(results: list[ServerHygiene]) -> str:
    hits = [r for r in results if r.signals]
    if not hits:
        return f"[SERVERHYGIENE] {len(results)} URL(s) checked: nothing notable"
    out = [f"[SERVERHYGIENE] {len(results)} URL(s) checked: {len(hits)} with findings"]
    for r in hits:
        out.append(f"    {r.url} — {', '.join(r.notes)}")
    return "\n".join(out)


def _read_urls(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-serverhygiene",
        description="Flag end-of-life server software and HTTPS→HTTP downgrade redirects.")
    ap.add_argument("urls_file", nargs="?", default="-",
                    help="file of newline-separated URLs, or '-' / omitted to read stdin")
    args = ap.parse_args(argv)
    urls = [u for u in _read_urls(args.urls_file) if u.strip()]
    print(render(asyncio.run(scan(urls))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
