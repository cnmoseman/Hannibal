"""Security-header posture — does a host set the HTTP response headers that defend
browsers against downgrade, clickjacking, MIME-sniffing, and injection?

``analyze_headers`` is pure and unit-tested; ``assess()`` takes an injected ``fetch``
fn so tests skip the network.

Feeds the attack-surface scorer's Hygiene bucket (``src/scoring/asset_score.py``):
``missing_sec_headers`` (+12) fires when 2+ of the four core headers are absent.

CLI: ``hannibal-secheaders [urls_file]``.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from src.osint import http_client

# The four headers whose absence is most consequential (header, short label).
CORE_HEADERS: tuple[tuple[str, str], ...] = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
)

Fetch = Callable[[str], Awaitable[tuple[Optional[int], dict]]]


@dataclass(frozen=True)
class HeaderPosture:
    url: str
    grade: str                 # A–F (or "-" when unreachable)
    missing: tuple[str, ...]   # human labels of absent core headers
    signals: frozenset[str]


def analyze_headers(headers: dict) -> HeaderPosture:
    """Grade a response's security headers (pure)."""
    have = {str(k).lower() for k in (headers or {})}
    missing = tuple(label for h, label in CORE_HEADERS if h not in have)
    present = len(CORE_HEADERS) - len(missing)
    grade = {4: "A", 3: "B", 2: "C", 1: "D"}.get(present, "F")
    # Only flag the scorer signal when materially under-protected (2+ core absent).
    signals = frozenset({"missing_sec_headers"}) if len(missing) >= 2 else frozenset()
    return HeaderPosture(url="", grade=grade, missing=missing, signals=signals)


async def _default_fetch(url: str) -> tuple[Optional[int], dict]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}


async def assess(url: str, *, fetch: Optional[Fetch] = None) -> HeaderPosture:
    """Fetch *url* and grade its security headers. Unreachable → no signal, grade '-'."""
    fetch = fetch or _default_fetch
    try:
        _status, headers = await fetch(url)
    except Exception:
        return HeaderPosture(url=url, grade="-", missing=(), signals=frozenset())
    report = analyze_headers(headers)
    return HeaderPosture(url=url, grade=report.grade, missing=report.missing,
                         signals=report.signals)


async def scan(urls: list[str], *, fetch: Optional[Fetch] = None,
               concurrency: int = 20) -> list[HeaderPosture]:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(u: str) -> HeaderPosture:
        async with sem:
            return await assess(u, fetch=fetch)

    return await asyncio.gather(*(run(u) for u in urls if u.strip()))


def render(p: HeaderPosture) -> str:
    out = [f"[SECHEADERS] {p.url or '(url)'} — grade {p.grade}"]
    if p.missing:
        out.append("  Missing: " + ", ".join(p.missing))
    else:
        out.append("  All core security headers present")
    return "\n".join(out)


def _read_urls(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-secheaders",
        description="Grade HTTP security headers (HSTS/CSP/X-Frame-Options/X-Content-Type-Options).")
    ap.add_argument("urls_file", nargs="?", default="-",
                    help="file of newline-separated URLs, or '-' / omitted to read stdin")
    args = ap.parse_args(argv)
    urls = [u for u in _read_urls(args.urls_file) if u.strip()]
    for p in asyncio.run(scan(urls)):
        print(render(p))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
