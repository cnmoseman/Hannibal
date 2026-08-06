"""Subdomain-takeover detection — is a host's CNAME pointing at an unclaimed
third-party service (GitHub Pages, S3, Heroku, …) that an attacker could register?

Two layers, mirroring the ``subdomain_cat`` pattern:
  - ``match_takeover(cname, body, status)`` is pure and unit-tested: given the CNAME
    target, the HTTP body, and the status, it decides confirmed / potential / safe.
  - ``check(host, …)`` takes injected ``resolve_cname`` + ``fetch`` fns so tests skip
    the network; it resolves the CNAME, fetches the page, and returns a Verdict.

A ``confirmed`` finding is the single biggest Exposure signal for the attack-surface
scorer (``src/scoring/asset_score.py``): ``signal_for()`` maps verdicts onto the
scorer's ``confirmed_takeover`` / ``potential_takeover`` keys.

CLI: ``hannibal-takeover [hosts_file]`` (or pipe ``subfinder -d t.com | hannibal-takeover``).
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from src.osint import http_client


@dataclass(frozen=True)
class Fingerprint:
    """One takeover-prone service.

    - ``cnames``: substrings that identify the CNAME target as this service.
    - ``fingerprints``: body substrings that prove the target is unclaimed (→ confirmed).
    - ``nxdomain``: service whose takeover shows up as a dangling CNAME (dead target)
      rather than a body string; without a body fingerprint the best we assert is
      ``potential`` (kept conservative to avoid false positives).
    """
    service: str
    cnames: tuple[str, ...]
    fingerprints: tuple[str, ...] = ()
    nxdomain: bool = False


# Core service set (extensible). Fingerprints are the public "unclaimed" pages.
FINGERPRINTS: tuple[Fingerprint, ...] = (
    Fingerprint("github-pages", ("github.io",),
                ("There isn't a GitHub Pages site here",
                 "For root URLs (like http://example.com/) you must provide an index.html file")),
    Fingerprint("aws-s3", ("s3.amazonaws.com", "s3-website", "amazonaws.com"),
                ("NoSuchBucket", "The specified bucket does not exist")),
    Fingerprint("heroku", ("herokuapp.com", "herokudns.com", "herokussl.com"),
                ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    Fingerprint("netlify", ("netlify.app", "netlify.com"),
                ("Not Found - Request ID",), nxdomain=True),
    Fingerprint("shopify", ("myshopify.com",),
                ("Sorry, this shop is currently unavailable", "Only one step left!")),
    Fingerprint("fastly", ("fastly.net",),
                ("Fastly error: unknown domain",)),
    Fingerprint("zendesk", ("zendesk.com",),
                ("Help Center Closed",)),
    Fingerprint("bitbucket", ("bitbucket.io",),
                ("Repository not found",)),
    Fingerprint("gitlab-pages", ("gitlab.io",),
                ("The page you're looking for could not be found",)),
    Fingerprint("surge", ("surge.sh",),
                ("project not found",)),
    Fingerprint("tumblr", ("domains.tumblr.com", "tumblr.com"),
                ("Whatever you were looking for doesn't currently exist at this address",)),
    Fingerprint("wordpress", ("wordpress.com",),
                ("Do you want to register",)),
    Fingerprint("ghost", ("ghost.io",),
                ("The thing you were looking for is no longer here",)),
    Fingerprint("azure", ("azurewebsites.net", "cloudapp.net", "trafficmanager.net",
                          "blob.core.windows.net", "azureedge.net", "azure-api.net"),
                (), nxdomain=True),
)

_MISSING = {None, 0}  # "no response" statuses


@dataclass(frozen=True)
class Match:
    """Result of the pure classifier."""
    service: Optional[str]
    confidence: Optional[str]  # "confirmed" | "potential" | None (safe / no match)
    detail: str = ""


@dataclass(frozen=True)
class Verdict:
    """Per-host result from :func:`check`."""
    host: str
    cname: Optional[str]
    service: Optional[str]
    confidence: Optional[str]  # "confirmed" | "potential" | None
    detail: str = ""


# resolve_cname(host) -> cname target or None ; fetch(url) -> (status, body)
ResolveCname = Callable[[str], Awaitable[Optional[str]]]
Fetch = Callable[[str], Awaitable[tuple[Optional[int], str]]]


def match_service(cname: Optional[str]) -> Optional[Fingerprint]:
    """Return the takeover-prone service a CNAME target belongs to, if any."""
    c = (cname or "").strip().lower().rstrip(".")
    if not c:
        return None
    for fp in FINGERPRINTS:
        if any(pat in c for pat in fp.cnames):
            return fp
    return None


def match_takeover(cname: Optional[str], body: str, status: Optional[int]) -> Match:
    """Classify a host from its CNAME target + HTTP response.

    - CNAME to a known service + an unclaimed-page fingerprint in the body → confirmed.
    - CNAME to a known service, page missing/unreachable (4xx/5xx/no response) → potential.
    - CNAME to a known service serving a normal page (2xx, no fingerprint) → safe.
    - CNAME to nothing recognizable → no match.
    """
    fp = match_service(cname)
    if fp is None:
        return Match(None, None, "no third-party CNAME")

    body_l = (body or "").lower()
    for f in fp.fingerprints:
        if f.lower() in body_l:
            return Match(fp.service, "confirmed", f"unclaimed-page fingerprint: {f[:48]}")

    if status in _MISSING or (status is not None and status >= 400):
        return Match(fp.service, "potential",
                     f"CNAME to {fp.service}, page missing (status {status})")
    return Match(fp.service, None, f"CNAME to {fp.service} but the target appears claimed")


def signal_for(m: Match) -> Optional[str]:
    """Map a match onto the attack-surface scorer's signal keys."""
    if m.confidence == "confirmed":
        return "confirmed_takeover"
    if m.confidence == "potential":
        return "potential_takeover"
    return None


async def _default_resolve_cname(host: str) -> Optional[str]:
    """Best-effort CNAME lookup via dnspython if available; degrades to None."""
    try:
        import dns.resolver  # type: ignore

        def _q() -> Optional[str]:
            try:
                ans = dns.resolver.resolve(host, "CNAME")
                return str(ans[0].target).rstrip(".") if ans else None
            except Exception:
                return None

        return await asyncio.to_thread(_q)
    except Exception:
        return None


async def _default_fetch(url: str) -> tuple[Optional[int], str]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, r.text[:20000]


async def check(host: str, *, resolve_cname: Optional[ResolveCname] = None,
                fetch: Optional[Fetch] = None) -> Verdict:
    """Resolve *host*'s CNAME and, if it points at a takeover-prone service, fetch the
    page and classify it. Never raises for a single host — failures degrade to a verdict."""
    resolve_cname = resolve_cname or _default_resolve_cname
    fetch = fetch or _default_fetch
    host = (host or "").strip().lower().rstrip(".")

    cname = await resolve_cname(host)
    fp = match_service(cname)
    if fp is None:
        return Verdict(host, cname, None, None,
                       "no CNAME" if not cname else f"CNAME to {cname} (not a known service)")

    try:
        status, body = await fetch(f"https://{host}/")
    except Exception:
        status, body = None, ""

    m = match_takeover(cname, body, status)
    return Verdict(host, cname, m.service, m.confidence, m.detail)


async def scan(hosts: list[str], *, resolve_cname: Optional[ResolveCname] = None,
               fetch: Optional[Fetch] = None, concurrency: int = 20) -> list[Verdict]:
    """Check many hosts concurrently (bounded)."""
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(h: str) -> Verdict:
        async with sem:
            return await check(h, resolve_cname=resolve_cname, fetch=fetch)

    return await asyncio.gather(*(run(h) for h in hosts if h.strip()))


def render(verdicts: list[Verdict]) -> str:
    """Human-readable grouping for the CLI / finding distiller. Safe hosts are omitted."""
    confirmed = [v for v in verdicts if v.confidence == "confirmed"]
    potential = [v for v in verdicts if v.confidence == "potential"]
    if not confirmed and not potential:
        return f"[TAKEOVER] {len(verdicts)} host(s) checked: no takeover risk found"
    out = [f"[TAKEOVER] {len(verdicts)} host(s) checked: "
           f"{len(confirmed)} confirmed, {len(potential)} potential"]
    if confirmed:
        out.append(f"  CONFIRMED ({len(confirmed)}):")
        for v in confirmed:
            out.append(f"    {v.host} → {v.service} ({v.cname}) — {v.detail}")
    if potential:
        out.append(f"  POTENTIAL ({len(potential)}):")
        for v in potential:
            out.append(f"    {v.host} → {v.service} ({v.cname}) — {v.detail}")
    return "\n".join(out)


def _read_hosts(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-takeover",
        description="Detect dangling-CNAME subdomain takeovers against a host list.")
    ap.add_argument("hosts_file", nargs="?", default="-",
                    help="file of newline-separated hosts, or '-' / omitted to read stdin")
    args = ap.parse_args(argv)

    hosts = [h for h in _read_hosts(args.hosts_file) if h.strip()]
    verdicts = asyncio.run(scan(hosts))
    print(render(verdicts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
