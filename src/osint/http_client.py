"""Shared outbound-HTTP helpers for OSINT checks.

Realistic browser headers with User-Agent rotation, plus jitter/throttle utilities.
Borrowed from leebaird/discover's politeness model (rotate the UA + space out
requests) so our fetches avoid tripping trivial bot blocks and per-host rate limits
rather than trying to defeat them after the fact.

Use the browser headers for SITE / public-service fetches (crt.sh, archives, RDAP,
HackerTarget, …). Don't bother for DNS-over-HTTPS or key-authenticated APIs (Shodan,
Censys, WhoisXML) — those ignore the UA and want their own Accept/auth headers.
"""
from __future__ import annotations

import asyncio
import random

import httpx

# HTTP/2 (h2) and brotli (br) let our traffic match a real browser's fingerprint, but
# both need optional packages. Advertise/enable each ONLY when its decoder is present —
# a browser UA speaking HTTP/1.1, or claiming `br` it can't decode, is itself a bot tell.
try:
    import h2  # noqa: F401
    _HTTP2 = True
except ImportError:
    _HTTP2 = False
try:
    import brotli  # noqa: F401
    _BROTLI = True
except ImportError:
    try:
        import brotlicffi  # noqa: F401
        _BROTLI = True
    except ImportError:
        _BROTLI = False

# Coherent browser personas: each UA is paired with the client-hint headers THAT browser
# actually sends. Client hints (Sec-Ch-Ua*) are Chromium-only — Firefox and Safari must NOT
# send them, and a mismatch (hints on a Firefox UA, or none on a Chrome UA) is a cheap,
# reliable bot tell. The rotation is the REFRESHED repository (data/user_agents.json, pulled
# by scripts/refresh_user_agents.py) when present, else a built-in fallback — both validated
# and hint-derived by user_agents.py, so no stale/malformed UA ever enters rotation.
from src.osint import user_agents as _ua

_PERSONAS: list[dict] = _ua.load_personas()

# Back-compat: some callers import the flat UA list.
USER_AGENTS: list[str] = [p["ua"] for p in _PERSONAS]


def reload_personas() -> int:
    """Re-read the UA repository into the live rotation (after a refresh) — no restart needed.
    Mutates the existing lists IN PLACE so any module that imported USER_AGENTS/_PERSONAS by
    reference sees the new set immediately. Returns the new persona count."""
    fresh = _ua.load_personas()
    _PERSONAS[:] = fresh
    USER_AGENTS[:] = [p["ua"] for p in fresh]
    return len(_PERSONAS)


def representative_user_agent() -> str:
    """One current, valid UA to hand the chat model as ground truth for command examples —
    prefers a desktop Chrome persona (the most broadly-accepted), else the first in rotation."""
    for u in USER_AGENTS:
        if "Chrome/" in u and "Mobile" not in u and "Edg/" not in u:
            return u
    return USER_AGENTS[0] if USER_AGENTS else _ua.BUILTIN_UAS[0]

_ACCEPT_LANG = "en-US,en;q=0.9"
_ACCEPT_ENCODING = "gzip, deflate, br" if _BROTLI else "gzip, deflate"
_DEFAULT_TIMEOUT = httpx.Timeout(20.0)


def random_user_agent() -> str:
    return random.choice(USER_AGENTS)


def _persona_for(ua: str | None) -> dict:
    """The persona for a given UA (to keep its hints coherent), or a random one when
    unspecified. An unknown UA gets no client hints — the safe, Firefox-like default."""
    if ua is None:
        return random.choice(_PERSONAS)
    for p in _PERSONAS:
        if p["ua"] == ua:
            return p
    return {"ua": ua, "hints": {}}


def browser_headers(ua: str | None = None, extra: dict | None = None) -> dict:
    """A realistic desktop/mobile-browser header set for a top-level navigation.

    Pairs the (rotated) UA with the Sec-Fetch metadata and Chromium client hints a real
    browser sends — their ABSENCE is the strongest cheap bot tell. `extra` is merged
    last, so a caller can override Accept (e.g. application/json) while keeping the
    browser-like fingerprint for everything else."""
    persona = _persona_for(ua)
    h = {
        "User-Agent": persona["ua"],
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": _ACCEPT_LANG,
        "Accept-Encoding": _ACCEPT_ENCODING,
        "Upgrade-Insecure-Requests": "1",
        # Fetch metadata for a direct, user-initiated top-level document load.
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    }
    h.update(persona["hints"])          # client hints only for the Chromium personas
    if extra:
        h.update(extra)
    return h


# ── Tier 2: opt-in JA3/JA4 TLS impersonation via curl_cffi ─────────────────────
# Python's httpx presents a TLS ClientHello that does NOT match Chrome, so a WAF that
# fingerprints JA3/JA4 blocks it regardless of how browser-like the headers are.
# curl_cffi replays a real browser's ClientHello + header order. Opt-in (config flag)
# and best-effort (no-op unless the package is installed) — it's a heavy native dep.
_IMPERSONATE_TARGET = "chrome124"


def _curl_cffi_available() -> bool:
    try:
        import curl_cffi.requests  # noqa: F401
        return True
    except ImportError:
        return False


def _impersonate_enabled() -> bool:
    """True only when the operator turned it on AND curl_cffi is installed."""
    if not _curl_cffi_available():
        return False
    try:
        from src.config import get_config
        return bool(get_config().osint.tls_impersonate)
    except Exception:
        return False


def tls_impersonation_active() -> bool:
    """Public predicate: is browser JA3/JA4 TLS impersonation in effect right now?

    True only when the operator enabled `osint.tls_impersonate` AND curl_cffi is
    installed, i.e. `async_client()` will hand back a curl_cffi-backed client. Lets
    callers that spawn a NON-impersonating path (the Go batched probe) choose the
    curl_cffi path instead when high-stealth mode is on."""
    return _impersonate_enabled()


def _timeout_seconds(timeout) -> float:
    if timeout is None:
        return 20.0
    if isinstance(timeout, (int, float)):
        return float(timeout)
    # httpx.Timeout → its read timeout (or a sane default).
    return float(getattr(timeout, "read", None) or getattr(timeout, "connect", None) or 20.0)


class _ImpersonateClient:
    """Minimal httpx-AsyncClient-shaped wrapper over curl_cffi's AsyncSession, so callers
    keep their `async with async_client(...) as c: await c.get(url)` pattern unchanged.
    curl_cffi's Response already exposes status_code/headers/text/content/url/json()."""

    def __init__(self, *, headers: dict | None, timeout: float, follow_redirects: bool,
                 verify: bool, impersonate: str, proxy: str | None = None) -> None:
        from curl_cffi.requests import AsyncSession
        # Don't pass our own browser_headers — impersonate supplies the coherent set;
        # only the caller's explicit overrides (Accept/Authorization/…) ride along.
        kw = {"proxies": {"http": proxy, "https": proxy}} if proxy else {}
        self._session = AsyncSession(headers=headers or {}, timeout=timeout,
                                     verify=verify, impersonate=impersonate, **kw)
        self._follow = follow_redirects

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self._session.close()
        return False

    async def get(self, url, **kw):
        kw.setdefault("allow_redirects", self._follow)   # curl_cffi's name for follow_redirects
        return await self._session.get(url, **kw)

    async def post(self, url, **kw):
        kw.setdefault("allow_redirects", self._follow)
        return await self._session.post(url, **kw)


def async_client(*, headers: dict | None = None, timeout=None,
                 follow_redirects: bool = False, ipv4: bool = False,
                 proxy: str | None = None, force_impersonate: bool = False, **kw):
    """A browser-fingerprinted async HTTP client for OSINT fetches.

    Default: an `httpx.AsyncClient` with the rotated browser UA + headers and HTTP/2
    when `h2` is present. When high-stealth TLS impersonation is enabled (config
    `osint.tls_impersonate` + curl_cffi installed), returns a curl_cffi-backed client
    that also matches Chrome's JA3/JA4. `headers` is merged OVER the defaults so
    per-client overrides win while the browser fingerprint stays.

    `force_impersonate=True` returns the curl_cffi (browser JA3/JA4) client even when the
    global config flag is off, provided curl_cffi is installed — for a targeted escalation
    (e.g. re-probing a single host a JA3-fingerprinting WAF just RST'd) without paying the
    per-host curl_cffi cost across the whole cohort. A no-op when curl_cffi is absent.

    `ipv4=True` pins the connection to an IPv4 local address. Use it for hosts whose name
    resolves to AAAA records on a box that has NO working IPv6 route (common in VMs/WSL):
    httpx/httpcore does not fall back from a dead IPv6 address to IPv4 on connect failure,
    so an IPv6-first host otherwise fails every time (e.g. services.nvd.nist.gov)."""
    if _impersonate_enabled() or (force_impersonate and _curl_cffi_available()):
        return _ImpersonateClient(
            headers=headers, timeout=_timeout_seconds(timeout),
            follow_redirects=follow_redirects, verify=kw.get("verify", True),
            impersonate=_IMPERSONATE_TARGET, proxy=proxy,
        )
    if proxy:
        # A distributed-egress proxy (active target recon). It owns the connect, so the IPv4
        # local_address pin — only ever for the no-IPv6 keyed-API path, which isn't proxied —
        # is skipped here; the two never combine.
        kw["proxy"] = proxy
        kw.setdefault("http2", _HTTP2)
    elif ipv4:
        # Bind outgoing sockets to the IPv4 wildcard → getaddrinfo uses A records only.
        kw["transport"] = httpx.AsyncHTTPTransport(local_address="0.0.0.0", http2=_HTTP2)
    else:
        kw.setdefault("http2", _HTTP2)
    return httpx.AsyncClient(
        headers=browser_headers(extra=headers),
        timeout=timeout or _DEFAULT_TIMEOUT,
        follow_redirects=follow_redirects,
        **kw,
    )


# ── Tier 3: behavioral stealth (challenge detection + session warm-up) ─────────
# Body/title fragments interstitial anti-bot pages inject. Matched only alongside a
# challenge status + vendor header, so a normal page mentioning "captcha" isn't flagged.
_CHALLENGE_MARKERS = (
    "just a moment", "cf-browser-verification", "cf_chl_opt", "challenge-platform",
    "checking your browser", "attention required", "captcha-delivery", "ddos-guard",
)


def is_challenge_response(status, headers=None, body: str = "") -> bool:
    """Detect a JS/CAPTCHA interstitial (Cloudflare, DataDome, DDoS-Guard, …). Such a
    host is ALIVE but shielded — only a real browser (gowitness) gets past it — so recon
    should flag it for the browser path, not treat it as dead or as a real 403."""
    h = {}
    try:
        h = {str(k).lower(): str(v).lower() for k, v in (headers.items() if headers else [])}
    except Exception:
        h = {}
    if "challenge" in h.get("cf-mitigated", ""):        # Cloudflare's explicit signal
        return True
    if status in (403, 429, 503):
        server = h.get("server", "")
        vendor = ("cloudflare" in server or "ddos-guard" in server
                  or "datadome" in server or "x-datadome" in h)
        b = (body or "").lower()
        # Need a body marker to distinguish an interstitial from a plain vendor 403.
        if vendor and any(m in b for m in _CHALLENGE_MARKERS):
            return True
    return False


async def warm_up(client, base_url: str) -> str:
    """GET the site root first so the client's cookie jar picks up session/consent
    cookies before deeper requests — mirrors a real user landing on the homepage — and
    return a Referer to send on the follow-ups. Best-effort; never raises."""
    root = base_url.rstrip("/") + "/"
    try:
        await client.get(root)
    except Exception:
        pass
    return root


async def jitter(lo: float = 0.3, hi: float = 1.2) -> None:
    """Sleep a small random interval — human-like spacing between requests to the
    SAME host. Use in crawl/enumeration loops; pointless on single-shot fetches."""
    await asyncio.sleep(random.uniform(max(0.0, lo), max(lo, hi)))


class HostThrottle:
    """Per-host politeness throttle for crawlers: caps concurrency to one request
    per host at a time and enforces a minimum (jittered) gap between them, so a
    burst of in-scope URLs doesn't trip a target's rate limiter / WAF.

        throttle = HostThrottle(min_gap=0.5)
        async with throttle.for_host(host):
            await client.get(url)
    """

    def __init__(self, min_gap: float = 0.5, jitter_hi: float = 1.0) -> None:
        self._min_gap = min_gap
        self._jitter_hi = jitter_hi
        self._locks: dict[str, asyncio.Lock] = {}
        self._last: dict[str, float] = {}

    def for_host(self, host: str):
        return _HostSlot(self, host)


class _HostSlot:
    def __init__(self, throttle: HostThrottle, host: str) -> None:
        self._t = throttle
        self._host = host

    async def __aenter__(self):
        lock = self._t._locks.setdefault(self._host, asyncio.Lock())
        await lock.acquire()
        loop = asyncio.get_event_loop()
        last = self._t._last.get(self._host, 0.0)
        wait = self._t._min_gap - (loop.time() - last)
        if wait > 0:
            await asyncio.sleep(wait + random.uniform(0.0, self._t._jitter_hi))
        return self

    async def __aexit__(self, *exc):
        self._t._last[self._host] = asyncio.get_event_loop().time()
        self._t._locks[self._host].release()
        return False
