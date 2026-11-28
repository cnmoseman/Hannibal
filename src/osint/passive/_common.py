"""Shared low-level primitives for the passive-OSINT package.

Kept deliberately free of any dependency on the package __init__ (and on the
feature submodules) so every ``passive`` submodule can import from here without
risking a circular import back through the package.

Covers: hostname reduction, the dedicated bounded DNS thread pool + off-loop
resolution, DoH/HackerTarget HTTP helpers, API-key resolution, and the
phone-number heuristic.
"""
from __future__ import annotations

import asyncio
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor

import httpx

from src.osint import audit_exec

_HACKERTARGET = "https://api.hackertarget.com"
_TIMEOUT = httpx.Timeout(15.0)

# Blocking DNS resolution (getaddrinfo / gethostbyname) can stall for the OS
# resolver's own timeout — often tens of seconds — and does NOT honor
# socket.setdefaulttimeout(): name resolution is a C-library call Python can't
# interrupt. We run every such call on a small DEDICATED thread pool, isolated
# from asyncio's shared default (to_thread) executor so a burst of slow lookups
# can't starve unrelated to_thread work, and bound each call with asyncio.wait_for
# so callers get a timely fallback instead of blocking. A thread left stuck in
# getaddrinfo drains on its own once the OS call returns; the pool bound caps how
# many can be stuck at once.
#
# The timeout is deliberately generous (10s): run_passive resolves a target ONCE
# and threads the IP into every IP-keyed check, so a too-tight cap would turn one
# slow-but-reachable lookup into "could not resolve" across people/ARIN + shodan +
# censys + abuseipdb for the whole run. A lookup that still fails within 10s is a
# genuine failure — those checks need an IP and would report the same "could not
# resolve" individually anyway, just 4–5× over. Resolve-once also lowers pool
# pressure (1 lookup/run instead of ~5), so saturation is less likely than before.
_DNS_WORKERS = max(1, int(os.getenv("HANNIBAL_DNS_WORKERS", "16") or 16))
_DNS_TIMEOUT = max(1.0, float(os.getenv("HANNIBAL_DNS_TIMEOUT", "10") or 10))
_dns_executor: ThreadPoolExecutor | None = None


_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _host_of(target: str) -> str:
    """Reduce a URL/host/target to a bare hostname."""
    return target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()


def _get_dns_executor() -> ThreadPoolExecutor:
    """Lazily create the dedicated DNS pool on first use (so merely importing this
    module for a helper allocates nothing). ThreadPoolExecutor spawns workers
    on-demand and self-registers an atexit join, so no explicit shutdown is
    needed."""
    global _dns_executor
    if _dns_executor is None:
        _dns_executor = ThreadPoolExecutor(max_workers=_DNS_WORKERS, thread_name_prefix="hb-dns")
    return _dns_executor


async def _dns_call(func, *args, default=None, timeout: float | None = None):
    """Run a blocking DNS call on the dedicated pool, bounded by _DNS_TIMEOUT.

    Returns ``default`` on timeout or any resolver error. On timeout the worker
    thread keeps running until the OS call returns (it cannot be interrupted) but
    is isolated to this pool, so it can't starve the general to_thread executor."""
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(_get_dns_executor(), func, *args),
            timeout=timeout if timeout is not None else _DNS_TIMEOUT,
        )
    except Exception:   # includes asyncio.TimeoutError and socket.gaierror
        return default

# DNS-over-HTTPS resolver (Cloudflare). Lets us read TXT/MX/etc. without a DNS
# library and without touching the target — the query goes to the resolver only.
_DOH = "https://cloudflare-dns.com/dns-query"
# RR type → DoH numeric type, used to filter the resolver's Answer section.
_RR_TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
            "AAAA": 28, "SRV": 33, "DNAME": 39, "CAA": 257}


async def _doh(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    """Resolve a record via DoH, returning the data strings for that type only."""
    try:
        audit_exec.count_call("doh")   # passive API budget (recon run caps)
        r = await client.get(
            _DOH,
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return []
        want = _RR_TYPE.get(rtype)
        out: list[str] = []
        for ans in r.json().get("Answer", []) or []:
            if want is not None and ans.get("type") != want:
                continue
            out.append(str(ans.get("data", "")).strip().strip('"'))
        return out
    except Exception:
        return []


async def _doh_records(client: httpx.AsyncClient, name: str, rtype: str) -> list[dict]:
    """Like _doh but keeps the TTL per record (for detailed DNS output)."""
    try:
        audit_exec.count_call("doh")   # passive API budget (recon run caps)
        r = await client.get(
            _DOH, params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"}, timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return []
        want = _RR_TYPE.get(rtype)
        out: list[dict] = []
        for ans in r.json().get("Answer", []) or []:
            if want is not None and ans.get("type") != want:
                continue
            out.append({"data": str(ans.get("data", "")).strip(), "ttl": ans.get("TTL")})
        return out
    except Exception:
        return []


async def _ht_get(client: httpx.AsyncClient, path: str) -> str:
    """Hit a HackerTarget API endpoint, return raw text."""
    try:
        audit_exec.count_call("hackertarget")   # passive API budget (recon run caps)
        r = await client.get(f"{_HACKERTARGET}{path}", timeout=_TIMEOUT)
        text = r.text.strip()
        if "error check your" in text.lower() or "api count exceeded" in text.lower():
            return f"[rate-limited] {text}"
        return text
    except Exception as exc:
        return f"[error] {exc}"


def _api_key(cred_key: str, env_name: str) -> str:
    """Resolve an API key: stored credentials file first, then environment."""
    from src.osint.breach import _load_creds
    creds = _load_creds()
    return (creds.get(cred_key) or os.environ.get(env_name, "") or "").strip()


def _resolve_ip(target: str) -> str:
    """Return the target's IPv4 if it is/resolves to one, else ''."""
    host = _host_of(target)
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return host
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


async def _resolve_ip_async(target: str, timeout: float | None = None) -> str:
    """Off-loop ``_resolve_ip`` on the dedicated, bounded DNS pool.

    Returns '' on failure or timeout (never raises). Prefer this over
    ``asyncio.to_thread(_resolve_ip, ...)`` so a slow lookup can't stall the
    shared default executor — see ``_dns_call``."""
    # _dns_call returns the "" default on timeout/error and _resolve_ip always
    # returns a str, so the result is already a plain str — no further coalescing.
    return await _dns_call(_resolve_ip, target, default="", timeout=timeout)


_PHONE_RE = re.compile(r"^\+?\d[\d\s().-]{5,}\d$")


def _looks_like_phone(target: str) -> bool:
    t = (target or "").strip()
    digits = re.sub(r"\D", "", t)
    return 7 <= len(digits) <= 15 and bool(_PHONE_RE.match(t))
