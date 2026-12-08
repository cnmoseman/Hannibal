"""Test the distributed-egress proxy pool before a scan relies on it.

Each proxy is asked for the public IP it exits from, using the same HTTP client the active
funnel uses (so a missing SOCKS dependency or a curl_cffi-only quirk shows up here, not
mid-scan). The direct exit IP is fetched alongside, so a proxy that answers but leaves
from the operator's own IP is flagged rather than reported as working.

Only an IP-echo service is contacted, never a target. Proxy credentials are never echoed
back: results carry a label with any userinfo masked.
"""
from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Optional
from urllib.parse import urlsplit

from src.osint import http_client

ECHO_URL = "https://api.ipify.org?format=json"
MAX_PROXIES = 25
_CONCURRENCY = 8


def label(proxy: str) -> str:
    """``proxy`` with any ``user:pass@`` masked, safe to show and log."""
    try:
        parts = urlsplit(proxy)
    except ValueError:
        return "(invalid proxy URL)"
    if parts.username is None and parts.password is None:
        return proxy
    host = parts.hostname or ""
    if ":" in host:                                   # IPv6 literal
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{parts.scheme}://***@{host}{f':{port}' if port else ''}"


def _scrub(msg: str, proxy: str) -> str:
    """An error message with the raw proxy URL (and its password) replaced by the label."""
    out = msg.replace(proxy, label(proxy))
    try:
        pw = urlsplit(proxy).password
    except ValueError:
        pw = None
    if pw:
        out = out.replace(pw, "***")
    return out


def _explain(exc: BaseException) -> str:
    text = str(exc) or type(exc).__name__
    if "socksio" in text or ("SOCKS" in text and "install" in text):
        return "SOCKS support isn't installed in this environment (needs httpx[socks])."
    if "Unknown scheme for proxy URL" in text:
        return "The built-in HTTP client can't use this proxy scheme (socks4 isn't supported); use socks5."
    if isinstance(exc, asyncio.TimeoutError) or "timed out" in text.lower() or "Timeout" in type(exc).__name__:
        return "Timed out."
    return text[:200]


async def _echo_ip(proxy: Optional[str], timeout: float) -> str:
    async with http_client.async_client(proxy=proxy, timeout=timeout) as client:
        r = await client.get(ECHO_URL, timeout=timeout)
        r.raise_for_status()
        ip = str((r.json() or {}).get("ip") or "").strip()
    ipaddress.ip_address(ip)                          # raises on a non-IP answer
    return ip


async def _one(proxy: str, timeout: float) -> dict:
    t0 = time.monotonic()
    try:
        ip = await asyncio.wait_for(_echo_ip(proxy, timeout), timeout + 2)
        return {"proxy": label(proxy), "ok": True, "ip": ip,
                "ms": int((time.monotonic() - t0) * 1000), "error": None}
    except Exception as exc:                          # one bad proxy never sinks the run
        return {"proxy": label(proxy), "ok": False, "ip": None,
                "ms": int((time.monotonic() - t0) * 1000), "error": _scrub(_explain(exc), proxy)}


async def probe(proxies: list[str], *, timeout: float = 10.0) -> dict:
    """Test each proxy concurrently. Returns ``{"direct_ip", "results"}``; each result has
    ``proxy`` (masked), ``ok``, ``ip``, ``ms``, ``error`` and ``same_as_direct``. Never raises."""
    sem = asyncio.Semaphore(_CONCURRENCY)

    async def _bounded(p: str) -> dict:
        async with sem:
            return await _one(p, timeout)

    async def _direct() -> Optional[str]:
        try:
            return await asyncio.wait_for(_echo_ip(None, timeout), timeout + 2)
        except Exception:
            return None

    direct_ip, *results = await asyncio.gather(_direct(), *(_bounded(p) for p in proxies))
    for r in results:
        r["same_as_direct"] = bool(r["ok"] and direct_ip and r["ip"] == direct_ip)
    return {"direct_ip": direct_ip, "results": results}
