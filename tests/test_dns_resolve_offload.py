"""Bounded off-loop DNS resolution + resolve-once threading (passive OSINT).

Covers the two code-review follow-ups on the DNS off-loading work:
  1. Blocking DNS runs on a dedicated, bounded pool with a timeout so a slow
     lookup can't stall callers or starve the shared default executor.
  2. run_passive resolves the target ONCE and threads the IP into every check
     that needs it (people/ARIN + the keyed IP-enrichment services), instead of
     each one re-resolving the same target.
"""
import asyncio
import time

import pytest

from src.osint import passive


# ── 1. Bounded / off-loop resolution ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_resolve_ip_async_times_out_without_blocking(monkeypatch):
    """A hung resolver returns '' within the timeout; the caller is not blocked
    for the full (simulated) lookup duration."""
    monkeypatch.setattr(passive._common, "_resolve_ip", lambda t: time.sleep(5) or "1.2.3.4")

    start = time.monotonic()
    result = await passive._resolve_ip_async("slow.example", timeout=0.1)
    elapsed = time.monotonic() - start

    assert result == ""
    assert elapsed < 2.0            # returned promptly, not after the 5s sleep


@pytest.mark.asyncio
async def test_resolve_ip_async_returns_resolved_ip(monkeypatch):
    monkeypatch.setattr(passive._common, "_resolve_ip", lambda t: "9.9.9.9")
    assert await passive._resolve_ip_async("host.example") == "9.9.9.9"


@pytest.mark.asyncio
async def test_dns_call_returns_default_on_error():
    def _boom(*_a):
        raise OSError("resolver down")

    assert await passive._dns_call(_boom, "x", default="FALLBACK") == "FALLBACK"


@pytest.mark.asyncio
async def test_dns_executor_is_dedicated_not_default(monkeypatch):
    """The DNS pool must be its own executor, isolated from asyncio.to_thread's
    shared default, so stuck lookups can't starve general off-loop work. It is
    created lazily on first use, not at import."""
    monkeypatch.setattr(passive._common, "_resolve_ip", lambda t: "1.1.1.1")
    await passive._resolve_ip_async("host.example")      # triggers lazy creation

    loop = asyncio.get_running_loop()
    pool = passive._get_dns_executor()
    assert pool is not None
    assert pool is not loop._default_executor


# ── 2. Keyed hosts honor a pre-resolved IP (no redundant re-resolve) ───────────

class _Resp:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json = json_data or {}

    def json(self):
        return self._json


class _Client:
    def __init__(self, resp, capture):
        self._resp = resp
        self._capture = capture

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, **kwargs):
        self._capture["url"] = url
        return self._resp


@pytest.fixture
def _no_reresolve(monkeypatch):
    """_resolve_ip must NOT be called when an ip is threaded in; blow up if it is."""
    def _boom(_t):
        raise AssertionError("_resolve_ip called despite a pre-resolved ip")
    monkeypatch.setattr(passive._common, "_resolve_ip", _boom)


@pytest.mark.asyncio
async def test_shodan_uses_passed_ip(monkeypatch, _no_reresolve):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"shodan_api_key": "K"})
    cap: dict = {}
    monkeypatch.setattr(passive.ip_intel.httpx, "AsyncClient",
                        lambda *a, **k: _Client(_Resp(200, {"ip_str": "5.5.5.5", "data": []}), cap))

    result = await passive.shodan_host("host.example", ip="5.5.5.5")

    assert "5.5.5.5" in cap["url"]
    assert result.get("error") is None


@pytest.mark.asyncio
async def test_abuseipdb_uses_passed_ip(monkeypatch, _no_reresolve):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"abuseipdb_api_key": "K"})
    cap: dict = {}
    monkeypatch.setattr(passive.ip_intel.httpx, "AsyncClient",
                        lambda *a, **k: _Client(_Resp(200, {"data": {"abuseConfidenceScore": 0}}), cap))

    await passive.abuseipdb_host("host.example", ip="7.7.7.7")

    assert cap["url"].endswith("/check")  # queried, with the passed ip in params


@pytest.mark.asyncio
async def test_keyed_host_self_resolves_when_ip_omitted(monkeypatch):
    """With no ip threaded in, the function still resolves for standalone use."""
    calls = {"n": 0}

    def _resolve(_t):
        calls["n"] += 1
        return "8.8.8.8"

    monkeypatch.setattr(passive._common, "_resolve_ip", _resolve)
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"shodan_api_key": "K"})
    monkeypatch.setattr(passive.ip_intel.httpx, "AsyncClient",
                        lambda *a, **k: _Client(_Resp(200, {"data": []}), {}))

    await passive.shodan_host("host.example")

    assert calls["n"] == 1


# ── 2b. run_passive resolves once and threads the ip down ──────────────────────

@pytest.mark.asyncio
async def test_run_passive_resolves_target_once_and_threads_ip(monkeypatch):
    """A single resolve feeds people + every keyed service; none re-resolve."""
    resolve_calls = {"n": 0}

    async def _fake_resolve_async(target, timeout=None):
        resolve_calls["n"] += 1
        return "9.9.9.9"

    monkeypatch.setattr(passive, "_resolve_ip_async", _fake_resolve_async)
    # Any accidental raw resolve would bypass the single-resolve contract.
    monkeypatch.setattr(passive._common, "_resolve_ip",
                        lambda _t: (_ for _ in ()).throw(AssertionError("raw _resolve_ip used")))
    # All services configured so the keyed checks are scheduled.
    monkeypatch.setattr(passive, "_api_key", lambda *a, **k: "K")

    # Stub every check that would otherwise touch the network; the keyed ones and
    # people record the ip kwarg they receive.
    seen: dict[str, object] = {}

    def _plain(*_a, **_k):
        async def _c():
            return {}
        return _c()

    for name in ("whois_lookup", "dns_records", "subdomains", "cert_transparency",
                 "asn_lookup", "wayback_urls", "mail_auth"):
        monkeypatch.setattr(passive, name, _plain)

    def _recording(label):
        def _f(target, ip=None, **_k):
            seen[label] = ip
            async def _c():
                return {}
            return _c()
        return _f

    monkeypatch.setattr(passive, "shodan_host", _recording("shodan"))
    monkeypatch.setattr(passive, "censys_host", _recording("censys"))
    monkeypatch.setattr(passive, "abuseipdb_host", _recording("abuseipdb"))
    monkeypatch.setattr("src.osint.people.people_osint", _recording("people"))

    # A bare-IP target keeps the run tight: domain-only checks and the trailing
    # graph/employee block are skipped, and reverse_ip is skipped (ip == target).
    async for _ in passive.run_passive("9.9.9.9"):
        pass

    assert resolve_calls["n"] == 1
    assert seen == {"shodan": "9.9.9.9", "censys": "9.9.9.9",
                    "abuseipdb": "9.9.9.9", "people": "9.9.9.9"}
