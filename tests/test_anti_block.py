"""Anti-block Tier 1: browser-coherent request fingerprint (personas + Sec-Fetch /
client-hint headers + brotli/HTTP2 when available), on both the httpx client and
the batched httpx-toolkit probe."""
from __future__ import annotations

import asyncio
import sys
import types

import httpx

from src.osint import http_client as hc
from src.osint.active_funnel.probe import _browser_header_flags


def _is_chromium(ua: str) -> bool:
    return ("Chrome/" in ua and "Firefox" not in ua) or "Edg/" in ua


def test_personas_client_hints_match_the_browser():
    # Client hints are Chromium-only — Firefox/Safari must not send them, Chrome/Edge must.
    for p in hc._PERSONAS:
        has_hints = "Sec-Ch-Ua" in p["hints"]
        assert has_hints == _is_chromium(p["ua"]), f"hint/UA mismatch: {p['ua']}"


def test_browser_headers_carry_sec_fetch():
    h = hc.browser_headers()
    for k in ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User"):
        assert k in h


def test_hints_follow_the_requested_ua():
    # UA order is data-driven (refreshed repository), so pick by type, not index.
    chrome = next(u for u in hc.USER_AGENTS if "Chrome/" in u and "Firefox" not in u)
    firefox = next(u for u in hc.USER_AGENTS if "Firefox" in u)
    ch = hc.browser_headers(ua=chrome)
    assert "Sec-Ch-Ua" in ch and ch["Sec-Ch-Ua-Platform"] != '""'   # Chromium → coherent hints
    assert "Sec-Ch-Ua" not in hc.browser_headers(ua=firefox)         # Firefox → none


def test_representative_ua_is_valid_desktop_chrome():
    from src.osint.user_agents import is_valid_ua
    ua = hc.representative_user_agent()
    assert is_valid_ua(ua) and "Chrome/" in ua and "Mobile" not in ua


def test_reload_personas_updates_rotation_in_place():
    before = list(hc.USER_AGENTS)
    n = hc.reload_personas()
    assert n == len(hc.USER_AGENTS) >= 1
    assert all(isinstance(u, str) for u in hc.USER_AGENTS)
    # in-place: the module list object is reused (holders see updates), still non-empty
    assert hc.USER_AGENTS and before  # sanity


class _FakeProc:
    def __init__(self, out=b""):
        self._out = out

    async def communicate(self):
        return (self._out, b"")

    def kill(self):
        pass


def _capture_argv(monkeypatch, module):
    """Patch a module's shutil.which + audit_exec.create_subprocess_exec, returning a list
    that will hold the argv the module tried to run."""
    argv: list = []

    async def _fake_exec(*a, **kw):
        argv[:] = list(a)
        return _FakeProc()

    monkeypatch.setattr(module.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(module.audit_exec, "create_subprocess_exec", _fake_exec)
    return argv


def _ua_in_argv(argv):
    """True if the argv carries a `User-Agent: <valid UA>` header from the repository."""
    from src.osint.user_agents import is_valid_ua
    for i, tok in enumerate(argv):
        if isinstance(tok, str) and tok.startswith("User-Agent:"):
            return is_valid_ua(tok.split("User-Agent:", 1)[1].strip())
    return False


def test_nuclei_scan_sends_repository_ua(monkeypatch):
    from src.osint import active
    argv = _capture_argv(monkeypatch, active)
    asyncio.run(active.nuclei_scan("example.com"))
    assert _ua_in_argv(argv), argv


def test_httpx_probe_sends_repository_ua(monkeypatch):
    from src.osint.active_funnel import tech_detect
    argv = _capture_argv(monkeypatch, tech_detect)
    asyncio.run(tech_detect.httpx_technologies("https://example.com"))
    assert _ua_in_argv(argv), argv


def test_unknown_ua_gets_no_client_hints():
    assert "Sec-Ch-Ua" not in hc.browser_headers(ua="CustomAgent/1.0")


def test_extra_overrides_and_brotli_gated():
    h = hc.browser_headers(extra={"Accept": "application/json"})
    assert h["Accept"] == "application/json"           # caller override wins
    # `br` is advertised only when a decoder is installed, else it's a bot tell.
    assert ("br" in h["Accept-Encoding"]) == hc._BROTLI


def test_probe_header_flags_are_paired_and_fingerprinted():
    flags = _browser_header_flags()
    assert len(flags) % 2 == 0
    for i in range(0, len(flags), 2):
        assert flags[i] == "-H" and ": " in flags[i + 1]
    joined = "\n".join(flags)
    assert "User-Agent: " in joined and "Sec-Ch-Ua: " in joined and "Sec-Fetch-Mode: " in joined
    assert "Accept-Encoding" not in joined             # left to the tool to negotiate


# ── Tier 2: TLS impersonation (curl_cffi), opt-in ─────────────────────────────

def test_async_client_defaults_to_httpx(monkeypatch):
    monkeypatch.setattr(hc, "_impersonate_enabled", lambda: False)
    assert isinstance(hc.async_client(), httpx.AsyncClient)


def test_async_client_force_impersonate_overrides_disabled_flag(monkeypatch):
    # A targeted escalation (liveness re-probing a JA3-WAF host) can force the browser curl_cffi
    # client even when the GLOBAL tls_impersonate flag is off — provided curl_cffi is installed.
    # No-ops to plain httpx when the package is absent, so the no-dep path never regresses.
    class FakeSession:
        def __init__(self, **kw): pass
        async def close(self): pass
    fake_requests = types.SimpleNamespace(AsyncSession=FakeSession)
    fake_mod = types.ModuleType("curl_cffi"); fake_mod.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_mod)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)
    monkeypatch.setattr(hc, "_impersonate_enabled", lambda: False)      # global flag OFF

    monkeypatch.setattr(hc, "_curl_cffi_available", lambda: True)
    assert isinstance(hc.async_client(force_impersonate=True), hc._ImpersonateClient)
    # force=True but curl_cffi missing → plain httpx (no crash)
    monkeypatch.setattr(hc, "_curl_cffi_available", lambda: False)
    assert isinstance(hc.async_client(force_impersonate=True), httpx.AsyncClient)
    # no force + flag off → plain httpx even with curl_cffi present
    monkeypatch.setattr(hc, "_curl_cffi_available", lambda: True)
    assert isinstance(hc.async_client(force_impersonate=False), httpx.AsyncClient)


def test_impersonate_client_wraps_curl_cffi(monkeypatch):
    calls = {}

    class FakeSession:
        def __init__(self, **kw):
            calls["init"] = kw

        async def get(self, url, **kw):
            calls["get"] = (url, kw)
            return "RESP"

        async def close(self):
            calls["closed"] = True

    fake_requests = types.SimpleNamespace(AsyncSession=FakeSession)
    fake_mod = types.ModuleType("curl_cffi")
    fake_mod.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_mod)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)
    monkeypatch.setattr(hc, "_impersonate_enabled", lambda: True)

    client = hc.async_client(follow_redirects=True, headers={"Accept": "application/json"})
    assert isinstance(client, hc._ImpersonateClient)
    assert calls["init"]["impersonate"] == hc._IMPERSONATE_TARGET
    assert calls["init"]["headers"] == {"Accept": "application/json"}   # no browser_headers double-set

    async def go():
        async with client as c:
            return await c.get("https://x.test")

    assert asyncio.run(go()) == "RESP"
    assert calls["get"][1]["allow_redirects"] is True    # follow_redirects mapped
    assert calls["closed"] is True


# ── Tier 3: challenge detection + warm-up ─────────────────────────────────────

def test_challenge_detection():
    assert hc.is_challenge_response(403, {"cf-mitigated": "challenge"})           # explicit signal
    assert hc.is_challenge_response(503, {"server": "cloudflare"}, "Just a moment…")
    assert hc.is_challenge_response(403, {"server": "DataDome"}, "captcha-delivery")
    assert not hc.is_challenge_response(403, {"server": "cloudflare"})            # plain 403, no marker
    assert not hc.is_challenge_response(200, {"server": "nginx"}, "welcome")      # normal page


def test_warm_up_seeds_via_root_and_never_raises():
    got = {}

    class C:
        async def get(self, url):
            got["url"] = url

    ref = asyncio.run(hc.warm_up(C(), "https://acme.com"))
    assert got["url"] == "https://acme.com/" and ref == "https://acme.com/"

    class Boom:
        async def get(self, url):
            raise ConnectionError("down")

    assert asyncio.run(hc.warm_up(Boom(), "https://acme.com")) == "https://acme.com/"  # swallowed
