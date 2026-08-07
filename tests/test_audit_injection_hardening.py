"""Audit theme #2 — argument-injection hardening at tool boundaries.

  M8  nmap host guard must reject flag-shaped ('-'-leading) targets.
  L2  is_valid_ua must reject shell-metacharacter-bearing User-Agents.
  M7  local `whois` must not exec a '-'-leading (option-shaped) domain.
"""
import asyncio

import pytest

from src.osint.active_probe import _SAFE_HOST_RE
from src.osint.user_agents import is_valid_ua
import src.osint.attribution as attr


# ── M8: nmap host guard ─────────────────────────────────────────────────────
@pytest.mark.parametrize("host", ["scanme.nmap.org", "192.168.1.10", "a-b.example.com", "10.0.0.1"])
def test_safe_host_accepts_real_targets(host):
    assert _SAFE_HOST_RE.match(host)


@pytest.mark.parametrize("host", ["-oN", "-A", "-oG", "--script", "-oX", "--datadir", "-"])
def test_safe_host_rejects_flag_shaped(host):
    assert not _SAFE_HOST_RE.match(host)


# ── L2: User-Agent shell safety ─────────────────────────────────────────────
_CLEAN_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


def test_valid_ua_accepts_clean():
    assert is_valid_ua(_CLEAN_UA)


@pytest.mark.parametrize("meta", ['"', "'", "`", "$", "\\", "\n"])
def test_valid_ua_rejects_shell_metachars(meta):
    # A shape-valid UA carrying a shell metacharacter must be rejected so it can never
    # break out of the -H "User-Agent: …" / http.useragent='…' quoting.
    poisoned = _CLEAN_UA[:-1] + meta + ' Safari/537.36'
    assert not is_valid_ua(poisoned)


# ── M7: whois argument injection ────────────────────────────────────────────
class _FakeProc:
    returncode = 0
    async def communicate(self):
        return (b"", b"")
    def kill(self):
        pass


def _patch_whois(monkeypatch):
    calls = []

    async def fake_exec(*args, **kwargs):
        calls.append(args)
        return _FakeProc()

    async def fake_lookup(domain):
        return {"raw": "", "parsed": {}, "_fallback": domain}

    import src.osint.audit_exec as ax
    import src.osint.passive as passive
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/whois")
    monkeypatch.setattr(ax, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(passive, "whois_lookup", fake_lookup)
    return calls


def test_whois_skips_binary_for_leading_dash_domain(monkeypatch):
    calls = _patch_whois(monkeypatch)
    out = asyncio.run(attr._default_whois("-hEVIL.com"))
    assert calls == []                       # the whois binary was never invoked
    assert out.get("_fallback") == "-hEVIL.com"   # fell through to the safe HTTP path


def test_whois_execs_binary_for_normal_domain(monkeypatch):
    calls = _patch_whois(monkeypatch)
    asyncio.run(attr._default_whois("example.com"))
    assert len(calls) == 1
    # domain is passed as its own argv element (create_subprocess_exec(binary, domain, ...))
    assert calls[0][1] == "example.com"
