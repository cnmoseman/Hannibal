"""Tests for the sudo-password feature: the in-memory TTL cache and the
executor's sudo handling.

The security-critical properties: the password is fed via the `sudo -S -p ''`
stdin form (never on the command line), the cache expires, and an explicit
clear / auth-failure forgets it.
"""
import time

from src.safeguards import executor, sudo_session


def teardown_function():
    sudo_session.clear()


# ── sudo_session cache ────────────────────────────────────────────────────────

def test_cache_set_get_clear():
    sudo_session.set_password("hunter2", ttl=100)
    assert sudo_session.get_password() == "hunter2"
    assert sudo_session.is_active()
    sudo_session.clear()
    assert sudo_session.get_password() is None
    assert not sudo_session.is_active()


def test_cache_expires():
    sudo_session.set_password("hunter2", ttl=0.05)
    time.sleep(0.08)
    assert sudo_session.get_password() is None     # expired → cleared
    assert sudo_session.remaining() == 0


def test_empty_password_ignored():
    sudo_session.set_password("", ttl=100)
    assert sudo_session.get_password() is None


# ── _needs_sudo detection ─────────────────────────────────────────────────────

def test_needs_sudo_detection():
    assert executor._needs_sudo("sudo masscan -p1-65535 10.0.0.1")
    assert executor._needs_sudo("  sudo nmap -sS 10.0.0.1")
    assert not executor._needs_sudo("nmap -sV 10.0.0.1")
    assert not executor._needs_sudo("sudo")          # bare
    assert not executor._needs_sudo("sudo -h")       # help, no payload


# ── _build_command rewrite (the exec string, never audited) ───────────────────

def test_build_command_rewrites_sudo_to_stdin():
    built, _ = executor._build_command("sudo masscan -p80 10.0.0.1")
    assert built == "sudo -S -p '' masscan -p80 10.0.0.1"
    # The -S/-p form is the EXECUTED string; the password is never part of it.
    assert "hunter2" not in built


def test_build_command_preserves_indent_and_rest():
    built, _ = executor._build_command("  sudo -E responder -I eth0")
    assert built == "  sudo -S -p '' -E responder -I eth0"


def test_build_command_nonsudo_untouched():
    assert executor._build_command("nmap -sV 10.0.0.1")[0] == "nmap -sV 10.0.0.1"


# ── #4: commands run through bash, not dash ───────────────────────────────────

def test_executor_uses_bash():
    # On any box with bash (Kali, WSL) we must not fall back to dash/sh.
    import os
    if os.path.exists("/bin/bash"):
        assert executor._SHELL == "/bin/bash"
    else:
        assert executor._SHELL == "/bin/sh"


# ── #5: theHarvester source probe degrades gracefully ─────────────────────────

async def test_th_source_probe_missing_binary_returns_empty():
    from src.osint.passive import _supported_th_sources, _TH_SOURCES_CACHE
    _TH_SOURCES_CACHE.pop("/nonexistent/theHarvester", None)
    got = await _supported_th_sources("/nonexistent/theHarvester")
    assert got == frozenset()      # probe failed → caller skips filtering
