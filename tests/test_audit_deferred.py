"""Audit deferred findings — L1 (non-leading sudo) and L3 (SSRF page fetch)."""
import asyncio

import pytest

import src.database as db
from src.config import AppConfig, ExecutionConfig
from src.safeguards import executor
from src.safeguards.executor import _NONLEADING_SUDO_RE
from src.osint import ai_recon


# ── L1: non-leading sudo detection ──────────────────────────────────────────
@pytest.mark.parametrize("cmd", [
    "proxychains sudo nmap -sS 10.0.0.5",
    "proxychains4 sudo id",
    "cat hosts | sudo tee /etc/hosts",
    "env sudo whoami",
])
def test_nonleading_sudo_detected(cmd):
    assert _NONLEADING_SUDO_RE.search(cmd)


@pytest.mark.parametrize("cmd", [
    "sudo nmap -sS 10.0.0.5",     # leading sudo — handled normally, not this rule
    "echo sudo is a tool",         # the word 'sudo' as plain text
    "ls -la",
    "nmap -sV scanme.nmap.org",
])
def test_leading_or_plain_sudo_not_flagged(cmd):
    assert _NONLEADING_SUDO_RE.search(cmd) is None


def test_wrapped_sudo_blocked_in_stream_command(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")
    monkeypatch.setattr(executor, "get_config",
                        lambda: AppConfig(execution=ExecutionConfig(require_approval=False)))
    monkeypatch.setattr(executor, "source_ip", lambda: "203.0.113.9")

    async def _collect():
        out = []
        async for chunk in executor.stream_command("proxychains sudo whoami", "e1",
                                                    "operator", {}, unattended=False):
            out.append(chunk)
        return "".join(out)

    out = asyncio.run(_collect())
    assert "[BLOCKED]" in out
    assert "sudo must be the leading command" in out
    assert "[exit code" not in out       # never executed


# ── L3: SSRF guard on server-side page fetch ────────────────────────────────
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "192.168.1.1",
                                 "169.254.169.254", "172.16.0.1"])
def test_private_hosts_rejected(ip):
    assert ai_recon._host_is_public(ip) is False


def test_public_ip_allowed():
    assert ai_recon._host_is_public("8.8.8.8") is True


def test_unresolvable_host_rejected():
    assert ai_recon._host_is_public("no-such-host.invalid.") is False


def test_fetch_page_refuses_non_public_host(monkeypatch):
    called = {"n": 0}

    def _boom(*a, **k):
        called["n"] += 1
        raise AssertionError("must not fetch a non-public host")

    monkeypatch.setattr(ai_recon, "_host_is_public", lambda h: False)
    monkeypatch.setattr(ai_recon.httpx, "get", _boom)
    assert ai_recon._fetch_page("http://169.254.169.254/latest/meta-data/") == ""
    assert called["n"] == 0
