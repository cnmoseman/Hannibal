"""dnstwist argument-injection guard (audit item S9).

A crafted target that reduces to a leading-dash "domain" (e.g. ``-x`` /
``--tld``) must never be handed to dnstwist as a bare positional, where it
would be parsed as a FLAG. The scan rejects such values, and a normal domain
is passed after a ``--`` separator so it can only ever be a positional.
"""
from __future__ import annotations

import asyncio

import pytest

from src.osint import passive


class _FakeProc:
    def __init__(self, out: bytes):
        self._out = out

    async def communicate(self):
        return self._out, b""


@pytest.fixture
def capture_argv(monkeypatch):
    """Pretend dnstwist is installed; capture the argv it would be spawned with."""
    monkeypatch.setattr(passive.subdomain_tools.shutil, "which", lambda name: "/usr/bin/dnstwist")
    calls: list[tuple] = []

    async def fake_spawn(*args, **kwargs):
        calls.append(args)
        return _FakeProc(b"[]")

    monkeypatch.setattr(passive.subdomain_tools.audit_exec, "create_subprocess_exec", fake_spawn)
    return calls


def test_leading_dash_domain_rejected(capture_argv):
    res = asyncio.run(passive.dnstwist_scan("-x"))
    # Never spawned — the guard short-circuits before building argv.
    assert capture_argv == []
    assert res["registered"] == [] and res["count"] == 0


def test_normal_domain_passed_after_separator(capture_argv):
    asyncio.run(passive.dnstwist_scan("https://example.com/path"))
    assert len(capture_argv) == 1
    argv = capture_argv[0]
    # `--` immediately precedes the positional domain.
    assert "--" in argv
    assert argv[argv.index("--") + 1] == "example.com"
    assert argv.index("--") == len(argv) - 2  # domain is the last arg
