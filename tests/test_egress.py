"""Distributed egress: per-host affinity, round-robin, tool flags, and client wiring."""
from __future__ import annotations

from src.osint import egress, http_client
from src.osint.active_funnel.governor import to_tool_flags, get_profile


def test_unconfigured_is_inert(monkeypatch):
    monkeypatch.setattr(egress, "_pool", lambda: [])
    assert egress.for_host("a.example.com") is None
    assert egress.next_proxy() is None
    assert egress.configured() is False


def test_for_host_stable_and_spreads(monkeypatch):
    pool = ["p0", "p1", "p2"]
    monkeypatch.setattr(egress, "_pool", lambda: pool)
    a = egress.for_host("a.example.com")
    assert a in pool
    assert egress.for_host("a.example.com") == a          # stable: same host → same proxy
    assert egress.for_host(" A.Example.com ") == a         # host key normalized
    picks = {egress.for_host(f"h{i}.example.com") for i in range(50)}
    assert len(picks) > 1                                  # different hosts spread across pool


def test_next_proxy_round_robins(monkeypatch):
    monkeypatch.setattr(egress, "_pool", lambda: ["p0", "p1"])
    seq = [egress.next_proxy() for _ in range(4)]
    assert set(seq) == {"p0", "p1"} and seq[0] != seq[1]


def test_to_tool_flags_proxy():
    prof = get_profile("polite")
    assert to_tool_flags(prof, "nuclei", proxy="http://p")[-2:] == ["-proxy", "http://p"]
    assert to_tool_flags(prof, "httpx-toolkit", proxy="http://p")[-2:] == ["-proxy", "http://p"]
    assert to_tool_flags(prof, "ffuf", proxy="http://p")[-2:] == ["-x", "http://p"]
    # gowitness proxy flag deferred (unverified) — none appended
    assert "-proxy" not in to_tool_flags(prof, "gowitness", proxy="http://p")
    # no proxy → today's flags, unchanged
    assert "-proxy" not in to_tool_flags(prof, "nuclei")


def test_async_client_proxy_skips_ipv4_transport(monkeypatch):
    monkeypatch.setattr(http_client, "_impersonate_enabled", lambda: False)
    captured: dict = {}

    class FakeClient:
        def __init__(self, **kw):
            captured.update(kw)

    monkeypatch.setattr(http_client.httpx, "AsyncClient", FakeClient)
    # proxy set → proxy passed, and the IPv4 local_address transport is NOT combined with it
    http_client.async_client(proxy="http://p", ipv4=True)
    assert captured.get("proxy") == "http://p" and "transport" not in captured
    # no proxy + ipv4 → transport set (today's behavior), no proxy
    captured.clear()
    http_client.async_client(ipv4=True)
    assert "proxy" not in captured and "transport" in captured
