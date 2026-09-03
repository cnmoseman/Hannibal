"""S7 hardening — DNS scope-expansion smart default + rebinding/SSRF block.

Covers parse_scope's context-aware `resolve_dns` default (opt-in when an explicit IP
boundary is drawn, on for domain-only engagements) and the unconditional refusal to admit
a non-public IP through DNS expansion (the classic rebinding pivot)."""
from __future__ import annotations

import src.safeguards.scope_gate as sg
from src.safeguards.scope_gate import (
    _ip_allowed_for_expansion,
    _ip_is_public_routable,
    _ip_matches_scope_domains,
    parse_scope,
)


# --- smart default ---------------------------------------------------------- #

def test_domain_only_scope_defaults_expansion_on():
    # A domain-only engagement needs expansion to reach its hosts by IP.
    assert parse_scope({"domains": ["acme.com"]}).resolve_dns is True


def test_explicit_cidr_scope_defaults_expansion_off():
    # Drawing an IP boundary opts out by default so rebinding can't widen it.
    assert parse_scope({"cidrs": ["203.0.113.0/24"]}).resolve_dns is False


def test_explicit_bare_ip_scope_defaults_expansion_off():
    assert parse_scope({"in_scope": ["203.0.113.7"]}).resolve_dns is False


def test_mixed_domain_plus_cidr_defaults_off():
    # Any explicit IP boundary wins the default, even alongside domains.
    s = parse_scope({"domains": ["acme.com"], "cidrs": ["203.0.113.0/24"]})
    assert s.resolve_dns is False


def test_explicit_true_overrides_ip_scope():
    s = parse_scope({"cidrs": ["203.0.113.0/24"], "resolve_dns_expansion": True})
    assert s.resolve_dns is True


def test_explicit_false_overrides_domain_only():
    s = parse_scope({"domains": ["acme.com"], "resolve_dns_expansion": False})
    assert s.resolve_dns is False


# --- rebinding / SSRF block ------------------------------------------------- #

def test_public_routable_classification():
    assert _ip_is_public_routable("8.8.8.8") is True
    assert _ip_is_public_routable("1.1.1.1") is True
    # 203.0.113.0/24 is RFC 5737 documentation space — correctly NOT public-routable.
    for bad in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254",
                "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "203.0.113.7"):
        assert _ip_is_public_routable(bad) is False, bad
    assert _ip_is_public_routable("not-an-ip") is False


def test_expansion_never_admits_private_ip(monkeypatch):
    # Even with expansion ON, a scope domain resolving to a private/metadata IP is refused.
    monkeypatch.setattr(sg, "_resolve_domain_ips",
                        lambda host: frozenset({"169.254.169.254", "10.0.0.9"}))
    scope = parse_scope({"domains": ["acme.com"]})  # domain-only → expansion on
    assert scope.resolve_dns is True
    assert _ip_matches_scope_domains("169.254.169.254", scope) is False
    assert _ip_matches_scope_domains("10.0.0.9", scope) is False


def test_expansion_admits_public_resolved_ip(monkeypatch):
    monkeypatch.setattr(sg, "_resolve_domain_ips",
                        lambda host: frozenset({"1.1.1.1"}))
    scope = parse_scope({"domains": ["acme.com"]})
    assert _ip_matches_scope_domains("1.1.1.1", scope) is True


def test_expansion_off_matches_nothing(monkeypatch):
    monkeypatch.setattr(sg, "_resolve_domain_ips",
                        lambda host: frozenset({"1.1.1.1"}))
    scope = parse_scope({"domains": ["acme.com"], "resolve_dns_expansion": False})
    assert _ip_matches_scope_domains("1.1.1.1", scope) is False


# --- F3: internal-engagement opt-in (allow_private_expansion) ---------------- #

def test_allow_private_expansion_flag_parsed():
    assert parse_scope({"domains": ["corp.local"]}).allow_private_expansion is False
    assert parse_scope({"domains": ["corp.local"],
                        "allow_private_expansion": True}).allow_private_expansion is True
    # `internal_engagement` is an accepted alias
    assert parse_scope({"domains": ["corp.local"],
                        "internal_engagement": True}).allow_private_expansion is True


def test_internal_engagement_admits_rfc1918_via_expansion(monkeypatch):
    monkeypatch.setattr(sg, "_resolve_domain_ips",
                        lambda host: frozenset({"10.0.0.5"}))
    scope = parse_scope({"domains": ["dc01.corp.local"], "allow_private_expansion": True})
    assert scope.resolve_dns is True          # domain-only → expansion on
    assert _ip_matches_scope_domains("10.0.0.5", scope) is True


def test_non_internal_engagement_still_blocks_rfc1918(monkeypatch):
    monkeypatch.setattr(sg, "_resolve_domain_ips",
                        lambda host: frozenset({"10.0.0.5"}))
    scope = parse_scope({"domains": ["dc01.corp.local"]})   # no internal flag
    assert _ip_matches_scope_domains("10.0.0.5", scope) is False


def test_internal_engagement_still_blocks_loopback_and_metadata():
    # Even internal engagements never expand to loopback / link-local (cloud metadata) / multicast.
    for bad in ("127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "::1"):
        assert _ip_allowed_for_expansion(bad, allow_private=True) is False, bad
    # RFC1918 + CGNAT DO pass under the internal flag; public always passes.
    for ok in ("10.0.0.5", "192.168.1.1", "172.16.5.5", "100.64.0.1", "8.8.8.8"):
        assert _ip_allowed_for_expansion(ok, allow_private=True) is True, ok
    # Without the flag, only public passes.
    assert _ip_allowed_for_expansion("10.0.0.5", allow_private=False) is False
    assert _ip_allowed_for_expansion("8.8.8.8", allow_private=False) is True
