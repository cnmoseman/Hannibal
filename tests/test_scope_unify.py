"""Cross-engine scope parity + fail-closed regression suite.

The platform now has ONE canonical scope engine (src/safeguards/scope_gate.py) with the
active-recon funnel (src/osint/active_funnel/scope.py) delegating to it. These tests pin the
load-bearing safety guarantees that the unification is meant to deliver:

  (a) the SAME scope_json (canonical keys AND aliases) yields the SAME allow/deny from both
      the funnel gate (ScopeGate.allows) and the command gate (check_scope);
  (b) an empty/unconfigured scope DENIES in the funnel gate (was allow-all);
  (c) a domain-only scope no longer admits an arbitrary out-of-scope IP in the funnel gate;
  (d) a deny-listed host is blocked by check_scope even under an in-scope suffix;
  (e) an explicit fallback_target (domain AND bare IP) self-authorizes itself but not its
      neighbors;
  (f) a no-network-target command stays allowed under empty scope (local-op invariant).
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.scope import ScopeGate
from src.safeguards.scope_gate import allows as value_allows
from src.safeguards.scope_gate import check_scope


# ── (a) cross-engine parity ───────────────────────────────────────────────────
# Each row: (scope_json, value, expected_allowed). resolve_dns_expansion is pinned OFF for
# any IP-under-domain row so the parity check is deterministic and does no DNS I/O.
_PARITY = [
    # canonical keys
    ({"domains": ["acme.com"]}, "www.acme.com", True),
    ({"domains": ["acme.com"]}, "evil.com", False),
    ({"cidrs": ["10.0.0.0/24"]}, "10.0.0.5", True),
    ({"cidrs": ["10.0.0.0/24"]}, "10.0.1.5", False),
    ({"ips": ["172.16.0.5"]}, "172.16.0.5", True),
    ({"ips": ["172.16.0.5"]}, "172.16.0.6", False),
    # alias keys read identically by both engines
    ({"in_scope": ["acme.com"]}, "api.acme.com", True),
    ({"in_scope": ["acme.com"]}, "notacme.com", False),
    ({"hosts": ["acme.com"], "networks": ["10.0.0.0/24"]}, "10.0.0.9", True),
    ({"hosts": ["acme.com"]}, "shop.acme.com", True),
    # deny always wins in BOTH engines, even under an in-scope suffix
    ({"domains": ["acme.com"], "out_of_scope": ["legacy.acme.com"]}, "legacy.acme.com", False),
    ({"domains": ["acme.com"], "deny": ["legacy.acme.com"]}, "app.acme.com", True),
    # empty scope → fail closed for a real target in both engines
    ({}, "anything.com", False),
    ({}, "8.8.8.8", False),
    # domain-only scope must not admit an arbitrary IP in either engine
    ({"domains": ["acme.com"], "resolve_dns_expansion": False}, "5.5.5.5", False),
]


@pytest.mark.parametrize("scope_json,value,expected", _PARITY)
def test_funnel_and_command_gate_agree(scope_json, value, expected):
    # Funnel gate (no fallback so both engines read the identical scope).
    funnel = ScopeGate.from_engagement(scope_json).allows(value)
    # Command gate, value-level module helper (fail-closed default).
    module = value_allows(value, scope_json)
    # Command gate, full command path.
    command = check_scope(f"nmap {value}", scope_json).allowed
    assert funnel == expected, f"funnel disagreed for {value} under {scope_json}"
    assert module == expected, f"module allows() disagreed for {value} under {scope_json}"
    assert command == expected, f"check_scope disagreed for {value} under {scope_json}"


# ── (b) funnel fail-closed on empty scope ─────────────────────────────────────

def test_empty_scope_denies_in_funnel():
    g = ScopeGate.from_engagement({})
    assert not g.enforced
    assert not g.allows("target.example")
    assert not g.allows("1.2.3.4")


def test_empty_string_scope_denies_in_funnel():
    g = ScopeGate.from_engagement("")
    assert not g.enforced
    assert not g.allows("target.example")


# ── (c) domain-only scope rejects an arbitrary out-of-scope IP ────────────────

def test_domain_only_scope_rejects_arbitrary_ip():
    g = ScopeGate.from_engagement({"domains": ["acme.com"], "resolve_dns_expansion": False})
    assert g.enforced
    assert g.allows("www.acme.com")
    assert not g.allows("5.5.5.5")          # the old IP-lenient branch is gone


# ── (d) command gate honors the deny-list (was blind to it) ───────────────────

def test_check_scope_blocks_denied_host_under_in_scope_suffix():
    scope = {"domains": ["corp.com"], "out_of_scope": ["legacy.corp.com"]}
    # In-scope sibling still allowed.
    assert check_scope("nmap app.corp.com", scope).allowed is True
    # Denied host blocked even though it is under the in-scope suffix corp.com.
    res = check_scope("nmap legacy.corp.com", scope)
    assert res.allowed is False
    assert "legacy.corp.com" in res.blocked_targets


def test_check_scope_blocks_denied_cidr():
    scope = {"cidrs": ["10.0.0.0/8"], "deny": ["10.9.9.0/24"]}
    assert check_scope("nmap 10.1.1.1", scope).allowed is True
    res = check_scope("nmap 10.9.9.9", scope)
    assert res.allowed is False
    assert "10.9.9.9" in res.blocked_targets


# ── (e) explicit fallback self-authorizes itself but not its neighbors ────────

def test_fallback_domain_self_authorizes_only_itself():
    g = ScopeGate.from_engagement({}, fallback_target="https://shop.acme.com/")
    assert g.enforced
    assert g.allows("shop.acme.com")
    assert g.allows("api.shop.acme.com")     # subdomain of the authorized target
    assert not g.allows("other.com")


def test_fallback_ip_self_authorizes_only_itself():
    g = ScopeGate.from_engagement({}, fallback_target="203.0.113.7")
    assert g.enforced
    assert g.allows("203.0.113.7")
    assert not g.allows("203.0.113.8")       # neighbor NOT authorized
    assert not g.allows("evil.com")


def test_fallback_ignored_once_scope_is_configured():
    # A real scope is authoritative; the fallback must not widen it.
    g = ScopeGate.from_engagement({"domains": ["acme.com"]}, fallback_target="8.8.8.8")
    assert not g.allows("8.8.8.8")
    assert g.allows("acme.com")


# ── (f) local-op invariant: no-network-target command allowed under empty scope ─

def test_no_target_command_allowed_under_empty_scope():
    # The command gate's no-target local-op path is SEPARATE from unconfigured-scope and must
    # stay allowed — autopilot/report local steps emit no network target.
    assert check_scope("python3 generate_report.py", {}).allowed is True
    assert check_scope("ls -la", {}).allowed is True


def test_no_target_command_allowed_unattended_under_empty_scope():
    # Same invariant on the unattended path — a local step must not be blocked as "out of scope".
    assert check_scope("python3 report.py", {}, unattended=True).allowed is True


# ── (g) bare-IP scope entries (no /mask) classify as hosts, not domains ────────

def test_bare_ip_deny_inside_in_scope_cidr_is_blocked():
    """A bare-IP out_of_scope carve-out (no /mask) inside an in-scope CIDR must be denied — the
    deny-wins invariant. Regression: it used to route to deny_domains (never consulted for IP
    values), so the excluded host was silently scanned."""
    scope = {"cidrs": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.5"]}
    assert check_scope("nmap 10.0.0.5", scope).allowed is False       # explicitly excluded
    assert check_scope("nmap 10.0.0.9", scope).allowed is True        # neighbor still in scope
    # the funnel gate agrees (delegates to the same engine)
    assert ScopeGate.from_engagement(scope).allows("10.0.0.5") is False
    assert ScopeGate.from_engagement(scope).allows("10.0.0.9") is True


def test_bare_in_scope_ip_allowed_even_with_dns_expansion_off():
    """A bare in-scope IP must be authorized by exact membership, not by DNS resolving the IP
    literal to itself — so hardening with resolve_dns_expansion:false must NOT deny it."""
    scope = {"in_scope": ["203.0.113.7"], "resolve_dns_expansion": False}
    assert value_allows("203.0.113.7", scope) is True
    assert check_scope("nmap 203.0.113.7", scope).allowed is True
    assert check_scope("nmap 203.0.113.8", scope).allowed is False    # neighbor not in scope


def test_ipv6_host_matches_in_both_gates():
    """_clean_host must not clip an IPv6 literal at the first colon; the funnel and command gate
    must agree on an in-scope IPv6 CIDR."""
    scope = {"cidrs": ["2001:db8::/32"]}
    assert ScopeGate.from_engagement(scope).allows("2001:db8::1") is True
    assert check_scope("nmap 2001:db8::1", scope).allowed is True
    assert ScopeGate.from_engagement(scope).allows("2001:dead::1") is False
