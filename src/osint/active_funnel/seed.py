"""Seed the funnel from an engagement's passive OSINT findings.

Passive runs persist their per-check findings as a list of events in
`osint_runs.findings_json` (each ``{"check": ..., "data": {...}}``). This module pulls
every hostname and IP those events discovered into the two flat lists the funnel seeds
from. Defensive: unknown/oddly-shaped events are skipped, never fatal — it runs over
whatever a given engagement happened to gather.
"""
from __future__ import annotations

import ipaddress
import re

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
# A hostname label.label.tld — at least two labels, letters/digits/hyphens.
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]+(?:\.[a-z0-9-]+)+$", re.I)

# data-dict keys whose values are lists of hosts (bare strings or {"host": ...} dicts).
_HOST_LIST_KEYS = ("subdomains", "unique_names", "hosts", "nodes")
# keys whose value is a single host/ip string.
_HOST_SCALAR_KEYS = ("host", "hostname", "domain", "fqdn")
_IP_SCALAR_KEYS = ("ip", "address", "ipv4")

# Passive checks whose hosts must NOT seed the funnel. dnstwist yields typosquat /
# lookalike domains the target does NOT own — scanning them would hit third parties —
# so they are surfaced for takedown reporting only, never migrated into active recon.
_EXCLUDED_CHECKS = {"dnstwist"}


def _is_private_ip(ip: str) -> bool:
    """True for non-routable address space that must never be scanned: RFC 1918 private,
    loopback, link-local, CGNAT-shared (100.64/10), documentation, benchmarking, multicast
    and reserved ranges, plus their IPv6 equivalents. `ipaddress` classifies all of these;
    anything unparseable is treated as non-private (left to the caller's own validation)."""
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (obj.is_private or obj.is_loopback or obj.is_link_local
            or obj.is_multicast or obj.is_reserved or obj.is_unspecified)


def _clean_host(h: str) -> str:
    h = (h or "").strip().lower().rstrip(".")
    if h.startswith("http"):
        h = h.split("//", 1)[-1]
    h = h.split("/")[0].split(":")[0]
    return h


def _add(value: str, hosts: set[str], ips: set[str], private: set[str]) -> None:
    v = (value or "").strip()
    if not v:
        return
    if _IPV4.match(v):
        (private if _is_private_ip(v) else ips).add(v)   # private IPs go to the tally, not the scan
        return
    h = _clean_host(v)
    if _HOSTNAME.match(h):
        hosts.add(h)


def _harvest(obj, hosts: set[str], ips: set[str], private: set[str], depth: int = 0) -> None:
    """Walk a finding's data and collect hostnames + IPs from the known key shapes."""
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if kl in _IP_SCALAR_KEYS and isinstance(v, str):
                _add(v, hosts, ips, private)
            elif kl in _HOST_SCALAR_KEYS and isinstance(v, str):
                _add(v, hosts, ips, private)
            elif kl in _HOST_LIST_KEYS and isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        _add(item, hosts, ips, private)
                    elif isinstance(item, dict):
                        _harvest(item, hosts, ips, private, depth + 1)
            elif isinstance(v, (dict, list)):
                _harvest(v, hosts, ips, private, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _harvest(item, hosts, ips, private, depth + 1)


def surface_from_events(events: list[dict]) -> tuple[list[str], list[str], list[str]]:
    """Extract (hosts, ips, private_ips) from a passive run's findings_json events, sorted +
    deduped. Lookalike/typosquat sources (`_EXCLUDED_CHECKS`) are skipped entirely, and
    private / non-routable IPs are diverted into their own tally rather than seeded."""
    hosts: set[str] = set()
    ips: set[str] = set()
    private: set[str] = set()
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("check", "")).lower() in _EXCLUDED_CHECKS:
            continue
        data = ev.get("data")
        if isinstance(data, dict):
            _harvest(data, hosts, ips, private)
    return sorted(hosts), sorted(ips), sorted(private)


def surface_from_lines(text: str) -> tuple[list[str], list[str], list[str], list[str]]:
    """Parse a pasted/dropped list of hosts + IPs into (hosts, ips, invalid, private_ips).

    Tokens may be separated by any mix of newlines, commas, spaces, or semicolons
    (so a raw scope list, a CSV, or a one-per-line file all work). Uses the same
    IP/hostname classification as passive seeding; tokens that are neither a valid
    IPv4 nor a hostname are returned in `invalid` so the UI can flag them, and private /
    non-routable IPs are diverted into `private_ips` so they are counted but never scanned."""
    hosts: set[str] = set()
    ips: set[str] = set()
    private: set[str] = set()
    invalid: list[str] = []
    for tok in re.split(r"[\s,;]+", text or ""):
        tok = tok.strip()
        if not tok:
            continue
        if _IPV4.match(tok):
            # Validate octet ranges (the shared regex accepts 999.999.x) — manual
            # input is operator-typed, so reject a malformed address rather than scan it.
            try:
                ipaddress.ip_address(tok)
            except ValueError:
                invalid.append(tok)
                continue
            (private if _is_private_ip(tok) else ips).add(tok)   # private → tally, not scan
            continue
        h = _clean_host(tok)
        if _HOSTNAME.match(h):
            hosts.add(h)
        else:
            invalid.append(tok)
    return sorted(hosts), sorted(ips), invalid, sorted(private)
