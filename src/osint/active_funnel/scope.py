"""Scope gate — the single authorization chokepoint for active recon.

Before the funnel touches anything, every host/IP is checked against the engagement's
authorized scope: in-scope domain suffixes + CIDRs, minus an explicit deny-list that
always wins (carve-outs like "all of corp.com EXCEPT legacy.corp.com"). Out-of-scope
nodes are recorded for awareness but never advanced.

Deliberately lenient when no structured scope is defined (allow-all) so engagements that
predate the scope schema keep working; enforcement kicks in the moment scope is set.
Pure — no I/O — so it's trivially testable.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
# Keys we accept for each scope dimension (engagement scope_json shapes vary).
_IN_KEYS = ("in_scope", "domains", "targets", "scope", "hosts", "include")
_DENY_KEYS = ("out_of_scope", "deny", "exclude", "excluded", "blacklist")
_CIDR_KEYS = ("cidrs", "networks", "ranges", "ip_ranges")


def _clean(v: str) -> str:
    """Reduce a URL/host to its bare hostname (scheme, path, port stripped)."""
    v = (v or "").strip().lower().rstrip(".")
    if v.startswith("http"):
        v = v.split("//", 1)[-1]
    return v.split("/")[0].split(":")[0]


def _is_cidr(x: str) -> bool:
    if "/" not in x:
        return False
    try:
        ipaddress.ip_network(x.strip(), strict=False)
        return True
    except ValueError:
        return False


def _networks(items: list[str]) -> list[ipaddress._BaseNetwork]:
    out = []
    for it in items:
        try:
            out.append(ipaddress.ip_network(it.strip(), strict=False))
        except ValueError:
            continue
    return out


@dataclass
class ScopeGate:
    domains: list[str] = field(default_factory=list)         # in-scope domain suffixes
    cidrs: list[Any] = field(default_factory=list)           # in-scope networks
    deny_domains: list[str] = field(default_factory=list)
    deny_cidrs: list[Any] = field(default_factory=list)

    @property
    def enforced(self) -> bool:
        """False when no in-scope rules exist → allow-all (back-compat)."""
        return bool(self.domains or self.cidrs)

    @classmethod
    def from_engagement(cls, scope_json: Any, fallback_target: str = "") -> "ScopeGate":
        data: dict = {}
        if isinstance(scope_json, str):
            try:
                data = json.loads(scope_json) if scope_json.strip() else {}
            except (ValueError, TypeError):
                data = {}
        elif isinstance(scope_json, dict):
            data = scope_json

        def _collect(keys) -> list[str]:
            vals: list[str] = []
            for k in keys:
                v = data.get(k)
                if isinstance(v, str):
                    vals.append(v)
                elif isinstance(v, list):
                    vals.extend(str(x) for x in v)
            return vals

        raw_in = _collect(_IN_KEYS)
        raw_cidr = _collect(_CIDR_KEYS)
        raw_deny = _collect(_DENY_KEYS)

        # A CIDR item (parses as a network) is a range; everything else is a domain.
        domains = [_clean(x) for x in raw_in if not _is_cidr(x) and _clean(x)]
        cidrs = _networks([x for x in raw_in if _is_cidr(x)] + raw_cidr)
        deny_domains = [_clean(x) for x in raw_deny if not _is_cidr(x) and _clean(x)]
        deny_cidrs = _networks([x for x in raw_deny if _is_cidr(x)])

        # Fall back to the target's own domain if nothing structured was provided.
        if not domains and not cidrs and fallback_target:
            t = _clean(fallback_target)
            if t and not _IPV4.match(t):
                domains = [t]
        return cls(domains, cidrs, deny_domains, deny_cidrs)

    def _host_in(self, host: str, suffixes: list[str]) -> bool:
        return any(host == d or host.endswith("." + d) for d in suffixes)

    def _ip_in(self, ip: str, nets: list[Any]) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in nets)

    def allows(self, value: str) -> bool:
        """True if `value` (host or IP) is in authorized scope."""
        v = _clean(value)
        is_ip = bool(_IPV4.match(v))
        # Deny always wins.
        if is_ip and self._ip_in(v, self.deny_cidrs):
            return False
        if not is_ip and self._host_in(v, self.deny_domains):
            return False
        if not self.enforced:
            return True                      # no in-scope rules → allow-all
        if is_ip:
            # With CIDRs defined, an IP must fall inside one; without, be lenient
            # (IPs are typically resolved from already-in-scope hosts).
            return self._ip_in(v, self.cidrs) if self.cidrs else True
        return self._host_in(v, self.domains)
