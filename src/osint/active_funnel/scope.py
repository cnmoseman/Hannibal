"""Scope gate — the single authorization chokepoint for active recon.

Before the funnel touches anything, every host/IP is checked against the engagement's
authorized scope: in-scope domain suffixes + CIDRs, minus an explicit deny-list that
always wins (carve-outs like "all of corp.com EXCEPT legacy.corp.com"). Out-of-scope
nodes are recorded for awareness but never advanced.

FAIL-CLOSED: when no structured scope is defined the gate DENIES rather than allowing
everything — an unconfigured scope is exactly the dangerous case, so autonomous recon must
not run wide open. The one carve-out is an explicit `fallback_target`: a single value the
operator named for THIS run (domain or bare IP) self-authorizes itself (and only itself),
which keeps a single-target Surus/seed/add-targets run working.

This is a thin adapter over the canonical engine in src/safeguards/scope_gate.py so both the
command gate and the funnel read one scope identically (an IP checked under a domain-only
scope may consult the canonical gate's opt-in, timeout-bounded, cached DNS expansion).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from src.safeguards.scope_gate import Scope, _clean_host, parse_scope

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass
class ScopeGate:
    """Adapter that delegates every decision to a canonical Scope."""
    scope: Scope

    @property
    def enforced(self) -> bool:
        """True once any in-scope rule exists. False = unconfigured → fail-closed (deny)."""
        return self.scope.enforced

    @classmethod
    def from_engagement(cls, scope_json: Any, fallback_target: str = "") -> "ScopeGate":
        """Build the canonical Scope from the engagement's scope_json (canonical keys AND
        aliases in_scope/hosts/out_of_scope/deny), then self-authorize a single explicit
        fallback_target when nothing structured was configured: a domain seeds domains, a
        bare IP seeds extra_ips — so exactly that operator-named target (and only it) is
        authorized, never its neighbors."""
        scope = parse_scope(scope_json)
        if not scope.enforced and fallback_target:
            t = _clean_host(fallback_target)
            if t:
                if _IPV4.match(t):
                    scope.extra_ips.append(t)
                else:
                    scope.domains.append(t)
        return cls(scope)

    def allows(self, value: str) -> bool:
        """True if `value` (host or IP) is in authorized scope. Deny-wins, then fail-closed
        when the scope is unconfigured, then in-scope membership — all via the canonical
        Scope so the funnel and command gate never diverge.

        Cost note: a hostname check is pure (suffix/CIDR match, no I/O). The ONLY I/O path is an
        IP value under a domain-only scope with `resolve_dns_expansion` on — it may resolve the
        scope domains to see if the IP is one they point at. That lookup is per-domain memoized
        (TTL cache) and 1.5s timeout-bounded in a daemon thread, so across a hot per-host loop it
        costs at most one bounded lookup per scope domain, then cache hits — not a per-host query."""
        return self.scope.allows(_clean_host(value))
