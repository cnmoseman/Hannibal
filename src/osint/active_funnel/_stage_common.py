"""Shared helpers for the active-recon funnel stage runners.

The stealth-governor slot wrapper, targeted-cohort selection, batched-probe
pacing/budget math, Retry-After parsing, the injected-callable type aliases, and
the chunk/timeout constants — the primitives every stage runner builds on. Kept
dependency-light (model + governor only) so the split-out stage modules can
import from here without a cycle back through stages.py.
"""
from __future__ import annotations

from typing import Awaitable, Callable, Iterable, Optional

from src.osint.active_funnel.governor import StealthGovernor, to_tool_flags
from src.osint.active_funnel.model import Funnel, Node, Stage


Resolve = Callable[[str], Awaitable[Optional[str]]]
Fetch = Callable[[str], Awaitable[tuple[int, dict]]]
Capture = Callable[[str, list[str]], Awaitable[dict]]
Fingerprint = Callable[["Node"], Awaitable[dict]]
ShodanLookup = Callable[[str], Awaitable[dict]]
NetResolve = Callable[[str], Awaitable[dict]]      # ip -> {asn, org, ...} (Team Cymru)


async def _guarded(governor: Optional[StealthGovernor], host: str, coro_factory):
    """Run a probe inside the governor's rate/concurrency slot when one is supplied."""
    if governor is None:
        return await coro_factory()
    async with governor.slot(host):
        return await coro_factory()


def _targeted_cohort(funnel: Funnel, stage: Stage, only: Iterable[str]) -> list[Node]:
    """Node set for a per-host stage run scoped to an explicit `only` list (the "Run step on N
    selected" toolbar action): EVERY selected, still-alive host, regardless of how far it has
    progressed — first reinstating any selected host this stage previously dropped so it gets a
    fresh verdict. The operator hand-picked these hosts and asked to run THIS step on them, so it
    runs on all of them — e.g. Liveness directly on freshly-seeded hosts, skipping Resolve. Each
    runner advances a not-yet-past node on pass and (via its stage-order guard) only eliminates a
    node that hasn't already passed this stage, so a re-run never drops a host with downstream work."""
    only_set = {v for v in only}
    for n in funnel.eliminated_at(stage):
        if n.value in only_set:
            n.reinstate()
    return [n for n in funnel.alive_nodes() if n.value in only_set]


# Liveness runs the batched probe in chunks of this many hosts, so results stream to the
# dashboard and one chunk's timeout can't dump the whole cohort to the slow per-host path.
_LIVENESS_CHUNK = 100

# Visual screenshots per gowitness invocation — one headless Chrome per host, so this bounds
# a single run's size + failure blast radius on a huge cohort (concurrency is --threads).
_VISUAL_CHUNK = 150

# Per-host cap when re-verifying a host the batched probe omitted (https + http attempt).
# Bounds the worst case so a cohort of firewalled hosts can't crawl, while still giving a
# real host that httpx dropped (http-only / JA3-WAF / slow) a genuine second chance.
_REPROBE_TIMEOUT = 15.0


def _probe_pacing(governor: Optional[StealthGovernor], n_hosts: int,
                  *, ops_per_host: float = 2.0) -> tuple[list[str], float]:
    """(extra_flags, timeout) for a batched httpx pass under the active stealth profile.

    Applies the profile's rate/concurrency caps so the loudest fan-out honors the stealth
    dial, AND scales the subprocess timeout to the paced duration so a strict profile over a
    big cohort doesn't hit a fixed cap, get killed, and drop to the slow per-host fallback.
    `ops_per_host` models the real requests each host costs — ~2 for the liveness pass
    (`-no-fallback` probes both schemes) and higher for enrichment (TLS grab + favicon + JARM
    + tech-detect). The budget is the MAX of two bounds: rate-bound (alive hosts throttled by
    the rate limit) and timeout-bound (DEAD/filtered hosts never hit the rate limit — each
    attempt just waits out the per-request timeout, so the batch is capped by concurrency ×
    timeout). A re-run over a mostly-dead cohort is timeout-bound, which the old rate-only
    formula under-budgeted → spurious 'fast probe timed out' → drop to the even slower fallback."""
    from src.osint.active_funnel.probe import _LIVENESS_REQ_TIMEOUT

    def est(rps: float, concurrency: float) -> float:
        rate_bound = n_hosts * ops_per_host / rps
        timeout_bound = n_hosts * ops_per_host * _LIVENESS_REQ_TIMEOUT / max(1.0, concurrency)
        return max(300.0, min(7200.0, max(rate_bound, timeout_bound) * 1.8 + 60.0))
    if governor is None:
        return [], est(4.0, 8.0)
    profile = governor.profile
    from src.osint import egress
    # One egress proxy for this whole batched invocation (per-invocation rotation; the batch
    # shares an IP — full per-host distribution of the batch would need host sharding).
    flags = to_tool_flags(profile, "httpx-toolkit", proxy=egress.next_proxy())
    rps = max(1.0, profile.global_rpm / 60.0)
    return flags, est(rps, profile.max_concurrency)


def _retry_after_seconds(headers) -> Optional[float]:
    """Parse a Retry-After response header into seconds (delta form only; an HTTP-date form
    is ignored — best-effort). Returns None when absent/unparseable."""
    if not headers:
        return None
    try:
        raw = headers.get("retry-after") or headers.get("Retry-After")
    except AttributeError:
        return None
    if raw is None:
        return None
    try:
        return max(0.0, float(str(raw).strip()))
    except (TypeError, ValueError):
        return None
