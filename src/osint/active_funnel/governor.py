"""StealthGovernor — one 'stealth profile' dial that governs the whole active sweep.

The existing HostThrottle paces requests to a SINGLE host. That's not enough when you
fan out across hundreds of hosts: each host stays polite but the AGGREGATE traffic
from your one egress IP spikes and lights up the target's SOC. The governor adds the
missing global controls — a requests/min budget and a concurrency cap across the whole
engagement — on top of per-host pacing, and translates the same profile into flags for
the CLI tools (nuclei/ffuf/httpx/gowitness) so one dial reprograms everything.

The pacing math is a pure function (`plan_wait`) so it's unit-testable without sleeping;
the async `slot()` wrapper is the thin real-clock layer around it.
"""
from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class StealthProfile:
    name: str
    global_rpm: int          # max requests/min across the WHOLE engagement
    max_concurrency: int     # max hosts in flight simultaneously
    per_host_gap: float      # min seconds between requests to the SAME host
    jitter_hi: float         # upper bound on the random extra delay added to each wait


# nmap-style tiers. The primary dial; advanced users can override individual knobs.
PROFILES: dict[str, StealthProfile] = {
    "paranoid":   StealthProfile("paranoid",   global_rpm=30,   max_concurrency=2,  per_host_gap=3.0, jitter_hi=2.0),
    "sneaky":     StealthProfile("sneaky",     global_rpm=90,   max_concurrency=4,  per_host_gap=1.5, jitter_hi=1.2),
    "polite":     StealthProfile("polite",     global_rpm=240,  max_concurrency=8,  per_host_gap=0.6, jitter_hi=0.6),
    "normal":     StealthProfile("normal",     global_rpm=600,  max_concurrency=16, per_host_gap=0.3, jitter_hi=0.3),
    "aggressive": StealthProfile("aggressive", global_rpm=1800, max_concurrency=40, per_host_gap=0.0, jitter_hi=0.1),
}

DEFAULT_PROFILE = "polite"

# Profiles quiet enough that a multi-port nmap fan-out — a classic IDS / GreyNoise port-scan
# signature (detection fires on the fan-out + the failed-connection/RST ratio) — isn't worth its
# detection cost. On these the liveness pre-filter goes PASSIVE (Shodan InternetDB, zero packets).
# `polite` and up use the active nmap pre-filter (polite = nmap's own gentle -T2 template), so
# `polite` is the FIRST active tier above the fully-passive paranoid/sneaky. See stages.run_liveness.
STEALTHY_PROFILES = frozenset({"paranoid", "sneaky"})


def get_profile(name: str) -> StealthProfile:
    """Resolve a profile by name, falling back to the default for unknown names."""
    return PROFILES.get(name, PROFILES[DEFAULT_PROFILE])


def plan_wait(profile: StealthProfile, *, now: float, last_host_ts: float,
              last_global_ts: float, backoff: float = 1.0) -> float:
    """Pure pacing decision: seconds to sleep before the next request may go out.

    Enforces BOTH the per-host gap (time since this host was last hit) and the global
    rate budget (time since ANY request went out, from global_rpm). `backoff` (>=1)
    stretches both gaps when the target has started pushing back (403/429). Returns 0
    when a request may fire immediately. Deterministic — no jitter here; the caller
    adds jitter so this stays testable."""
    per_host = max(0.0, profile.per_host_gap * backoff - (now - last_host_ts))
    global_gap = (60.0 / profile.global_rpm) * backoff if profile.global_rpm > 0 else 0.0
    global_wait = max(0.0, global_gap - (now - last_global_ts))
    return max(per_host, global_wait)


def estimate_seconds(profile: StealthProfile, requests: int, hosts: int) -> float:
    """Rough footprint estimate for the confirm dialog: how long `requests` across
    `hosts` will take under this profile. Bounded by whichever is the tighter of the
    global rate budget and the per-host serialized pacing."""
    if requests <= 0:
        return 0.0
    by_rate = requests / (profile.global_rpm / 60.0) if profile.global_rpm > 0 else 0.0
    per_host_reqs = requests / max(1, hosts)
    by_host = per_host_reqs * profile.per_host_gap
    return round(max(by_rate, by_host), 1)


def _proxy_flag(tool: str, proxy: str) -> list[str]:
    """The egress-proxy flag for a CLI tool. ffuf uses -x; nuclei/httpx use -proxy. gowitness's
    proxy flag varies by version, so it's omitted until verified on the target host — a bad
    flag would abort the whole run."""
    if tool == "ffuf":
        return ["-x", proxy]
    if tool in ("nuclei", "httpx", "httpx-toolkit"):
        return ["-proxy", proxy]
    return []


def to_tool_flags(profile: StealthProfile, tool: str, *, proxy: str | None = None) -> list[str]:
    """Translate the profile into rate/concurrency flags for a CLI tool, so the stealth
    dial reprograms nuclei/ffuf/httpx/gowitness too. `proxy` (from the egress pool) appends
    the tool's proxy flag for distributed egress. Unknown tools get []."""
    conc = profile.max_concurrency
    delay_ms = int(profile.per_host_gap * 1000)
    flags: list[str] = []
    if tool == "nuclei":
        flags = ["-rate-limit", str(profile.global_rpm), "-c", str(conc)]
    elif tool == "ffuf":
        flags = ["-rate", str(profile.global_rpm), "-t", str(conc)]
        if profile.per_host_gap:
            flags += ["-p", f"{profile.per_host_gap:g}"]
    elif tool in ("httpx", "httpx-toolkit"):
        # Use the per-MINUTE rate flag so a profile whose rpm isn't a clean multiple of 60
        # (sneaky=90, paranoid=30) paces at its true rate — the per-second `-rl` floored
        # 90→1/s, making sneaky run ~1.5× slower and risk hitting the batch timeout.
        flags = ["-rlm", str(profile.global_rpm), "-threads", str(conc)]
        if delay_ms:
            flags += ["-delay", f"{delay_ms}ms"]
    elif tool == "gowitness":
        flags = ["--threads", str(conc)]
    else:
        return []
    if proxy:
        flags += _proxy_flag(tool, proxy)
    return flags


_VISUAL_MAX_THREADS = 8   # cap gowitness concurrency — one headless Chrome per thread (memory)


def visual_threads(profile: StealthProfile) -> int:
    """gowitness concurrency for the Visual stage under `profile`: the profile's
    concurrency, capped so a loud profile can't spawn too many headless Chromes and OOM
    the box. The stealthy end (paranoid=2, sneaky=4) is honored precisely."""
    return max(1, min(profile.max_concurrency, _VISUAL_MAX_THREADS))


class StealthGovernor:
    """Async gate every outbound request passes through. Caps global concurrency,
    enforces the per-host + global rate budget, and adaptively backs off when the
    target starts blocking. One instance per active run.

        gov = StealthGovernor(get_profile("polite"))
        async with gov.slot(host):
            await client.get(url)
        # on a block signal:
        gov.note_block(host)
    """

    def __init__(self, profile: StealthProfile) -> None:
        self.profile = profile
        self._sem = asyncio.Semaphore(profile.max_concurrency)
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._last_host: dict[str, float] = {}
        self._last_global: float = 0.0
        self._backoff: float = 1.0
        self._hold_until: float = 0.0    # honor a server Retry-After: no request fires before this
        self.sent = 0            # footprint accounting
        self.blocks = 0

    def note_block(self, host: str, retry_after: float | None = None) -> None:
        """Record a 403/429/WAF challenge — grow the backoff so we slow down (capped). If the
        server sent a Retry-After, hold the WHOLE sweep until it elapses (it's an explicit
        'come back later' — ignoring it is the fastest way to get the egress IP blocked)."""
        self.blocks += 1
        self._backoff = min(self._backoff * 1.5, 8.0)
        if retry_after and retry_after > 0:
            self._hold_until = max(self._hold_until, time.monotonic() + min(retry_after, 300.0))

    def note_ok(self) -> None:
        """A clean response — decay the backoff gently back toward normal pacing, so a couple
        of early blocks don't leave the rest of the sweep crawling at max backoff forever."""
        if self._backoff > 1.0:
            self._backoff = max(1.0, self._backoff * 0.9)

    def slot(self, host: str):
        return _GovSlot(self, host)


class _GovSlot:
    def __init__(self, gov: StealthGovernor, host: str) -> None:
        self._g = gov
        self._host = host

    async def __aenter__(self):
        await self._g._sem.acquire()
        lock = self._g._host_locks.setdefault(self._host, asyncio.Lock())
        await lock.acquire()
        now = time.monotonic()
        wait = plan_wait(
            self._g.profile, now=now,
            last_host_ts=self._g._last_host.get(self._host, 0.0),
            last_global_ts=self._g._last_global, backoff=self._g._backoff,
        )
        wait = max(wait, self._g._hold_until - now)   # a server Retry-After overrides pacing
        if wait > 0:
            await asyncio.sleep(wait + random.uniform(0.0, self._g.profile.jitter_hi))
        return self

    async def __aexit__(self, *exc):
        t = time.monotonic()
        self._g._last_host[self._host] = t
        self._g._last_global = t
        self._g.sent += 1
        self._g._host_locks[self._host].release()
        self._g._sem.release()
        return False
