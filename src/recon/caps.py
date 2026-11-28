"""Stop / budget caps for a recon run (PRD "Control / stop", ADR R6).

Pure policy + a small per-run meter. Five caps end a run cleanly with status 'capped':

    cap        what it bounds                                           checked
    time       seconds the run has spent DRIVING (inside drive/         before every stage, and as a
               advance). Time paused awaiting the operator does NOT     deadline on in-flight work
               count — an abandoned paused run is the TTL reaper's job
    hosts      alive funnel nodes (hosts + IPs) carried into the        before every stage / pause
               active funnel
    requests   the run's active footprint (see "Footprint unit")        before every stage, before each
                                                                        batched pass, after each probe event
    failures   consecutive failure signals with no passing probe in     after each probe event
               between (see `CapTracker.observe`)
    api_calls  audited external calls made by the PASSIVE front phase   before each such call
               (see "Passive budget unit")

Every cap is ALWAYS on: each value is clamped into a finite range with a floor of at least 1, so
there is no "0 = unlimited" escape hatch — a cap can only make a run stricter. Nothing here talks
to the scope gate, the oath check or the StealthGovernor; the caps sit in front of them and only
ever stop a run earlier.

Footprint unit (`requests`) — the sum of two counts:
  * every request that passes through a StealthGovernor slot (the governor's `sent` counter):
    RESOLVE's DNS lookups, LIVENESS's per-host re-probes, FINGERPRINT's per-host fetches; and
  * ONE per host handed to each BATCHED pass, which the governor does not meter: the LIVENESS batch
    probe (web-port pre-filter + httpx), the FINGERPRINT enrichment batch and the VISUAL screenshot
    batch. This is an approximation — one host in a batch can cost several packets (several ports,
    both schemes) or none (pre-filtered out) — charged BEFORE the batch runs, so a batch that
    would overrun the budget is never started.
Governor-metered requests are checked after each probe result, so in-flight requests can overshoot
by up to the profile's concurrency. The funnel's own cumulative footprint meter
(`Funnel.total_requests`) is unchanged: it still counts governor requests only.

Passive budget unit (`api_calls`) — one per call that reaches the OSINT audit choke point
(src.osint.audit_exec) during the run's passive front phase (seed sweep + owner attribution): each
keyed/enrichment API call recorded via `record_api_call`, each keyless lookup counted via `count_call`
(DoH, crt.sh, RDAP, ARIN, SEC, Wayback, …; tests/test_recon_passive_budget_coverage.py guards that
every outbound request in the sweep is counted) and each recon tool subprocess spawned via
`create_subprocess_exec`. A subprocess counts as ONE however many requests the tool makes; lookups
through the system DNS resolver are not counted. A call over budget is
REFUSED before it is made (the choke point raises), and the run ends 'capped' when the phase returns.
"""
from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

DEFAULT_TIME_CAP_SECS = 3600          # one hour of run (driving) time
MIN_TIME_CAP_SECS, MAX_TIME_CAP_SECS = 60, 86_400
DEFAULT_MAX_HOSTS = 500
MIN_MAX_HOSTS, MAX_MAX_HOSTS = 1, 10_000
DEFAULT_MAX_REQUESTS = 5000
MIN_MAX_REQUESTS, MAX_MAX_REQUESTS = 1, 1_000_000
DEFAULT_MAX_CONSECUTIVE_FAILURES = 5
MIN_MAX_CONSECUTIVE_FAILURES, MAX_MAX_CONSECUTIVE_FAILURES = 1, 100
DEFAULT_MAX_API_CALLS = 5000   # every DoH / CT / RDAP lookup counts; dnstwist alone can make ~600
MIN_MAX_API_CALLS, MAX_MAX_API_CALLS = 1, 100_000

CAP_TIME = "time"
CAP_HOSTS = "hosts"
CAP_REQUESTS = "requests"
CAP_FAILURES = "failures"
CAP_API_CALLS = "api_calls"


def _clamp(value, lo: int, hi: int, default: int) -> int:
    """Coerce to an int in [lo, hi]; None / non-numeric / bool → `default` (same salvage rule as
    autonomy.clamp_select_top_n, so a garbage config value never fails the config load)."""
    if isinstance(value, bool):
        return default
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


def clamp_time_cap_secs(value) -> int:
    return _clamp(value, MIN_TIME_CAP_SECS, MAX_TIME_CAP_SECS, DEFAULT_TIME_CAP_SECS)


def clamp_max_hosts(value) -> int:
    return _clamp(value, MIN_MAX_HOSTS, MAX_MAX_HOSTS, DEFAULT_MAX_HOSTS)


def clamp_max_requests(value) -> int:
    return _clamp(value, MIN_MAX_REQUESTS, MAX_MAX_REQUESTS, DEFAULT_MAX_REQUESTS)


def clamp_max_consecutive_failures(value) -> int:
    return _clamp(value, MIN_MAX_CONSECUTIVE_FAILURES, MAX_MAX_CONSECUTIVE_FAILURES,
                  DEFAULT_MAX_CONSECUTIVE_FAILURES)


def clamp_max_api_calls(value) -> int:
    return _clamp(value, MIN_MAX_API_CALLS, MAX_MAX_API_CALLS, DEFAULT_MAX_API_CALLS)


@dataclass(frozen=True)
class RunCaps:
    """One run's caps. Build with `RunCaps.of(...)` so every value is clamped."""
    time_cap_secs: int = DEFAULT_TIME_CAP_SECS
    max_hosts: int = DEFAULT_MAX_HOSTS
    max_requests: int = DEFAULT_MAX_REQUESTS
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES
    max_api_calls: int = DEFAULT_MAX_API_CALLS

    @classmethod
    def of(cls, *, time_cap_secs=None, max_hosts=None, max_requests=None,
           max_consecutive_failures=None, max_api_calls=None) -> "RunCaps":
        return cls(
            time_cap_secs=clamp_time_cap_secs(time_cap_secs),
            max_hosts=clamp_max_hosts(max_hosts),
            max_requests=clamp_max_requests(max_requests),
            max_consecutive_failures=clamp_max_consecutive_failures(max_consecutive_failures),
            max_api_calls=clamp_max_api_calls(max_api_calls),
        )

    @classmethod
    def from_config(cls, rc) -> "RunCaps":
        """From a ReconConfig-shaped object (missing attributes fall back to the defaults)."""
        return cls.of(
            time_cap_secs=getattr(rc, "time_cap_secs", None),
            max_hosts=getattr(rc, "max_hosts", None),
            max_requests=getattr(rc, "max_requests", None),
            max_consecutive_failures=getattr(rc, "max_consecutive_failures", None),
            max_api_calls=getattr(rc, "max_api_calls", None),
        )

    def to_dict(self) -> dict:
        return {"time_cap_secs": self.time_cap_secs, "max_hosts": self.max_hosts,
                "max_requests": self.max_requests,
                "max_consecutive_failures": self.max_consecutive_failures,
                "max_api_calls": self.max_api_calls}


class CapExceeded(Exception):
    """A run cap was hit. Carries which cap (`cap`) and an operator-readable `detail`. The run
    manager turns it into the 'capped' terminal state; the driver never swallows it."""

    def __init__(self, cap: str, detail: str) -> None:
        self.cap = cap
        self.detail = detail
        super().__init__(f"recon run capped ({cap}): {detail}")


@dataclass
class CapTracker:
    """Per-run meter for the caps. Process-local, like the ReconRun that owns it."""
    caps: RunCaps = field(default_factory=RunCaps)
    clock: Callable[[], float] = time.monotonic
    driving: float = 0.0       # seconds spent driving in finished drive/advance calls
    requests: int = 0          # footprint so far: folded governor requests + batched-pass hosts
    failure_streak: int = 0    # consecutive failure signals since the last passing probe
    api_calls: int = 0         # audited external calls made by the passive front phase
    api_budget_hit: bool = False   # a passive call was refused for being over budget
    # The governor reused across approve-each per-host probes, so pacing state (last-request
    # timestamps, backoff, Retry-After hold) carries from one approved probe to the next.
    probe_governor: object | None = None
    _since: float | None = None    # clock reading when the current drive/advance call began

    # ── time: only DRIVING time counts ──────────────────────────────────────────
    def begin(self) -> None:
        """A drive/advance call starts: the time-cap clock runs from here until `end`."""
        if self._since is None:
            self._since = self.clock()

    def end(self) -> None:
        """The drive/advance call returned (paused or terminal): stop the time-cap clock."""
        if self._since is not None:
            self.driving += max(0.0, self.clock() - self._since)
            self._since = None

    def elapsed(self) -> float:
        """Seconds this run has spent driving. Time between calls (paused for the operator) is
        not counted."""
        running = self.clock() - self._since if self._since is not None else 0.0
        return self.driving + max(0.0, running)

    def remaining_secs(self) -> float:
        return self.caps.time_cap_secs - self.elapsed()

    def time_exceeded(self) -> CapExceeded:
        return CapExceeded(CAP_TIME, f"time cap of {self.caps.time_cap_secs}s of run time reached")

    # ── checks ──────────────────────────────────────────────────────────────────
    def check_requests(self, in_flight: int = 0) -> None:
        total = self.requests + in_flight
        if total >= self.caps.max_requests:
            raise CapExceeded(
                CAP_REQUESTS,
                f"footprint cap reached: {total} requests counted (cap {self.caps.max_requests})")

    def reserve_batch(self, hosts: int, stage: str) -> None:
        """Charge a BATCHED pass (one per host handed to it) to the footprint budget BEFORE it runs.
        Raises CapExceeded — charging nothing — if the batch would take the run past the cap, so a
        batch that doesn't fit is never started."""
        hosts = max(0, hosts)
        if self.requests + hosts > self.caps.max_requests:
            raise CapExceeded(
                CAP_REQUESTS,
                f"footprint cap: the {stage} batch over {hosts} host(s) would exceed the budget "
                f"({self.requests} of {self.caps.max_requests} already counted)")
        self.requests += hosts

    # ── passive external-API budget ─────────────────────────────────────────────
    def note_api_call(self, kind: str, label: str) -> None:
        """The audit choke point's observer during the passive front phase: count one audited
        external call, or REFUSE it (raise, counting nothing) once the budget is spent. A tool
        that swallows the refusal just loses that call; `check_api_budget` ends the run."""
        if self.api_calls >= self.caps.max_api_calls:
            self.api_budget_hit = True
            raise self.api_budget_exceeded()
        self.api_calls += 1

    def api_budget_exceeded(self) -> CapExceeded:
        return CapExceeded(
            CAP_API_CALLS,
            f"passive API budget spent: {self.api_calls} external calls made "
            f"(cap {self.caps.max_api_calls}); further calls were refused")

    def check_api_budget(self, saved_hosts: int | None = None) -> None:
        """Raise if a passive call was refused for being over budget. `saved_hosts`, when given, is
        the size of the cohort the cut-short sweep left behind: the message then says it is PARTIAL,
        because a later run continues from a saved cohort instead of re-seeding."""
        if self.api_budget_hit:
            exc = self.api_budget_exceeded()
            if saved_hosts is not None:
                exc.detail += (f". The sweep was cut short: {saved_hosts} host(s) were saved and the "
                               "cohort is partial. A later run continues from it without re-seeding; "
                               "raise the budget and run a fresh passive sweep for the full picture")
                exc.args = (f"recon run capped ({exc.cap}): {exc.detail}",)
            raise exc

    def check_stage(self, stage, funnel) -> None:
        """The pre-stage guard the driver calls before it runs OR pauses for any stage. Raises
        CapExceeded if the run is out of time, the cohort is over the host cap, or the footprint
        budget is spent. `stage` is unused today (every stage gets the same checks) but is part of
        the guard signature so a stage-specific cap needs no driver change."""
        if self.remaining_secs() <= 0:
            raise self.time_exceeded()
        alive = sum(1 for n in funnel.nodes.values() if n.alive)
        if alive > self.caps.max_hosts:
            raise CapExceeded(
                CAP_HOSTS,
                f"{alive} hosts would enter the active funnel (cap {self.caps.max_hosts}); "
                f"trim the cohort or raise the cap, then start a new run")
        # SELECT sends no target traffic, so a spent footprint budget must not stop the run on its
        # threshold: the operator still gets to pick hosts from what the run already gathered.
        if getattr(stage, "value", stage) != "select":
            self.check_requests()

    def observe(self, ev: dict, *, sent: int = 0, new_blocks: int = 0) -> None:
        """Account one stage-runner event, then enforce the failure + footprint caps.

        A FAILURE signal is a runner-reported `warning`/`error` event (a tool missing, a probe
        batch that timed out or errored) or a target pushback the StealthGovernor recorded
        (`new_blocks` — 403/429/WAF). A node event with `passed: True` resets the streak. An
        ordinary elimination (`passed: False`: no DNS, no HTTP response) is a normal funnel
        verdict, not a failure, and leaves the streak untouched. `sent` is the in-flight stage's
        governor request count so far (not yet folded into `requests`)."""
        if new_blocks > 0:
            self.failure_streak += new_blocks
        if ev.get("type") in ("warning", "error"):
            self.failure_streak += 1
        elif ev.get("passed") is True and new_blocks <= 0:
            self.failure_streak = 0
        if self.failure_streak >= self.caps.max_consecutive_failures:
            raise CapExceeded(
                CAP_FAILURES,
                f"{self.failure_streak} consecutive failures "
                f"(threshold {self.caps.max_consecutive_failures})")
        self.check_requests(sent)

    def fold(self, sent: int) -> None:
        """Fold a finished stage run's governor request count into the run total."""
        self.requests += max(0, sent)


class MeteredEmit:
    """An emit callable that also carries the run's CapTracker. The run manager hands this to the
    runner factory in place of the bare emit, so the production stage runners can meter governor
    traffic against the caps without changing the injected `build_runners(emit)` seam."""

    def __init__(self, emit: Callable[[dict], Awaitable[None]], tracker: CapTracker) -> None:
        self._emit = emit
        self.tracker = tracker

    async def __call__(self, payload: dict) -> None:
        await self._emit(payload)
