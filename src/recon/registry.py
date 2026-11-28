"""Recon run registry types — the process-local `ReconRun` state, the thread-safe `ReconManager`
registry, and the `ReconRunActive` contention error. Split out of src.recon.manager (which
re-exports them and owns the process-wide singleton + the run lifecycle) to keep that module small.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from src.osint.active_funnel.model import Stage
from src.recon.autonomy import Autonomy
from src.recon.caps import CapTracker


@dataclass
class ReconRun:
    """Process-local state for one active recon run. `reached` is the furthest funnel stage the
    cohort has passed — the resume point handed back to the driver as `from_stage`."""
    run_id: str
    engagement_id: str
    level: Autonomy
    select_top_n: int
    target: str = ""          # operator-named target; drives the passive-seed FRONT phase
    reached: Stage | None = None
    status: str = "running"   # running | paused | done | failed | halted | expired | capped
    cap: str | None = None    # which run cap ended the run (time | hosts | requests | failures) when 'capped'
    seeded: bool = False      # passive FRONT phase has run — don't re-sweep on resume (even if 0 seeded)
    passive_only: bool = False  # ReconRunner "autonomous passive" mode: run the passive FRONT phase
                                # (seed + attribution) and finish — NEVER enter the active funnel (R2)
    # Monotonic timestamp of the last sign of life (creation, then every emitted frame). The TTL
    # reaper uses it to tell a live run — which bumps this on each node/stage emit, so it stays well
    # inside the TTL — from an abandoned one (POSTed-never-driven, or a dropped socket) that goes cold.
    last_activity: float = field(default_factory=time.monotonic)
    # The run's stop/budget caps + their meter (ADR R6, src.recon.caps). The time cap counts only
    # time spent driving (inside drive/advance) — never time paused awaiting the operator.
    tracker: CapTracker = field(default_factory=CapTracker)
    # approve-each: the (stage value, node value) probes the operator has approved and that have run,
    # so a host is never offered twice and a stage always terminates (src.recon.driver.pending_probes).
    probed: set[tuple[str, str]] = field(default_factory=set)


class ReconManager:
    """Thread-safe registry of active recon runs (process-local, like autopilot's RunManager)."""

    def __init__(self) -> None:
        self._runs: dict[str, ReconRun] = {}
        self._lock = threading.RLock()

    def register(self, run: ReconRun) -> None:
        with self._lock:
            self._runs[run.run_id] = run

    def get(self, run_id: str) -> ReconRun | None:
        with self._lock:
            return self._runs.get(run_id)

    def remove(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)

    def active_for(self, engagement_id: str) -> ReconRun | None:
        """The registered run for `engagement_id`, or None. Terminal runs are pruned on completion,
        so any registered run is still active (running/paused). The funnel is per-engagement, so the
        start route uses this to refuse a second concurrent run that would race on the same funnel."""
        with self._lock:
            return next((r for r in self._runs.values() if r.engagement_id == engagement_id), None)

    def register_exclusive(self, run: ReconRun) -> ReconRun | None:
        """ATOMICALLY register `run` iff no run is active for its engagement. Returns None on success
        (registered); on contention returns the EXISTING active run WITHOUT registering `run` — so
        the caller names a real, registered run in its 409, all decided under ONE lock (no out-of-lock
        re-lookup that could race the active run finishing and surface a never-registered id). Only
        the in-memory dict op runs under the lock (NO DB/I/O), so the event loop's get()/active_for()
        never contend with a blocking call. The caller creates the record around this reserve and
        rolls back on a record-create failure, so two concurrent starts can't both pass the guard."""
        with self._lock:
            existing = self.active_for(run.engagement_id)
            if existing is not None:
                return existing
            self._runs[run.run_id] = run
            return None


class ReconRunActive(RuntimeError):
    """Raised by start_recon_run when a run is already active for the engagement (one per engagement
    — the funnel is shared). Carries the active run's id so the start route's 409 can name the run to
    halt, giving the operator a recovery path instead of a wedged engagement."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        super().__init__(f"a recon run ({run_id}) is already active for this engagement")
