"""Scheduled + incremental re-scan loop — continuous monitoring (W6).

A per-engagement asyncio timer that headlessly RE-RUNS the quiet funnel stages on a cadence,
diffs each host's inventory content-hash, and re-attacks ONLY the hosts that changed (the loud
incremental path). Findings flow through the normal findings-bridge, so a takeover fixed between
scans reconciles to a Command-Post withdrawal with no CP-side change.

SAFETY — this wave carries the biggest hazard (an unattended timer running loud scans):
  * HARD OFF via env ``HANNIBAL_DISABLE_SCHEDULER=1`` — checked at loop start; the loop never
    runs when set. Also honored per-tick.
  * DEFAULT-DISABLED per engagement — a schedule is ``enabled=0`` until the operator turns it on.
  * SCOPE-GATED every tick — the W1 fail-closed ScopeGate must be ``enforced`` or the whole
    rescan is skipped; the loud path additionally filters each host through ``gate.allows``.
  * PACED by the StealthGovernor built from the engagement's stealth profile.
  * INCREMENTAL — only hosts whose content-hash moved trigger the loud per-host / nuclei path.
  * OVERLAP-SAFE — a module inflight/pending lock (mirroring src/rag/store.py's reindex worker)
    so a slow run overrunning its cadence never double-runs an engagement.

The stage-drain and loud runners are injectable so the whole loop is unit-testable with NO
network.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable, Optional

from src.database import get_conn
from src.safeguards import secrets

log = logging.getLogger(__name__)

DEFAULT_POLL_SECS = 30
DEFAULT_CADENCE_SECS = 86400
DEFAULT_STAGES = ["resolve", "liveness", "fingerprint", "takeover"]

# Overlap/coalescing guard — same inflight/pending pattern as src/rag/store.py's reindex worker:
# a rescan already running for an engagement makes a second request coalesce into a single rerun
# instead of running concurrently.
_lock = threading.Lock()
_inflight: set[str] = set()
_pending: set[str] = set()

# Injected runner types (defaults do the real network work; tests inject offline fakes).
QuietFn = Callable[[str, object, object, object], Awaitable[None]]
LoudFn = Callable[[str, object, list, object, object], Awaitable[None]]


def scheduler_disabled() -> bool:
    """Hard kill-switch. When HANNIBAL_DISABLE_SCHEDULER=1 the loop never starts AND every
    rescan is refused — scheduled, coalesced, and manual (the HTTP /run surface) alike — so
    the env var is a true single-switch off for ALL scheduler-driven loud scanning, not just
    the automatic timer."""
    return os.getenv("HANNIBAL_DISABLE_SCHEDULER") == "1"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# ── schedule config (rescan_schedules) ─────────────────────────────────────────

def _row_to_schedule(r) -> dict:
    try:
        stages = json.loads(r["stages_json"]) if r["stages_json"] else []
    except (ValueError, TypeError):
        stages = []
    return {
        "engagement_id": r["engagement_id"], "enabled": bool(r["enabled"]),
        "cadence_secs": r["cadence_secs"], "stages": stages or DEFAULT_STAGES,
        "next_run_at": r["next_run_at"], "last_run_at": r["last_run_at"],
        "last_status": r["last_status"],
    }


def get_schedule(engagement_id: str, conn=None) -> dict:
    """The engagement's rescan schedule, or a DEFAULT-DISABLED default when none is stored."""
    def _run(c) -> dict:
        r = c.execute("SELECT * FROM rescan_schedules WHERE engagement_id=?",
                      (engagement_id,)).fetchone()
        if r is None:
            return {"engagement_id": engagement_id, "enabled": False,
                    "cadence_secs": DEFAULT_CADENCE_SECS, "stages": DEFAULT_STAGES,
                    "next_run_at": None, "last_run_at": None, "last_status": None}
        return _row_to_schedule(r)
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def set_schedule(engagement_id: str, *, enabled: Optional[bool] = None,
                 cadence_secs: Optional[int] = None, stages: Optional[list] = None,
                 conn=None) -> dict:
    """Create/update a schedule. Enabling it (with no pending next_run_at) schedules the first
    run immediately; the cadence is clamped to a sane floor so a mis-set 0 can't hot-loop."""
    def _run(c) -> dict:
        now = _now()
        cur = get_schedule(engagement_id, conn=c)
        new_enabled = cur["enabled"] if enabled is None else bool(enabled)
        new_cadence = cur["cadence_secs"] if cadence_secs is None else int(cadence_secs)
        new_cadence = max(60, new_cadence)             # floor: never faster than once a minute
        new_stages = cur["stages"] if stages is None else list(stages)
        next_run = cur["next_run_at"]
        if new_enabled and not next_run:
            next_run = _iso(now)                       # first scheduled run is due now
        if not new_enabled:
            next_run = None                            # disabling clears the timer
        c.execute(
            "INSERT INTO rescan_schedules "
            "(engagement_id, enabled, cadence_secs, stages_json, next_run_at, last_run_at, "
            " last_status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(engagement_id) DO UPDATE SET enabled=excluded.enabled, "
            "cadence_secs=excluded.cadence_secs, stages_json=excluded.stages_json, "
            "next_run_at=excluded.next_run_at, updated_at=excluded.updated_at",
            (engagement_id, 1 if new_enabled else 0, new_cadence, json.dumps(new_stages),
             next_run, cur["last_run_at"], cur["last_status"], _iso(now), _iso(now)))
        return get_schedule(engagement_id, conn=c)
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def due_schedules(now_iso: Optional[str] = None, conn=None) -> list[str]:
    """Engagement ids whose ENABLED schedule is due (next_run_at <= now). ISO-8601 UTC strings
    compare lexicographically, so the SQL bound is exact."""
    now_iso = now_iso or _iso(_now())

    def _run(c) -> list[str]:
        rows = c.execute(
            "SELECT engagement_id FROM rescan_schedules "
            "WHERE enabled=1 AND (next_run_at IS NULL OR next_run_at<=?)",
            (now_iso,)).fetchall()
        return [r["engagement_id"] for r in rows]
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def list_runs(engagement_id: str, limit: int = 50, conn=None) -> list[dict]:
    """Rescan history, newest first."""
    def _run(c) -> list[dict]:
        rows = c.execute(
            "SELECT * FROM rescan_runs WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
            (engagement_id, int(limit))).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in ("changed_json", "findings_delta_json"):
                if d.get(k):
                    try:
                        d[k] = json.loads(d[k])
                    except (ValueError, TypeError):
                        pass
            out.append(d)
        return out
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def _bump_next_run(engagement_id: str, cadence_secs: int, now: datetime, status: str) -> None:
    nxt = _iso(now + timedelta(seconds=max(60, int(cadence_secs or DEFAULT_CADENCE_SECS))))
    with get_conn() as c:
        c.execute(
            "UPDATE rescan_schedules SET next_run_at=?, last_run_at=?, last_status=?, updated_at=? "
            "WHERE engagement_id=?",
            (nxt, _iso(now), status, _iso(now), engagement_id))


def _finish_run(run_id: int, status: str, *, changed=None, delta=None) -> None:
    with get_conn() as c:
        c.execute(
            "UPDATE rescan_runs SET status=?, finished_at=?, changed_json=?, findings_delta_json=? "
            "WHERE id=?",
            (status, _iso(_now()), json.dumps(sorted(changed or [])),
             json.dumps(delta or {}), run_id))


# ── default (real) stage-drain + loud runners (injectable) ─────────────────────

async def _default_quiet(engagement_id: str, funnel, gate, governor) -> None:
    """Drain the quiet funnel stages headlessly, re-running in place over the existing cohort.
    Honors the schedule's `stages` selection (default resolve → liveness → fingerprint →
    takeover), always in canonical dependency order. Each generator mutates the funnel; we just
    exhaust it with no SSE. Governor-paced; the funnel was already scope-gated at seed."""
    from src.osint.active_funnel.stages import (
        run_fingerprint, run_liveness, run_resolve, run_takeover)
    selected = set(get_schedule(engagement_id)["stages"])
    runners = {
        "resolve": lambda: run_resolve(funnel, governor=governor, rerun=True),
        "liveness": lambda: run_liveness(funnel, governor=governor, rerun=True),
        "fingerprint": lambda: run_fingerprint(funnel, governor=governor, rerun=True),
        "takeover": lambda: run_takeover(funnel, governor=governor, rerun=True),
    }
    # Iterate DEFAULT_STAGES (not the config's order) so dependency order is preserved regardless
    # of how the selection was stored; unknown names are skipped.
    for name in DEFAULT_STAGES:
        if name in selected:
            async for _ev in runners[name]():
                pass


async def _default_loud(engagement_id: str, funnel, changed_hosts: list, gate, governor) -> None:
    """The incremental LOUD path: nuclei / paths / ffuf on ONLY the changed, in-scope hosts."""
    from src.osint.active_funnel.stages import run_deep
    only = [h for h in changed_hosts if gate.allows(h)]
    if not only:
        return
    async for _ev in run_deep(funnel, only=only, governor=governor, rerun=True):
        pass


# ── the rescan itself ──────────────────────────────────────────────────────────

async def _do_rescan(engagement_id: str, *, trigger: str, now: Optional[datetime],
                     quiet_fn: Optional[QuietFn], loud_fn: Optional[LoudFn]) -> dict:
    from src import findings_store, inventory
    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    from src.osint.active_funnel.scope import ScopeGate
    from src.osint.active_funnel.store import load_funnel, save_funnel

    now = now or _now()
    with get_conn() as c:
        eng = c.execute("SELECT scope_json FROM engagements WHERE id=?",
                        (engagement_id,)).fetchone()
        sched = get_schedule(engagement_id, conn=c)
        cur = c.execute(
            "INSERT INTO rescan_runs (engagement_id, trigger, status, started_at) "
            "VALUES (?,?,?,?)", (engagement_id, trigger, "running", _iso(now)))
        run_id = cur.lastrowid
    # Cadence to wait after this tick, whatever its outcome. Captured up front so EVERY terminal
    # path (success, scope-skip, missing engagement, or an unhandled error mid-run) advances
    # next_run_at by the full cadence — never leaving it <= now, which would make due_schedules()
    # reselect the engagement on the very next 30s poll and hot-retry an unattended loud scan.
    cadence = sched["cadence_secs"]
    if eng is None:
        _finish_run(run_id, "error_no_engagement")
        _bump_next_run(engagement_id, cadence, now, "error_no_engagement")
        return {"status": "error_no_engagement", "run_id": run_id}

    try:
        # SCOPE GATE (W1 fail-closed): an unattended rescan must not run against an unconfigured
        # scope. If the gate isn't enforced, skip the whole tick — no quiet packets, no loud scan.
        gate = ScopeGate.from_engagement(eng["scope_json"])
        if not gate.enforced:
            _finish_run(run_id, "skipped_scope")
            _bump_next_run(engagement_id, cadence, now, "skipped_scope")
            return {"status": "skipped_scope", "run_id": run_id}

        quiet_fn = quiet_fn or _default_quiet
        loud_fn = loud_fn or _default_loud

        with get_conn() as c:
            prior = inventory.current_hashes(engagement_id, conn=c)
            funnel = load_funnel(engagement_id, conn=c)
        governor = StealthGovernor(get_profile(funnel.stealth_profile))

        # 1) Quiet re-scan (in place), then persist and reconcile + rebuild inventory via collect().
        await quiet_fn(engagement_id, funnel, gate, governor)
        with get_conn() as c:
            save_funnel(funnel, conn=c)
        quiet_delta = findings_store.collect(engagement_id)

        # 2) Diff content-hashes: only CHANGED + in-scope hosts get the loud incremental scan.
        with get_conn() as c:
            changed = inventory.changed_since(engagement_id, prior, conn=c)
        in_scope_changed = sorted(h for h in changed if gate.allows(h))

        loud_delta: dict = {}
        if in_scope_changed:
            with get_conn() as c:
                funnel = load_funnel(engagement_id, conn=c)
            await loud_fn(engagement_id, funnel, in_scope_changed, gate, governor)
            with get_conn() as c:
                save_funnel(funnel, conn=c)
            loud_delta = findings_store.collect(engagement_id)

        _finish_run(run_id, "ok", changed=in_scope_changed,
                    delta={"quiet": quiet_delta, "loud": loud_delta})
        _bump_next_run(engagement_id, cadence, now, "ok")
        return {"status": "ok", "run_id": run_id, "changed": in_scope_changed,
                "quiet": quiet_delta, "loud": loud_delta}
    except Exception as e:
        # A failed scheduled run (a stage/DNS/HTTP/subprocess error) must NOT hot-retry every
        # 30s poll: finalize the orphaned 'running' row and wait the FULL cadence before the next
        # attempt. Return an error dict (the loop logs it; a manual /run surfaces it) rather than
        # re-raising, so state stays consistent and the overlap lock is released cleanly.
        _finish_run(run_id, "error")
        _bump_next_run(engagement_id, cadence, now, "error")
        return {"status": "error", "run_id": run_id, "error": str(e)}


async def run_engagement_rescan(engagement_id: str, *, trigger: str = "scheduled",
                                now: Optional[datetime] = None,
                                quiet_fn: Optional[QuietFn] = None,
                                loud_fn: Optional[LoudFn] = None) -> dict:
    """Run one rescan for an engagement, overlap-guarded. A second call while one is already
    running for the same engagement returns immediately (skipped_overlap) and coalesces into a
    single rerun after the in-flight one finishes — never a concurrent double-run."""
    # Honour the kill-switch for EVERY trigger (scheduled / coalesced / manual). A manual POST
    # /run or a coalesced rerun runs the same loud incremental-scan machinery, so the documented
    # hard-off must stop them too — otherwise the HTTP surface silently bypasses it.
    if scheduler_disabled():
        return {"status": "disabled", "trigger": trigger}
    with _lock:
        if engagement_id in _inflight:
            _pending.add(engagement_id)
            return {"status": "skipped_overlap"}
        _inflight.add(engagement_id)
    try:
        result = await _do_rescan(engagement_id, trigger=trigger, now=now,
                                  quiet_fn=quiet_fn, loud_fn=loud_fn)
    finally:
        rerun = False
        with _lock:
            _inflight.discard(engagement_id)
            if engagement_id in _pending:
                _pending.discard(engagement_id)
                rerun = True
    if rerun:                                          # a request arrived mid-run → one rerun
        return await run_engagement_rescan(engagement_id, trigger="coalesced",
                                           quiet_fn=quiet_fn, loud_fn=loud_fn)
    return result


# ── the loop (started from main.lifespan) ──────────────────────────────────────

async def scheduler_loop(poll_secs: int = DEFAULT_POLL_SECS) -> None:
    """Poll for due schedules and run them. Hard-off when HANNIBAL_DISABLE_SCHEDULER=1."""
    if scheduler_disabled():
        log.info("Rescan scheduler hard-off (HANNIBAL_DISABLE_SCHEDULER=1) — not starting")
        return
    log.info("Rescan scheduler started (poll every %ss)", poll_secs)
    while True:
        try:
            if secrets.db_locked():
                # Encrypted DB + locked vault: skip the tick (don't crash on a locked store);
                # resume automatically once the operator unlocks. No-op for a plaintext install.
                await asyncio.sleep(poll_secs)
                continue
            for eid in due_schedules():
                try:
                    await run_engagement_rescan(eid, trigger="scheduled")
                except Exception:
                    log.warning("scheduled rescan failed for %s", eid, exc_info=True)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("scheduler tick failed", exc_info=True)
        await asyncio.sleep(poll_secs)
