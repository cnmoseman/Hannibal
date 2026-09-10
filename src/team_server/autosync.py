"""Background auto-sync loop for the Team Server CLIENT.

When the Command Post connection is enabled AND auto_sync is on, this in-process asyncio loop
periodically PUSHES this instance's findings/commands/audit UP and PULLS teammates' findings
DOWN for every local engagement — so the team view stays current with no manual button. It runs
inside the already-running Hannibal server: no separate daemon, and it makes NO LLM calls, so it
costs no tokens (only mTLS HTTP + local SQLite, the same work the manual buttons did).

SAFETY / CONTROL:
  * HARD OFF via env HANNIBAL_DISABLE_TEAM_SYNC=1 — checked at loop start AND every tick.
  * Gated on cfg.command_post.enabled AND cfg.command_post.auto_sync, both read FRESH each tick
    (get_config re-reads config.yaml), so toggling either in the UI takes effect with no restart.
  * Best-effort: sync.run_once and sync.pull_team_findings both never raise; each runs OFF the
    event loop via asyncio.to_thread (they do blocking httpx + sqlite work).
  * Single-flight: a slow sweep never overlaps the next tick.
  * Interval floored at MIN_INTERVAL_SECS so a mis-set value can't hammer the Command Post.
"""
from __future__ import annotations

import asyncio
import logging
import os

from src.config import get_config
from src.database import get_conn
from src.safeguards import secrets
from src.team_server import sync

log = logging.getLogger(__name__)

DEFAULT_INTERVAL_SECS = 60
MIN_INTERVAL_SECS = 30

# Single-flight guard: the loop is one task, but a sweep that overruns the interval must not be
# started again on the next tick. Module-level so it survives across ticks.
_running = False

# Engagements this operator is NOT enrolled in on the CP (both push and pull 403'd). Auto-sync
# skips them so they don't spam failed statuses + CP 403s every tick. In-memory, so a restart
# re-discovers — the cost of a re-enrollment taking effect is one restart (or an auto_sync
# off/on), not a per-minute retry.
_skip: set[str] = set()

# Last-pushed audit-log high-water mark per engagement (max audit_log.id). The full audit log is
# re-read + re-signed each time it is sent, so the sweep pushes it only when it has grown since
# the last successful push. In-memory (resets on restart → the audit is re-sent once after a
# restart, which is harmless: the CP dedups).
_audit_hwm: dict[str, int] = {}


def autosync_disabled() -> bool:
    """Hard kill-switch mirroring the rescan scheduler's: HANNIBAL_DISABLE_TEAM_SYNC=1 stops the
    loop from starting and refuses every tick."""
    return os.getenv("HANNIBAL_DISABLE_TEAM_SYNC") == "1"


def _not_enrolled(message: str) -> bool:
    """Whether a driver result reflects a genuine ENROLLMENT 403 (→ permanently skip the eid).
    The CP's untrusted-cert rejection reads '...not trusted or the operator is not enrolled...' and
    also contains 'not enrolled'; excluding 'not trusted' keeps a trust failure (a dropped/re-minted
    cert) from being masked as an enrollment gap and skipped until restart — mirrors the same guard
    in sync.fetch_engagement_policy."""
    m = (message or "").lower()
    return "not enrolled" in m and "not trusted" not in m


def _audit_max_id(engagement_id: str) -> int:
    """Max audit_log.id for an engagement (the change-detection watermark). 0 when empty; a DB
    error yields 0 too — which just means the audit push runs this tick (safe, never skipped)."""
    try:
        with get_conn() as conn:
            r = conn.execute("SELECT MAX(id) AS m FROM audit_log WHERE engagement_id=?",
                             (engagement_id,)).fetchone()
        return int(r["m"]) if r and r["m"] is not None else 0
    except Exception:
        return 0


def _interval_secs(cp) -> int:
    try:
        return max(MIN_INTERVAL_SECS,
                   int(getattr(cp, "auto_sync_interval_seconds", DEFAULT_INTERVAL_SECS)
                       or DEFAULT_INTERVAL_SECS))
    except (TypeError, ValueError):
        return DEFAULT_INTERVAL_SECS


def _local_engagement_ids() -> list[str]:
    """Every local engagement id. Best-effort: a locked/missing table yields [] and the sweep
    is simply a no-op this tick. Per-engagement push/pull are enrollment-gated on the CP, so a
    403 for an engagement this operator isn't enrolled in is swallowed by the drivers."""
    try:
        with get_conn() as conn:
            return [r["id"] for r in conn.execute("SELECT id FROM engagements").fetchall()]
    except Exception:
        return []


async def sweep_once(cp) -> int:
    """One full sweep: push then pull for every local engagement, off the event loop. Returns the
    number of engagements swept. Single-flighted — returns -1 immediately if a sweep is already
    running. Both drivers never raise, so one bad engagement never aborts the sweep."""
    global _running
    if _running:
        return -1
    _running = True
    try:
        eids = [e for e in _local_engagement_ids() if e not in _skip]
        # LEAD WINS, per engagement. The operator's local auto_sync flag is only the DEFAULT used
        # when the lead has set NO policy for an engagement; a lead-set CP policy is authoritative.
        local_default = "auto" if getattr(cp, "auto_sync", True) else "manual"
        # Pass 1 — resolve each engagement's EFFECTIVE sync mode before doing any I/O for it. Only
        # 'auto' engagements are swept, and (the fix) only their metadata is pushed: a lead-'manual'
        # or locally-manual engagement must not auto-push name/type/phase either.
        auto_eids: list[str] = []
        for eid in eids:
            # fetch_engagement_policy never raises and fails open to an unset 'auto' default, which
            # we treat as "no policy" (→ local default). Use the lead's mode only when actually SET.
            pol = await asyncio.to_thread(sync.fetch_engagement_policy, cp, eid)
            if isinstance(pol, dict) and pol.get("not_enrolled"):
                # The policy fetch 403'd not-enrolled — push/pull would 403 too. Stop re-probing it
                # every sweep. (A trust failure is NOT flagged not_enrolled, so it isn't skipped.)
                _skip.add(eid)
                continue
            set_by = (pol.get("set_by") or "") if isinstance(pol, dict) else ""
            lead_mode = pol.get("mode") if isinstance(pol, dict) else None
            effective = lead_mode if (set_by and lead_mode in ("auto", "manual")) \
                else local_default
            # Manual is a policy choice, NOT a trust failure: it is NOT added to _skip, so flipping
            # back to auto (locally or by the lead) resumes on the next sweep with no restart.
            if effective == "auto":
                auto_eids.append(eid)
        if not auto_eids:
            return len(eids)
        # Metadata fan-out ONCE per sweep, gated to the AUTO engagements only (still O(1) client /
        # O(N) meta calls, never O(N^2)), so manual/off engagements auto-push nothing.
        await asyncio.to_thread(sync.push_all_meta, cp, auto_eids)
        # Pass 2 — findings + audit push and team-findings pull for the auto engagements. Both
        # drivers never raise; the per-engagement guard is defence-in-depth so one unexpectedly-
        # raising engagement can't abort the sweep for the others.
        for eid in auto_eids:
            try:
                audit_id = _audit_max_id(eid)
                audit_changed = audit_id != _audit_hwm.get(eid)   # push audit only when it grew
                res = await asyncio.to_thread(
                    sync.run_once, cp, eid, push_meta=False, push_audit=audit_changed)
                # Advance the audit watermark ONLY when the audit actually reached the CP
                # (res.audit > 0) or there was nothing to send (audit_id == 0). res.ok reflects
                # the FINDINGS push and stays True on a swallowed audit-push failure, so gating
                # on res.ok alone would bump the watermark and silently drop that audit growth.
                if res.ok and audit_changed and (res.audit > 0 or audit_id == 0):
                    _audit_hwm[eid] = audit_id
                pull = await asyncio.to_thread(sync.pull_team_findings, cp, eid)
                # An engagement this operator isn't enrolled in on the CP 403s BOTH ways; stop
                # auto-syncing it so it doesn't spam failed statuses + CP 403s every tick.
                if _not_enrolled(res.message) and _not_enrolled(pull.message):
                    _skip.add(eid)
            except Exception:
                log.warning("auto-sync failed for engagement %s", eid, exc_info=True)
        return len(eids)
    finally:
        _running = False


async def team_autosync_loop() -> None:
    """Poll on the configured interval; each active tick runs one sweep. Hard-off when
    HANNIBAL_DISABLE_TEAM_SYNC=1. Reads config fresh each tick so enable/auto_sync/interval
    changes apply without a restart."""
    if autosync_disabled():
        log.info("Team auto-sync hard-off (HANNIBAL_DISABLE_TEAM_SYNC=1) — not starting")
        return
    log.info("Team auto-sync loop started")
    while True:
        interval = DEFAULT_INTERVAL_SECS
        try:
            cp = get_config().command_post
            interval = _interval_secs(cp)
            if secrets.db_locked():
                # Encrypted DB + locked vault: skip the tick (don't crash on a locked store);
                # resume automatically once the operator unlocks. No-op for a plaintext install.
                await asyncio.sleep(interval)
                continue
            # LEAD WINS: the loop must run even when the operator's LOCAL auto_sync default is
            # off, so a lead 'auto' policy for an engagement still takes effect with no restart.
            # cp.auto_sync is therefore NO LONGER a gate here — it survives only as the local
            # default consulted per-engagement inside sweep_once. The operator's hard opt-out is
            # cp.enabled=false or the env kill-switch (both still gate here), unchanged.
            if not autosync_disabled() and cp.enabled \
                    and cp.base_url and cp.client_cert:
                await sweep_once(cp)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("team auto-sync tick failed", exc_info=True)
        await asyncio.sleep(interval)
