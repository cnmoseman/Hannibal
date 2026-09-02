"""Scheduled + incremental re-scan loop: due selection, next_run bump, incremental diff,
overlap lock, and the env/default-disabled safety guards (W6). Fully offline (injected runners)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from src import database, findings_store, inventory, scheduler
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel


@pytest.fixture(autouse=True)
def _reset_locks():
    # Never let a prior test's inflight/pending leak into this one.
    scheduler._inflight.clear()
    scheduler._pending.clear()
    yield
    scheduler._inflight.clear()
    scheduler._pending.clear()


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t',?,'active','now','now')",
                  ('{"domains": ["acme.com"]}',))
    return "e1"


def _seed_two_hosts(eid="e1"):
    f = Funnel(eid)
    f.seed(["app.acme.com", "api.acme.com"], [])
    for host in ("app.acme.com", "api.acme.com"):
        n = f.nodes[host]
        for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
            n.advance_to(s)
        n.data.update({"scheme": "https", "ip": "1.2.3.4",
                       "ports": [{"port": 443, "scheme": "https"}], "technologies": ["nginx"]})
    with database.get_conn() as c:
        save_funnel(f, c)


# ── due-schedule selection + next_run bump (injected clock) ─────────────────────

def test_due_schedules_only_returns_enabled_and_due(db):
    now = datetime(2026, 9, 1, tzinfo=timezone.utc)
    past = (now - timedelta(hours=1)).isoformat()
    future = (now + timedelta(hours=1)).isoformat()
    # Enabled + due.
    scheduler.set_schedule("e1", enabled=True, cadence_secs=3600)
    with database.get_conn() as c:
        c.execute("UPDATE rescan_schedules SET next_run_at=? WHERE engagement_id='e1'", (past,))
    assert "e1" in scheduler.due_schedules(now.isoformat())
    # Not due (future).
    with database.get_conn() as c:
        c.execute("UPDATE rescan_schedules SET next_run_at=? WHERE engagement_id='e1'", (future,))
    assert "e1" not in scheduler.due_schedules(now.isoformat())


def test_disabled_schedule_is_never_due(db):
    scheduler.set_schedule("e1", enabled=False, cadence_secs=3600)
    # Even with a due next_run_at, a disabled schedule is not selected.
    with database.get_conn() as c:
        c.execute("UPDATE rescan_schedules SET next_run_at='2000-01-01T00:00:00+00:00', enabled=0 "
                  "WHERE engagement_id='e1'")
    assert scheduler.due_schedules() == []


def test_schedule_defaults_to_disabled(db):
    sched = scheduler.get_schedule("e1")
    assert sched["enabled"] is False                   # DEFAULT-DISABLED per engagement


def test_cadence_is_floored(db):
    sched = scheduler.set_schedule("e1", enabled=True, cadence_secs=1)
    assert sched["cadence_secs"] >= 60                 # can't hot-loop


async def _noop_quiet(*a, **k):
    return None


async def _noop_loud(*a, **k):
    return None


def test_run_bumps_next_run_at(db):
    _seed_two_hosts()
    scheduler.set_schedule("e1", enabled=True, cadence_secs=3600)
    now = datetime(2026, 9, 1, tzinfo=timezone.utc)
    asyncio.run(scheduler.run_engagement_rescan(
        "e1", trigger="manual", now=now, quiet_fn=_noop_quiet, loud_fn=_noop_loud))
    sched = scheduler.get_schedule("e1")
    assert sched["last_status"] == "ok"
    assert sched["next_run_at"] == (now + timedelta(seconds=3600)).isoformat()


# ── incremental diff: only CHANGED hosts get the loud path ──────────────────────

def test_incremental_rescan_reattacks_only_changed_hosts(db):
    _seed_two_hosts()
    findings_store.collect("e1")                       # baseline inventory (prior snapshot)

    async def quiet_fn(engagement_id, funnel, gate, governor):
        # Change ONLY app.acme.com (add a port) → its content-hash moves; api is untouched.
        funnel.nodes["app.acme.com"].data["ports"].append({"port": 8443, "scheme": "https"})

    loud_hosts: list = []

    async def loud_fn(engagement_id, funnel, changed_hosts, gate, governor):
        loud_hosts.extend(changed_hosts)

    result = asyncio.run(scheduler.run_engagement_rescan(
        "e1", trigger="manual", quiet_fn=quiet_fn, loud_fn=loud_fn))
    assert result["status"] == "ok"
    assert loud_hosts == ["app.acme.com"]              # api.acme.com (unchanged) is NOT re-attacked
    assert result["changed"] == ["app.acme.com"]


def test_rescan_skipped_when_scope_not_enforced(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e2','t','{}','active','now','now')")   # empty scope → NOT enforced
    _seed_two_hosts("e2")

    loud_hosts: list = []

    async def loud_fn(engagement_id, funnel, changed_hosts, gate, governor):
        loud_hosts.extend(changed_hosts)

    result = asyncio.run(scheduler.run_engagement_rescan(
        "e2", trigger="manual", quiet_fn=_noop_quiet, loud_fn=loud_fn))
    # Fail-closed: an unconfigured scope means no unattended scanning at all.
    assert result["status"] == "skipped_scope"
    assert loud_hosts == []


# ── overlap lock: a second concurrent run for one engagement never double-runs ──

def test_overlap_lock_prevents_concurrent_runs(db):
    _seed_two_hosts()
    started = asyncio.Event()
    release = asyncio.Event()
    state = {"concurrent": 0, "max": 0}

    async def blocking_quiet(engagement_id, funnel, gate, governor):
        state["concurrent"] += 1
        state["max"] = max(state["max"], state["concurrent"])
        started.set()
        await release.wait()
        state["concurrent"] -= 1

    async def scenario():
        t1 = asyncio.create_task(scheduler.run_engagement_rescan(
            "e1", trigger="manual", quiet_fn=blocking_quiet, loud_fn=_noop_loud))
        await started.wait()                           # t1 is now mid-run
        # A second call for the SAME engagement while t1 is in flight must not run concurrently.
        r2 = await scheduler.run_engagement_rescan(
            "e1", trigger="manual", quiet_fn=blocking_quiet, loud_fn=_noop_loud)
        release.set()
        await t1
        return r2

    r2 = asyncio.run(scenario())
    assert r2["status"] == "skipped_overlap"
    assert state["max"] == 1                           # never two runs at once for one engagement


# ── exception safety: a failed run waits the FULL cadence, never hot-retries ────

def test_failed_run_waits_full_cadence_and_closes_run_row(db):
    """A stage/DNS/HTTP error mid-rescan must finalize the run row and advance next_run_at by the
    full cadence — not leave it <= now, which would make due_schedules() reselect on the next 30s
    poll and hot-retry an unattended loud scan (the W6 hazard)."""
    _seed_two_hosts()
    scheduler.set_schedule("e1", enabled=True, cadence_secs=3600)
    now = datetime(2026, 9, 1, tzinfo=timezone.utc)

    async def boom_quiet(engagement_id, funnel, gate, governor):
        raise RuntimeError("resolver blew up mid-stage")

    result = asyncio.run(scheduler.run_engagement_rescan(
        "e1", trigger="scheduled", now=now, quiet_fn=boom_quiet, loud_fn=_noop_loud))
    assert result["status"] == "error"

    sched = scheduler.get_schedule("e1")
    assert sched["last_status"] == "error"
    # waited the FULL cadence, not the 30s poll interval
    assert sched["next_run_at"] == (now + timedelta(seconds=3600)).isoformat()
    # no orphaned 'running' row; this tick's row is closed as 'error'
    with database.get_conn() as c:
        running = c.execute("SELECT COUNT(*) n FROM rescan_runs WHERE status='running'").fetchone()
        errored = c.execute("SELECT COUNT(*) n FROM rescan_runs "
                            "WHERE engagement_id='e1' AND status='error'").fetchone()
    assert running["n"] == 0
    assert errored["n"] == 1


# ── hard kill-switch regression ─────────────────────────────────────────────────

def test_kill_switch_disables_scheduled_tick_and_loop(db, monkeypatch):
    """HANNIBAL_DISABLE_SCHEDULER=1 is a hard off: EVERY rescan trigger returns 'disabled' and the
    poll loop returns immediately without entering the poll cycle. Guards against a future
    refactor silently letting a manual/coalesced rescan bypass the early-return."""
    monkeypatch.setenv("HANNIBAL_DISABLE_SCHEDULER", "1")
    scheduler.set_schedule("e1", enabled=True, cadence_secs=3600)

    async def must_not_run(*a, **k):
        raise AssertionError("scheduler ran a tick despite the kill-switch")

    # the kill-switch blocks scheduled, manual (HTTP /run) AND coalesced reruns — all run the same
    # loud machinery, so none may slip past the documented hard-off.
    for trig in ("scheduled", "manual", "coalesced"):
        r = asyncio.run(scheduler.run_engagement_rescan(
            "e1", trigger=trig, quiet_fn=must_not_run, loud_fn=must_not_run))
        assert r["status"] == "disabled"

    # the loop returns promptly (never enters the infinite poll cycle)
    async def run_loop():
        await asyncio.wait_for(scheduler.scheduler_loop(poll_secs=1), timeout=1)
    asyncio.run(run_loop())


# ── the per-schedule `stages` selection is actually applied ─────────────────────

def test_default_quiet_honors_configured_stages(db, monkeypatch):
    """The `stages` knob is stored + returned by the API; it must also drive the rescan. A
    schedule limited to resolve+liveness must run ONLY those quiet runners, in canonical order."""
    ran = []

    def _spy(name):
        async def gen(funnel, **k):
            ran.append(name)
            if False:               # make it an async generator without yielding
                yield
        return gen

    import src.osint.active_funnel.stages as st
    monkeypatch.setattr(st, "run_resolve", _spy("resolve"))
    monkeypatch.setattr(st, "run_liveness", _spy("liveness"))
    monkeypatch.setattr(st, "run_fingerprint", _spy("fingerprint"))
    monkeypatch.setattr(st, "run_takeover", _spy("takeover"))

    scheduler.set_schedule("e1", enabled=True, cadence_secs=3600, stages=["liveness", "resolve"])
    asyncio.run(scheduler._default_quiet("e1", funnel=object(), gate=None, governor=None))
    assert ran == ["resolve", "liveness"]   # only the configured stages, canonical dependency order
