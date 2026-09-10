"""Team Server background auto-sync loop: the sweep pushes + pulls every ENROLLED local
engagement, is single-flighted, interval-floored, gated on config, hard-off via env, dispatched
off the event loop, meta-once-per-sweep, audit-change-gated, and skips non-enrolled engagements.
"""
from __future__ import annotations

import asyncio
import threading

import pytest

from src import database
from src.config import CommandPostConfig
from src.team_server import autosync, sync


@pytest.fixture(autouse=True)
def _reset_module_state(monkeypatch):
    # The loop keeps in-memory state (single-flight, skip set, audit watermarks) across ticks;
    # reset it around every test so they don't leak between cases. Stub the once-per-sweep meta
    # push to a no-op so unit tests never open a real mTLS client (a test can override this).
    autosync._running = False
    autosync._skip.clear()
    autosync._audit_hwm.clear()
    monkeypatch.setattr(sync, "push_all_meta", lambda cp, only_ids=None: 0)
    # Per-eid policy fetch defaults to the UNSET engagement-wide 'auto' (empty set_by) so the
    # effective mode falls back to the operator's local default — no real mTLS client is opened.
    # LEAD-WINS-specific behavior is exercised in tests/test_team_sync_policy.py.
    monkeypatch.setattr(sync, "fetch_engagement_policy",
                        lambda cp, eid: {"mode": "auto", "set_by": "", "updated_at": None})
    yield
    autosync._running = False
    autosync._skip.clear()
    autosync._audit_hwm.clear()


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        for eid in ("e1", "e2"):
            c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                      "VALUES (?,?,?,?,?,?)", (eid, eid, "{}", "active", "now", "now"))
    return ["e1", "e2"]


def _cp(**kw):
    base = {"enabled": True, "base_url": "https://cp:8443", "operator_id": "op",
            "client_cert": "/c.crt", "client_key": "/c.key", "ca_cert": "/ca.crt",
            "verify_tls": True, "auto_sync": True, "auto_sync_interval_seconds": 60}
    base.update(kw)
    return CommandPostConfig(**base)


def _ok():
    return sync.SyncResult(ok=True, message="")


def _ok_pull():
    return sync.PullResult(ok=True, message="")


# ── sweep_once: push + pull each engagement ─────────────────────────────────────

def test_sweep_pushes_and_pulls_each_engagement(db, monkeypatch):
    pushed, pulled = [], []
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True: (pushed.append(eid), _ok())[1])
    monkeypatch.setattr(sync, "pull_team_findings",
                        lambda cp, eid: (pulled.append(eid), _ok_pull())[1])
    n = asyncio.run(autosync.sweep_once(_cp()))
    assert n == 2
    assert sorted(pushed) == ["e1", "e2"] and sorted(pulled) == ["e1", "e2"]


def test_sweep_dispatches_off_event_loop(db, monkeypatch):
    # Invariant: blocking drivers run via asyncio.to_thread, NOT inline on the event loop.
    main_ident = threading.get_ident()
    idents = []
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True: (idents.append(threading.get_ident()), _ok())[1])
    monkeypatch.setattr(sync, "pull_team_findings",
                        lambda cp, eid: (idents.append(threading.get_ident()), _ok_pull())[1])
    asyncio.run(autosync.sweep_once(_cp()))
    assert idents and all(i != main_ident for i in idents)


def test_sweep_pushes_meta_once_per_sweep_not_per_engagement(db, monkeypatch):
    # The meta fan-out is a single push_all_meta call per sweep (O(N)), and run_once is NEVER
    # asked to re-push meta (which would redo the whole fan-out per engagement → O(N^2)).
    meta_calls, run_meta_flags = [], []
    monkeypatch.setattr(sync, "push_all_meta", lambda cp, only_ids=None: (meta_calls.append(only_ids), 0)[1])
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True: (run_meta_flags.append(push_meta), _ok())[1])
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: _ok_pull())
    asyncio.run(autosync.sweep_once(_cp()))
    assert len(meta_calls) == 1                           # exactly one meta fan-out per sweep
    assert sorted(meta_calls[0]) == ["e1", "e2"]          # gated to the swept (auto) engagements
    assert run_meta_flags and all(f is False for f in run_meta_flags)   # never per-engagement


def _run_audit(seen, *, audit_accepted):
    """A run_once fake that records the push_audit flag for e1 and reports whether the audit
    push was 'accepted' (res.audit>0) so the watermark logic can be exercised."""
    def _f(cp, eid, *, push_meta=True, push_audit=True):
        if eid == "e1":
            seen.append(push_audit)
        return sync.SyncResult(ok=True, message="", audit=(1 if (push_audit and audit_accepted) else 0))
    return _f


def test_sweep_change_gates_audit_push(db, monkeypatch):
    # Audit re-sent only when it GREW. Seed a row; sweep pushes it (accepted → watermark
    # advances); next sweep sees it unchanged and skips; a new row makes the next sweep push.
    with database.get_conn() as c:
        c.execute("INSERT INTO audit_log (engagement_id,event_type,timestamp) VALUES ('e1','executed','t')")
    seen = []
    monkeypatch.setattr(sync, "run_once", _run_audit(seen, audit_accepted=True))
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: _ok_pull())
    asyncio.run(autosync.sweep_once(_cp()))
    asyncio.run(autosync.sweep_once(_cp()))
    assert seen == [True, False]                          # changed → push; unchanged → skip
    with database.get_conn() as c:
        c.execute("INSERT INTO audit_log (engagement_id,event_type,timestamp) VALUES ('e1','executed','t2')")
    asyncio.run(autosync.sweep_once(_cp()))
    assert seen[-1] is True                               # grew again → push


def test_sweep_reretries_audit_when_push_not_accepted(db, monkeypatch):
    # THE #1 fix: if findings push succeeds but the audit push is NOT accepted (res.audit==0,
    # the swallowed-failure case), the watermark must NOT advance, so the next sweep re-tries
    # the audit push instead of silently dropping the audit growth.
    with database.get_conn() as c:
        c.execute("INSERT INTO audit_log (engagement_id,event_type,timestamp) VALUES ('e1','executed','t')")
    seen = []
    monkeypatch.setattr(sync, "run_once", _run_audit(seen, audit_accepted=False))
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: _ok_pull())
    asyncio.run(autosync.sweep_once(_cp()))
    asyncio.run(autosync.sweep_once(_cp()))
    assert seen == [True, True]                           # not accepted → keeps re-trying


def test_sweep_skips_non_enrolled_engagements(db, monkeypatch):
    # An engagement that 403s BOTH ways (not enrolled) is dropped from future sweeps, so it does
    # not spam failed statuses + CP 403s every tick.
    calls = []
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True: (calls.append(eid),
                        sync.SyncResult(ok=False, message=f"rejected (403): op not enrolled in {eid}."))[1])
    monkeypatch.setattr(sync, "pull_team_findings",
                        lambda cp, eid: sync.PullResult(ok=False, message="rejected (403): op not enrolled."))
    asyncio.run(autosync.sweep_once(_cp()))
    assert sorted(calls) == ["e1", "e2"] and autosync._skip == {"e1", "e2"}
    calls.clear()
    asyncio.run(autosync.sweep_once(_cp()))     # both now skipped
    assert calls == []


def test_sweep_is_single_flight(db, monkeypatch):
    monkeypatch.setattr(sync, "run_once", lambda cp, eid, *, push_meta=True, push_audit=True: _ok())
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: _ok_pull())
    autosync._running = True
    assert asyncio.run(autosync.sweep_once(_cp())) == -1   # skipped while a sweep is running


def test_sweep_resets_running_flag_even_on_error(db, monkeypatch):
    def boom(cp, eid, *, push_meta=True, push_audit=True):
        raise RuntimeError("x")
    monkeypatch.setattr(sync, "run_once", boom)
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: _ok_pull())
    asyncio.run(autosync.sweep_once(_cp()))       # per-engagement guard swallows; never raises
    assert autosync._running is False


# ── team_autosync_loop: gating + kill-switch (one-tick driver) ──────────────────

def _drive_one_tick(monkeypatch, cp, *, disabled_seq=None):
    """Run exactly ONE loop iteration: patch sweep_once to record, and make asyncio.sleep raise
    CancelledError so the while-loop exits after the first tick. Returns the list of sweeps run."""
    swept = []
    monkeypatch.setattr(autosync, "get_config", lambda: type("C", (), {"command_post": cp})())

    async def fake_sweep(c):
        swept.append(c)
        return 0
    monkeypatch.setattr(autosync, "sweep_once", fake_sweep)
    if disabled_seq is not None:
        it = iter(disabled_seq)
        monkeypatch.setattr(autosync, "autosync_disabled", lambda: next(it, True))

    async def stop(_):
        raise asyncio.CancelledError()
    monkeypatch.setattr(autosync.asyncio, "sleep", stop)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(autosync.team_autosync_loop())
    return swept


def test_loop_runs_sweep_when_all_conditions_hold(db, monkeypatch):
    assert len(_drive_one_tick(monkeypatch, _cp())) == 1


@pytest.mark.parametrize("bad", [
    {"enabled": False}, {"base_url": ""}, {"client_cert": ""}])
def test_loop_skips_sweep_when_a_gate_is_falsy(db, monkeypatch, bad):
    # Dropping any of enabled / base_url / client_cert must stop the sweep — notably 'enabled'
    # (disabled connection must NOT keep pushing findings up: exfil/privacy gate). NOTE: auto_sync
    # is NO LONGER a loop gate (LEAD WINS — the loop must run so lead policies apply even when the
    # operator's local auto_sync default is off); its per-engagement effect is tested in
    # tests/test_team_sync_policy.py.
    assert _drive_one_tick(monkeypatch, _cp(**bad)) == []


def test_loop_runs_sweep_even_when_local_auto_sync_off(db, monkeypatch):
    # LEAD WINS: with the operator's local auto_sync default off (but the connection enabled), the
    # loop STILL runs a sweep — the per-engagement effective mode is decided inside sweep_once, so
    # a lead 'auto' policy can take effect without a restart.
    assert len(_drive_one_tick(monkeypatch, _cp(auto_sync=False))) == 1


def test_loop_honors_per_tick_killswitch(db, monkeypatch):
    # Start guard sees not-disabled (enters the loop); the in-tick check sees disabled -> no sweep.
    assert _drive_one_tick(monkeypatch, _cp(), disabled_seq=[False, True]) == []


# ── helpers + config ────────────────────────────────────────────────────────────

def test_interval_floor_and_value():
    assert autosync._interval_secs(_cp(auto_sync_interval_seconds=5)) == autosync.MIN_INTERVAL_SECS
    assert autosync._interval_secs(_cp(auto_sync_interval_seconds=120)) == 120
    assert autosync._interval_secs(_cp(auto_sync_interval_seconds=0)) == autosync.DEFAULT_INTERVAL_SECS


def test_local_engagement_ids(db):
    assert sorted(autosync._local_engagement_ids()) == ["e1", "e2"]


def test_loop_returns_immediately_when_hard_off(monkeypatch):
    monkeypatch.setenv("HANNIBAL_DISABLE_TEAM_SYNC", "1")
    assert autosync.autosync_disabled() is True
    asyncio.run(autosync.team_autosync_loop())   # start guard returns; must not hang


def test_config_defaults_auto_sync_on():
    cp = CommandPostConfig()
    assert cp.auto_sync is True and cp.auto_sync_interval_seconds == 60


# ── config route: PATCH persistence + kill-switch surfaced ──────────────────────

def test_patch_persists_auto_sync(tmp_path, monkeypatch):
    import src.api.routes.team_server as ts_routes
    import yaml
    from fastapi.testclient import TestClient
    from src.main import create_app
    cfg = tmp_path / "config.yaml"
    cfg.write_text("operator:\n  name: t\n", encoding="utf-8")
    monkeypatch.setattr(ts_routes, "_CONFIG_PATH", cfg)
    client = TestClient(create_app(), client=("127.0.0.1", 5))
    r = client.patch("/api/team-server/config",
                     json={"auto_sync": False, "auto_sync_interval_seconds": 90})
    assert r.status_code == 200
    w = yaml.safe_load(cfg.read_text(encoding="utf-8"))["command_post"]
    assert w["auto_sync"] is False and w["auto_sync_interval_seconds"] == 90


def test_config_reports_auto_sync_inactive_under_killswitch(monkeypatch):
    from fastapi.testclient import TestClient
    from src.main import create_app
    monkeypatch.setenv("HANNIBAL_DISABLE_TEAM_SYNC", "1")
    client = TestClient(create_app(), client=("127.0.0.1", 5))
    body = client.get("/api/team-server/config").json()
    # Server-truth: even with the config toggle on (default), the env kill-switch makes it inactive
    # so the UI shows the manual fallback instead of a lying "auto-syncing" indicator.
    assert body["auto_sync_active"] is False


def test_not_enrolled_excludes_trust_failures():
    # A genuine enrollment 403 is flagged (-> permanently skip the eid); the CP untrusted-cert
    # rejection ("...not trusted or the operator is not enrolled...") must NOT be, so a dropped/
    # re-minted cert is not masked as an enrollment gap and skipped until restart.
    assert autosync._not_enrolled("operator is not enrolled for this engagement") is True
    assert autosync._not_enrolled(
        "Command Post rejected the client cert (403): it is not trusted or the "
        "operator is not enrolled for this engagement.") is False
    assert autosync._not_enrolled("") is False
    assert autosync._not_enrolled(None) is False
