"""Recon Engine run caps (PRD "Control / stop", ADR R6) — the pure policy + per-run meter.

src.recon.caps clamps each cap into a finite, always-on range and raises CapExceeded from the
tracker's checks. No I/O here; the driver/manager enforcement is in test_recon_caps_run.py.
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import caps as C


def _funnel(alive: int, dead: int = 0) -> Funnel:
    f = Funnel("e1")
    for i in range(alive):
        f.nodes[f"a{i}"] = Node(f"a{i}", NodeType.HOST)
    for i in range(dead):
        n = Node(f"d{i}", NodeType.HOST)
        n.eliminate(Stage.SEED, "out of scope")
        f.nodes[n.value] = n
    return f


# ── clamping ─────────────────────────────────────────────────────────────────────
def test_defaults():
    caps = C.RunCaps()
    assert caps.to_dict() == {"time_cap_secs": 3600, "max_hosts": 500, "max_requests": 5000,
                              "max_consecutive_failures": 5, "max_api_calls": 5000}
    assert C.RunCaps.of() == caps      # every None falls back to the default


@pytest.mark.parametrize("clamp,lo,hi,default", [
    (C.clamp_time_cap_secs, 60, 86_400, 3600),
    (C.clamp_max_hosts, 1, 10_000, 500),
    (C.clamp_max_requests, 1, 1_000_000, 5000),
    (C.clamp_max_consecutive_failures, 1, 100, 5),
    (C.clamp_max_api_calls, 1, 100_000, 5000),
])
def test_clamp_range_and_garbage(clamp, lo, hi, default):
    assert clamp(0) == lo                  # no "0 = unlimited": the floor applies
    assert clamp(-5) == lo
    assert clamp(10**12) == hi             # a huge value can't defeat the cap
    assert clamp(None) == default
    assert clamp("lots") == default
    assert clamp(True) == default          # a YAML bool is not a number
    assert clamp(float("inf")) == default
    assert clamp(str(lo + 1)) == lo + 1    # a numeric string is salvaged


def test_from_config_tolerates_missing_attributes():
    class RC:
        max_hosts = 7
    caps = C.RunCaps.from_config(RC())
    assert caps.max_hosts == 7 and caps.time_cap_secs == C.DEFAULT_TIME_CAP_SECS


# ── tracker: pre-stage guard ─────────────────────────────────────────────────────
def test_check_stage_passes_within_caps():
    t = C.CapTracker(C.RunCaps.of(max_hosts=3))
    t.check_stage(Stage.RESOLVE, _funnel(3, dead=10))   # eliminated nodes don't count


def test_check_stage_host_cap():
    t = C.CapTracker(C.RunCaps.of(max_hosts=3))
    with pytest.raises(C.CapExceeded) as exc:
        t.check_stage(Stage.RESOLVE, _funnel(4))
    assert exc.value.cap == "hosts" and "4 hosts" in exc.value.detail


def test_check_stage_time_cap_counts_driving_time():
    now = [100.0]
    t = C.CapTracker(C.RunCaps.of(time_cap_secs=60), clock=lambda: now[0])
    t.begin()
    t.check_stage(Stage.RESOLVE, _funnel(1))
    assert t.remaining_secs() == 60
    now[0] = 160.0                                # 60s into the same drive call
    with pytest.raises(C.CapExceeded) as exc:
        t.check_stage(Stage.RESOLVE, _funnel(1))
    assert exc.value.cap == "time"


def test_time_paused_between_calls_is_not_counted():
    now = [0.0]
    t = C.CapTracker(C.RunCaps.of(time_cap_secs=60), clock=lambda: now[0])
    t.begin(); now[0] = 20.0; t.end()             # 20s driving
    now[0] = 100_000.0                            # paused for more than a day
    assert t.elapsed() == 20.0 and t.remaining_secs() == 40.0
    t.check_stage(Stage.RESOLVE, _funnel(1))      # waiting never caps a run
    t.begin(); now[0] = 100_030.0                 # 30s more driving
    assert t.elapsed() == 50.0
    t.end(); t.end()                              # a double end is harmless
    assert t.elapsed() == 50.0
    t.begin(); now[0] = 100_045.0                 # 15s more: 65s driven in total
    with pytest.raises(C.CapExceeded):
        t.check_stage(Stage.RESOLVE, _funnel(1))


def test_check_stage_request_cap_after_fold():
    t = C.CapTracker(C.RunCaps.of(max_requests=10))
    t.fold(9)
    t.check_stage(Stage.LIVENESS, _funnel(1))
    t.fold(1)
    with pytest.raises(C.CapExceeded) as exc:
        t.check_stage(Stage.LIVENESS, _funnel(1))
    assert exc.value.cap == "requests"


# ── tracker: per-event observation ───────────────────────────────────────────────
def test_observe_counts_in_flight_requests():
    t = C.CapTracker(C.RunCaps.of(max_requests=10))
    t.fold(6)
    t.observe({"node": "a", "passed": True}, sent=3)
    with pytest.raises(C.CapExceeded) as exc:
        t.observe({"node": "b", "passed": True}, sent=4)
    assert exc.value.cap == "requests"


def test_observe_failure_streak_trips_on_warnings():
    t = C.CapTracker(C.RunCaps.of(max_consecutive_failures=3))
    t.observe({"type": "warning", "message": "probe timed out"})
    t.observe({"type": "error", "message": "tool crashed"})
    with pytest.raises(C.CapExceeded) as exc:
        t.observe({"type": "warning", "message": "again"})
    assert exc.value.cap == "failures" and "3 consecutive" in exc.value.detail


def test_observe_pass_resets_streak_but_elimination_does_not():
    t = C.CapTracker(C.RunCaps.of(max_consecutive_failures=3))
    t.observe({"type": "warning"})
    t.observe({"node": "a", "passed": False, "reason": "no DNS resolution"})
    assert t.failure_streak == 1          # a normal elimination neither counts nor resets
    t.observe({"type": "info", "message": "fyi"})
    assert t.failure_streak == 1
    t.observe({"node": "b", "passed": True})
    assert t.failure_streak == 0


def test_observe_governor_pushbacks_count_as_failures():
    t = C.CapTracker(C.RunCaps.of(max_consecutive_failures=3))
    t.observe({"node": "a", "passed": True}, new_blocks=2)   # a blocked response isn't a reset
    assert t.failure_streak == 2
    with pytest.raises(C.CapExceeded):
        t.observe({"node": "b", "passed": False}, new_blocks=1)


async def test_metered_emit_forwards_and_carries_tracker():
    seen = []
    async def emit(p):
        seen.append(p)
    t = C.CapTracker()
    m = C.MeteredEmit(emit, t)
    await m({"type": "recon_node"})
    assert seen == [{"type": "recon_node"}] and m.tracker is t


# ── footprint: batched passes are charged up front, one per host ─────────────────
def test_reserve_batch_charges_hosts_and_refuses_a_batch_that_does_not_fit():
    t = C.CapTracker(C.RunCaps.of(max_requests=10))
    t.reserve_batch(6, "liveness")
    assert t.requests == 6
    with pytest.raises(C.CapExceeded) as exc:
        t.reserve_batch(5, "visual")              # 6 + 5 > 10: never started
    assert exc.value.cap == "requests" and "visual batch over 5 host" in exc.value.detail
    assert t.requests == 6                        # a refused batch charges nothing
    t.reserve_batch(4, "visual")                  # exactly fits
    assert t.requests == 10


# ── passive external-API budget ──────────────────────────────────────────────────
def test_note_api_call_counts_then_refuses_over_budget():
    t = C.CapTracker(C.RunCaps.of(max_api_calls=2))
    t.note_api_call("api", "shodan")
    t.note_api_call("subprocess", "subfinder")
    t.check_api_budget()                          # exactly at the cap: nothing refused yet
    with pytest.raises(C.CapExceeded) as exc:
        t.note_api_call("api", "censys")          # the 3rd call is refused, not counted
    assert exc.value.cap == "api_calls"
    assert t.api_calls == 2 and t.api_budget_hit is True
    with pytest.raises(C.CapExceeded):
        t.check_api_budget()                      # the run ends even if a tool swallowed it


def test_select_is_not_stopped_by_a_spent_footprint_budget():
    """SELECT sends no target traffic: a run whose budget is exactly spent still reaches it."""
    from types import SimpleNamespace

    from src.osint.active_funnel.model import Stage
    from src.recon.caps import CapExceeded, CapTracker, RunCaps

    tracker = CapTracker(caps=RunCaps.of(max_requests=10))
    tracker.requests = 10
    funnel = SimpleNamespace(nodes={})
    tracker.check_stage(Stage.SELECT, funnel)          # no raise
    try:
        tracker.check_stage(Stage.LIVENESS, funnel)
    except CapExceeded as exc:
        assert exc.cap == "requests"
    else:  # pragma: no cover
        raise AssertionError("a traffic-sending stage must still be capped")


def test_api_budget_message_says_the_saved_cohort_is_partial():
    from src.recon.caps import CapExceeded, CapTracker, RunCaps

    tracker = CapTracker(caps=RunCaps.of(max_api_calls=1))
    tracker.note_api_call("api", "one")
    try:
        tracker.note_api_call("api", "two")
    except CapExceeded:
        pass
    try:
        tracker.check_api_budget(saved_hosts=7)
    except CapExceeded as exc:
        assert exc.cap == "api_calls"
        assert "7 host(s) were saved" in exc.detail and "partial" in exc.detail
    else:  # pragma: no cover
        raise AssertionError("an over-budget passive phase must end the run")
