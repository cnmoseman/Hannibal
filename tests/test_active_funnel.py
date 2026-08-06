"""Slice 1 — pure funnel state machine + stealth governor pacing math."""
from __future__ import annotations

import asyncio

from src.osint.active_funnel import (
    Funnel, Node, NodeType, Stage, estimate_seconds, get_profile, liveness_verdict,
    next_stage, plan_wait, resolve_verdict, select_verdict, to_tool_flags,
)
from src.osint.active_funnel.governor import PROFILES, StealthGovernor


# ── model: seeding, elimination, re-include ───────────────────────────────────

def test_seed_dedupes_and_counts_new():
    f = Funnel("eng1")
    assert f.seed(["A.example.com", "b.example.com"], ["1.2.3.4"]) == 3
    # Re-seeding the same values (case-insensitive host) adds nothing.
    assert f.seed(["a.example.com"], ["1.2.3.4"]) == 0
    assert set(f.nodes) == {"a.example.com", "b.example.com", "1.2.3.4"}
    assert f.nodes["a.example.com"].ntype == NodeType.HOST
    assert f.nodes["1.2.3.4"].ntype == NodeType.IP


def test_eliminate_moves_to_bucket_and_reinstate_restores():
    n = Node("dead.example.com", NodeType.HOST)
    assert n.alive
    n.eliminate(Stage.RESOLVE, "no DNS resolution")
    assert not n.alive
    assert n.eliminated_stage == Stage.RESOLVE and "DNS" in n.eliminated_reason
    n.reinstate()
    assert n.alive and n.eliminated_reason == ""


def test_advance_only_moves_forward():
    n = Node("h", NodeType.HOST)
    n.advance_to(Stage.LIVENESS)
    assert n.stage == Stage.LIVENESS
    n.advance_to(Stage.RESOLVE)          # earlier stage → no regression
    assert n.stage == Stage.LIVENESS


def test_ready_for_selects_prev_stage_alive_nodes():
    f = Funnel("e")
    f.seed(["a", "b", "c"], [])
    f.nodes["a"].advance_to(Stage.RESOLVE)      # ready for LIVENESS
    f.nodes["b"].advance_to(Stage.RESOLVE)
    f.nodes["b"].eliminate(Stage.LIVENESS, "x") # eliminated → not ready
    # c is still SEED → ready for RESOLVE, not LIVENESS
    ready = {n.value for n in f.ready_for(Stage.LIVENESS)}
    assert ready == {"a"}
    assert {n.value for n in f.ready_for(Stage.RESOLVE)} == {"c"}


def test_counts_are_cumulative_over_reached_stages():
    f = Funnel("e")
    f.seed(["a", "b"], [])
    f.nodes["a"].advance_to(Stage.LIVENESS)
    c = f.counts()
    # 'a' reached LIVENESS so it counts at seed/resolve/liveness; 'b' only at seed.
    assert c[Stage.SEED.value] == 2
    assert c[Stage.RESOLVE.value] == 1
    assert c[Stage.LIVENESS.value] == 1
    assert c[Stage.VISUAL.value] == 0


def test_eliminated_summary_groups_by_stage():
    f = Funnel("e")
    f.seed(["a", "b", "c"], [])
    f.nodes["a"].eliminate(Stage.RESOLVE, "no DNS")
    f.nodes["b"].eliminate(Stage.LIVENESS, "no web")
    f.nodes["c"].eliminate(Stage.LIVENESS, "no web")
    assert f.eliminated_summary() == {"resolve": 1, "liveness": 2}


# ── criteria predicates ───────────────────────────────────────────────────────

def test_resolve_verdict():
    assert resolve_verdict(["1.2.3.4"]) == (True, "")
    ok, reason = resolve_verdict([])
    assert not ok and "resolution" in reason


def test_liveness_verdict():
    assert liveness_verdict(200)[0] is True
    assert liveness_verdict(403)[0] is True          # any status = alive
    ok, reason = liveness_verdict(None)
    assert not ok and "HTTP" in reason


def test_select_verdict_handpick_only():
    # Select is hand-pick only now — the score never auto-promotes (no threshold).
    assert select_verdict(True)[0] is True
    ok, reason = select_verdict(False)
    assert not ok and "not selected" in reason


def test_next_stage_walks_and_terminates():
    assert next_stage(Stage.SEED) == Stage.RESOLVE
    assert next_stage(Stage.FINGERPRINT) == Stage.SELECT
    assert next_stage(Stage.SELECT) is None          # Select is the funnel's terminal stage
    assert next_stage(Stage.DEEP) is None            # retired stages clamp off the pipeline


# ── governor: pacing math + tool flags ────────────────────────────────────────

def test_plan_wait_enforces_per_host_and_global():
    p = get_profile("polite")   # per_host_gap 0.6, global 240rpm → 0.25s global gap
    # Just hit this host 0.1s ago → must wait out the per-host gap.
    w = plan_wait(p, now=100.0, last_host_ts=99.9, last_global_ts=0.0)
    assert abs(w - 0.5) < 1e-6
    # Host is cold but a global request went out 0.1s ago → global gap dominates.
    w2 = plan_wait(p, now=100.0, last_host_ts=0.0, last_global_ts=99.9)
    assert abs(w2 - 0.15) < 1e-6
    # Everything cold → fire immediately.
    assert plan_wait(p, now=100.0, last_host_ts=0.0, last_global_ts=0.0) == 0.0


def test_plan_wait_backoff_stretches_gaps():
    p = get_profile("polite")
    base = plan_wait(p, now=100.0, last_host_ts=99.9, last_global_ts=0.0, backoff=1.0)
    slowed = plan_wait(p, now=100.0, last_host_ts=99.9, last_global_ts=0.0, backoff=2.0)
    assert slowed > base


def test_estimate_seconds_scales_with_rate():
    p = get_profile("paranoid")   # 30 rpm = 0.5 req/s
    assert estimate_seconds(p, requests=30, hosts=30) >= 60.0
    assert estimate_seconds(p, 0, 0) == 0.0


def test_to_tool_flags_maps_known_tools():
    p = get_profile("polite")
    assert to_tool_flags(p, "nuclei")[:2] == ["-rate-limit", "240"]
    assert "-rate" in to_tool_flags(p, "ffuf")
    assert to_tool_flags(p, "httpx")[:2] == ["-rlm", "240"]   # per-minute rate (no flooring)
    assert to_tool_flags(p, "gowitness") == ["--threads", "8"]
    assert to_tool_flags(p, "unknown-tool") == []


def test_visual_threads_caps_gowitness_concurrency():
    from src.osint.active_funnel.governor import visual_threads, get_profile
    assert visual_threads(get_profile("paranoid")) == 2      # stealthy end honored precisely
    assert visual_threads(get_profile("sneaky")) == 4
    assert visual_threads(get_profile("polite")) == 8
    assert visual_threads(get_profile("aggressive")) == 8    # capped from 40 (memory)


def test_profiles_are_ordered_by_loudness():
    order = ["paranoid", "sneaky", "polite", "normal", "aggressive"]
    rpms = [PROFILES[n].global_rpm for n in order]
    assert rpms == sorted(rpms)


def test_governor_backoff_grows_and_decays():
    g = StealthGovernor(get_profile("polite"))
    assert g._backoff == 1.0
    g.note_block("h"); g.note_block("h")
    assert g._backoff > 1.0 and g.blocks == 2
    high = g._backoff
    g.note_ok()
    assert g._backoff < high


def test_governor_retry_after_holds_the_whole_sweep():
    import time
    g = StealthGovernor(get_profile("aggressive"))   # per_host_gap 0 → pacing wouldn't wait
    g.note_block("h", retry_after=120.0)
    # A Retry-After parks every host until it elapses, regardless of per-host pacing.
    assert g._hold_until >= time.monotonic() + 100
    # Capped so a hostile huge Retry-After can't wedge the run indefinitely.
    g2 = StealthGovernor(get_profile("polite"))
    g2.note_block("h", retry_after=99999.0)
    assert g2._hold_until <= time.monotonic() + 301


def test_retry_after_seconds_parses_delta_and_ignores_dates():
    from src.osint.active_funnel.stages import _retry_after_seconds
    assert _retry_after_seconds({"retry-after": "30"}) == 30.0
    assert _retry_after_seconds({"Retry-After": "0"}) == 0.0
    assert _retry_after_seconds({"retry-after": "Wed, 21 Oct 2099 07:28:00 GMT"}) is None
    assert _retry_after_seconds({}) is None
    assert _retry_after_seconds(None) is None


def test_governor_concurrency_cap_serializes_beyond_limit():
    async def run():
        g = StealthGovernor(get_profile("paranoid"))   # max_concurrency = 2
        live = 0
        peak = 0

        async def worker(h):
            nonlocal live, peak
            async with g.slot(h):
                live += 1
                peak = max(peak, live)
                await asyncio.sleep(0.01)
                live -= 1

        await asyncio.gather(*[worker(f"h{i}") for i in range(6)])
        return peak, g.sent

    peak, sent = asyncio.run(run())
    assert peak <= 2          # never more than the concurrency cap in flight
    assert sent == 6          # every request accounted for
