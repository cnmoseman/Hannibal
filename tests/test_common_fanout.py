"""Shared bounded fan-out primitive (src.common.fanout).

`as_completed_bounded` yields every coroutine's result while keeping at most `limit` coroutines
in flight and refilling the window as they finish. This is the ONE primitive both the active-
funnel stage runners and the L3 autopilot batch executor use — a guard test pins that identity
so a future edit can't silently fork it back into two copies.
"""
from __future__ import annotations

import asyncio

import pytest

from src.common.fanout import FANOUT_LIMIT, as_completed_bounded


async def test_yields_all_results():
    async def c(i):
        await asyncio.sleep(0)
        return i

    got = [r async for r in as_completed_bounded((c(i) for i in range(50)), limit=8)]
    assert sorted(got) == list(range(50))


async def test_never_exceeds_limit_in_flight_and_refills():
    """At most `limit` coroutines run concurrently; as they finish the window refills so all
    100 still complete. A shared live-counter proves the ceiling is honored the whole time."""
    limit = 5
    live = 0
    peak = 0
    n = 100

    async def c(i):
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.001)  # hold the slot so concurrency is observable
        live -= 1
        return i

    got = [r async for r in as_completed_bounded((c(i) for i in range(n)), limit=limit)]
    assert sorted(got) == list(range(n))
    assert peak <= limit          # window never exceeded
    assert peak == limit          # ...and it actually refilled up to the ceiling


async def test_completion_order_not_submission_order():
    """Results arrive in COMPLETION order (fast coroutine first), which is exactly why callers
    that need deterministic ordering must re-fold by submission index (as the autopilot does)."""
    async def c(i, delay):
        await asyncio.sleep(delay)
        return i

    # index 0 sleeps longest, index 2 shortest → completes 2,1,0.
    order = [r async for r in as_completed_bounded(
        [c(0, 0.03), c(1, 0.02), c(2, 0.01)], limit=8)]
    assert order == [2, 1, 0]


async def test_empty_input_yields_nothing():
    got = [r async for r in as_completed_bounded([], limit=4)]
    assert got == []


def test_default_limit_is_the_shared_constant():
    assert FANOUT_LIMIT == 200


def test_funnel_stages_reuse_the_shared_primitive():
    """Guard: the funnel imports the SAME object, not a copy — one primitive, not two."""
    import src.common.fanout as fanout
    import src.osint.active_funnel.stages as stages
    assert stages._as_completed is fanout.as_completed_bounded
    assert stages._FANOUT_LIMIT == fanout.FANOUT_LIMIT
