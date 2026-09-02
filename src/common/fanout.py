"""Bounded asyncio fan-out — a single shared concurrency primitive.

`as_completed_bounded(coros, *, limit)` yields coroutine results in COMPLETION order while
keeping at most `limit` coroutines in flight, refilling the window as each finishes. This is
the one place the pattern lives, reused by both the active-funnel stage runners (large-cohort
network fan-out, bounded so a cohort of tens of thousands of hosts can't materialize that many
task objects at once) and the L3 autopilot's intra-stage command batch executor (bounded so a
burst of loud CLI scanners on one host stays modest — the funnel governor is not wired into the
autopilot CLI executor).

Relocated verbatim from src.osint.active_funnel.stages so the autopilot doesn't import funnel
internals and there is one primitive, not two. This is Hannibal's own code — a generic asyncio
idiom (Semaphore-free windowed as_completed), not third-party source.
"""
from __future__ import annotations

import asyncio
import itertools
from typing import AsyncIterator

# Max coroutines scheduled at once in a fan-out. A caller that also bounds actual work
# elsewhere (e.g. the funnel's stealth governor semaphore, or the autopilot's stage_concurrency
# semaphore) uses this only to cap the number of live task OBJECTS so a huge input can't
# materialize that many tasks at once (memory) — the pool refills as tasks finish. Comfortably
# above any realistic concurrency dial, so throughput is unchanged.
FANOUT_LIMIT = 200


async def as_completed_bounded(coros, *, limit: int = FANOUT_LIMIT) -> AsyncIterator:
    """Yield results in completion order while keeping at most `limit` coroutines in flight, so
    the task set never balloons on a large cohort. Coroutines are pulled from `coros` lazily and
    the window refills as each finishes — equivalent to asyncio.as_completed for small inputs,
    bounded for huge ones."""
    it = iter(coros)
    pending = {asyncio.ensure_future(c) for c in itertools.islice(it, limit)}
    try:
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for d in done:
                yield d.result()
            for c in itertools.islice(it, len(done)):          # refill the window
                pending.add(asyncio.ensure_future(c))
    finally:
        # If the consumer is cancelled (operator Halt / client disconnect) or breaks out early,
        # CancelledError/GeneratorExit lands at the `await asyncio.wait` above with tasks still in
        # flight. asyncio.wait does NOT cancel its pending futures, so without this they'd be
        # orphaned and run to completion — for the autopilot batch executor that means loud CLI
        # scanners keep hitting the target after HALT. Cancel every still-pending task and await
        # its unwind so each task's own teardown fires (the executor kills its subprocess in its
        # finally). No-op on normal exhaustion: `pending` is empty here.
        if pending:
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
