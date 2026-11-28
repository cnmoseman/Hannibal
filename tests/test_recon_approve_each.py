"""Recon Engine — the approve-each dial level (ADR R3): a pause before each HOST's probe.

approve-each differs from approve-per-phase in the unit of approval. approve-per-phase pauses once
per active stage and an approval runs the stage over the whole cohort; approve-each pauses before
each individual host at each active stage (`recon_paused{pause_kind:'probe', stage, node}`), and an
approval — which must name that host — probes only it (the stage runner scoped with `only=[host]`).
Driven through injected seams / monkeypatched stage runners: offline, no real probe.
"""
from __future__ import annotations

import asyncio
import json
from collections import deque

from fastapi import WebSocketDisconnect

from src.api import websocket as ws_mod
from src.osint.active_funnel import stages as S
from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import driver as D
from src.recon import manager as M
from src.recon import runners as R
from src.recon.autonomy import Autonomy
from src.recon.caps import CapTracker, MeteredEmit


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


async def _noop_seed(engagement_id, target, funnel, *, emit):
    return 0


async def _noop_attr(engagement_id, target, *, emit):
    return {"candidates": 0, "owned": 0, "asns": 0}


def _funnel(*hosts: str, stage: Stage = Stage.SEED) -> Funnel:
    f = Funnel("eng-1")
    for h in hosts:
        f.nodes[h] = Node(h, NodeType.HOST, stage=stage)
    return f


# ── driver: the pause is per host ────────────────────────────────────────────────
async def test_driver_approve_each_pauses_before_first_host_probe():
    events, emit = _emitter()
    status = await D.drive_recon(_funnel("b.ex", "a.ex"), level="approve-each", run_stage=None,
                                 run_select=None, emit=emit, persist=None)
    assert status == "paused"
    assert events == [{"type": "recon_paused", "pause_kind": "probe", "stage": "resolve",
                       "node": "a.ex", "remaining": 2}]      # sorted order, one host named


async def test_driver_approve_per_phase_still_pauses_per_stage():
    events, emit = _emitter()
    await D.drive_recon(_funnel("b.ex", "a.ex"), level="approve-per-phase", run_stage=None,
                        run_select=None, emit=emit, persist=None)
    assert events == [{"type": "recon_paused", "pause_kind": "stage", "stage": "resolve"}]


async def test_driver_approve_each_skips_hosts_already_probed():
    events, emit = _emitter()
    await D.drive_recon(_funnel("a.ex", "b.ex"), level="approve-each", run_stage=None,
                        run_select=None, emit=emit, persist=None, probed={("resolve", "a.ex")})
    assert events[0]["node"] == "b.ex" and events[0]["remaining"] == 1


async def test_driver_approve_each_passes_over_a_stage_with_nobody_waiting():
    # Every host is past FINGERPRINT-1..: no probe to approve at any active stage, so the driver
    # runs nothing and lands on the operator SELECT pause.
    ran = []
    async def run_stage(stage, funnel):  # pragma: no cover - must not be called
        ran.append(stage)
    events, emit = _emitter()
    status = await D.drive_recon(Funnel("eng-1"), level="approve-each", run_stage=run_stage,
                                 run_select=None, emit=emit, persist=None)
    assert status == "paused" and ran == []
    assert events == [{"type": "recon_paused", "pause_kind": "select", "stage": "select"}]


def test_pending_probes_is_the_ready_cohort_minus_probed():
    f = _funnel("c.ex", "a.ex", "b.ex")
    f.nodes["c.ex"].eliminate(Stage.SEED, "out of scope")          # dead: never offered
    f.nodes["b.ex"].advance_to(Stage.RESOLVE)                      # already past: not waiting
    assert D.pending_probes(f, Stage.RESOLVE) == ["a.ex"]
    assert D.pending_probes(f, Stage.RESOLVE, {("resolve", "a.ex")}) == []
    assert D.pending_probes(f, Stage.LIVENESS) == ["b.ex"]


# ── manager.advance: one approval = one host ─────────────────────────────────────
class _H:
    def __init__(self, funnel, advance=True):
        self.funnel = funnel
        self.calls: list[tuple[Stage, list | None]] = []
        self.finished: list = []
        self._advance = advance

    async def load(self, _eng):
        return self.funnel

    async def persist(self, _f):
        pass

    def runners(self, _emit):
        async def run_stage(stage, funnel, only=None):
            self.calls.append((stage, only))
            if self._advance:
                for v in (only if only is not None else list(funnel.nodes)):
                    funnel.nodes[v].advance_to(stage)
        async def run_select(funnel, top_n):  # pragma: no cover
            pass
        return run_stage, run_select

    async def drive_fn(self, funnel, **kw):
        kw["persist"] = self.persist
        return await D.drive_recon(funnel, **kw)

    def kw(self):
        return dict(load_funnel=self.load, build_runners=self.runners, persist=self.persist,
                    drive_fn=self.drive_fn, seed_phase=_noop_seed, attr_phase=_noop_attr,
                    finish=lambda rid, *, status: self.finished.append(status))


def _run(level=Autonomy.APPROVE_EACH):
    return M.ReconRun(run_id="r", engagement_id="eng-1", level=level, select_top_n=5)


async def test_advance_probes_only_the_approved_host_then_pauses_for_the_next():
    h = _H(_funnel("a.ex", "b.ex"))
    run = _run()
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, node="a.ex", **h.kw())
    assert status == "paused"
    assert h.calls == [(Stage.RESOLVE, ["a.ex"])]              # ONLY the approved host was probed
    assert h.funnel.nodes["b.ex"].stage is Stage.SEED          # the other host is untouched
    assert events[0] == {"type": "recon_stage", "event": "start", "stage": "resolve", "node": "a.ex"}
    assert events[-1] == {"type": "recon_paused", "pause_kind": "probe", "stage": "resolve",
                          "node": "b.ex", "remaining": 1}
    assert run.reached is None                                 # the stage isn't complete yet


async def test_advance_last_host_completes_the_stage_and_pauses_at_the_next_stage():
    h = _H(_funnel("a.ex", "b.ex"))
    run = _run()
    _e, emit = _emitter()
    await M.advance(run, emit=emit, node="a.ex", **h.kw())
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, node="b.ex", **h.kw())
    assert status == "paused"
    assert h.calls == [(Stage.RESOLVE, ["a.ex"]), (Stage.RESOLVE, ["b.ex"])]
    assert run.reached is Stage.RESOLVE
    assert events[-1] == {"type": "recon_paused", "pause_kind": "probe", "stage": "liveness",
                          "node": "a.ex", "remaining": 2}


async def test_advance_without_a_named_host_runs_nothing_and_repauses():
    h = _H(_funnel("a.ex", "b.ex"))
    run = _run()
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, **h.kw())        # an approve with no `node`
    assert status == "paused" and h.calls == []               # nothing was probed
    assert events == [{"type": "recon_paused", "pause_kind": "probe", "stage": "resolve",
                       "node": "a.ex", "remaining": 2}]


async def test_advance_naming_a_host_that_is_not_waiting_runs_nothing():
    h = _H(_funnel("a.ex", "b.ex"))
    h.funnel.nodes["zz.ex"] = Node("zz.ex", NodeType.HOST, stage=Stage.FINGERPRINT)
    run = _run()
    events, emit = _emitter()
    for bogus in ("evil.example", "zz.ex"):                   # unknown host / not at this stage
        status = await M.advance(run, emit=emit, node=bogus, **h.kw())
        assert status == "paused"
    assert h.calls == []
    assert all(e["type"] == "recon_paused" and e["node"] == "a.ex" for e in events)


async def test_advance_never_offers_a_probed_host_twice_even_if_it_did_not_move():
    # A probe that leaves the host in place (e.g. a missing tool) is still spent: the stage ends.
    h = _H(_funnel("a.ex"), advance=False)
    run = _run()
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, node="a.ex", **h.kw())
    assert h.calls == [(Stage.RESOLVE, ["a.ex"])]
    assert ("resolve", "a.ex") in run.probed
    assert status == "paused"
    assert events[-1]["pause_kind"] == "select"               # no host left to approve anywhere
    # Approving that SELECT pause runs SELECT — it never re-runs the spent probe, and the host left
    # behind at SEED doesn't pin the run to the earlier stage.
    selected = []
    async def select_stream(funnel, emit, *, top_n=None):
        selected.append(top_n)
    status = await M.advance(run, emit=emit, node="a.ex", select_stream=select_stream, **h.kw())
    assert h.calls == [(Stage.RESOLVE, ["a.ex"])]
    assert selected == [None] and status == "done"


async def test_advance_a_stuck_host_does_not_block_approving_later_stage_probes():
    # a.ex's resolve probe was spent without moving it; b.ex is already waiting on LIVENESS. The
    # approval for b.ex at liveness must run (not be swallowed by a.ex still sitting at SEED).
    f = _funnel("a.ex")
    f.nodes["b.ex"] = Node("b.ex", NodeType.HOST, stage=Stage.RESOLVE)
    h = _H(f)
    run = _run()
    run.probed.add(("resolve", "a.ex"))
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, node="b.ex", **h.kw())
    assert h.calls == [(Stage.LIVENESS, ["b.ex"])]
    assert status == "paused" and events[-1]["stage"] == "visual" and events[-1]["node"] == "b.ex"


async def test_approve_per_phase_advance_still_runs_the_whole_stage():
    h = _H(_funnel("a.ex", "b.ex"))
    run = _run(level=Autonomy.APPROVE_PER_PHASE)
    events, emit = _emitter()
    status = await M.advance(run, emit=emit, **h.kw())
    assert status == "paused"
    assert h.calls == [(Stage.RESOLVE, None)]                 # whole cohort, no per-host scoping
    assert events[-1] == {"type": "recon_paused", "pause_kind": "stage", "stage": "liveness"}


# ── production runners: per-host scoping + one governor across the run's probes ──
async def test_run_stage_only_scopes_the_stage_runner_and_reuses_the_governor(monkeypatch):
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: None)
    seen = []
    async def fake_resolve(funnel, *, governor=None, rerun=False, only=None):
        seen.append((list(only), governor))
        governor.sent += 2
        yield {"node": only[0], "stage": "resolve", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_resolve", fake_resolve)

    tracker = CapTracker()
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    f = _funnel("a.ex", "b.ex")
    await run_stage(Stage.RESOLVE, f, only=["a.ex"])
    # A later advance() rebuilds the runners; the governor must still carry over (it lives on the run).
    run_stage2, _ = R.build_recon_runners(MeteredEmit(emit, tracker))
    await run_stage2(Stage.RESOLVE, f, only=["b.ex"])

    assert [o for o, _g in seen] == [["a.ex"], ["b.ex"]]      # each call scoped to its one host
    assert seen[0][1] is seen[1][1]                           # SAME StealthGovernor: pacing carries
    assert f.total_requests == 4                              # footprint folded per probe (deltas)
    assert tracker.requests == 4


# ── /ws/recon: the approved host travels with the "advance" message ──────────────
class _FakeWS:
    def __init__(self, scripted):
        self._queue = deque(scripted)
        self.sent: list[dict] = []
        self.client = "test-client"

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        for _ in range(3):
            await asyncio.sleep(0)
        if not self._queue:
            raise WebSocketDisconnect()
        return self._queue.popleft()

    async def send_json(self, payload: dict) -> None:
        self.sent.append(payload)


async def test_ws_advance_passes_the_approved_node(monkeypatch):
    calls = []
    async def fake_advance(run, *, emit, **kw):
        calls.append(kw)
    monkeypatch.setattr(M, "advance", fake_advance)
    monkeypatch.setattr(M.manager, "get", lambda run_id: object())
    ws = _FakeWS([json.dumps({"type": "advance", "run_id": "r1", "node": "a.ex"}),
                  json.dumps({"type": "advance", "run_id": "r1"}),
                  json.dumps({"type": "advance", "run_id": "r1", "node": 42})])
    await ws_mod.recon_websocket(ws)
    for _ in range(5):
        await asyncio.sleep(0)
    assert calls == [{"node": "a.ex"}, {}, {}]   # only a real string host is forwarded
