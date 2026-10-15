"""Recon Engine P2.2b — the production stage-runner adapters (src.recon.runners).

build_recon_runners wires the pure driver's injected run_stage/run_select to the REAL
active-funnel runners. These tests exercise the adapter's orchestration — cohort scoring for
auto-select, draining the per-node generator into emit, and folding the governor footprint back
into the funnel — with the underlying runners stubbed, so they stay offline (no network, no DB).
"""
from __future__ import annotations

from src.osint.active_funnel import stages as S
from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.recon import runners as R

# The real stage->runner mapping lives in active_funnel.stages.stage_runner (the single source the
# recon driver and the SSE advance route share), so the leaf-runner seams these tests stub are the
# functions on the stages module (patched via `S`); the recon-only seams (_auto_promote_top_n,
# _schedule_reindex) stay on the runners module (`R`).


def _fingerprinted(funnel: Funnel, value: str, score, *, alive: bool = True) -> Node:
    """Add a node sitting at FINGERPRINT (the cohort SELECT decides on) with an EASM score."""
    n = Node(value, NodeType.HOST, stage=Stage.FINGERPRINT)
    if score is not None:
        n.data["score"] = score
    if not alive:
        n.eliminate(Stage.LIVENESS, "no HTTP/S response")
    funnel.nodes[value] = n
    return n


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


# ── scored auto-promotion (ADR R4) ─────────────────────────────────────────────

def test_auto_promote_marks_top_n_by_score():
    f = Funnel("e1")
    _fingerprinted(f, "a", 90)
    _fingerprinted(f, "b", 40)
    _fingerprinted(f, "c", 70)
    R._auto_promote_top_n(f, 2)
    assert f.nodes["a"].selected is True        # top two by score
    assert f.nodes["c"].selected is True
    assert f.nodes["b"].selected is False       # below the cap


def test_auto_promote_sorts_scoreless_last_and_ignores_dead():
    f = Funnel("e1")
    _fingerprinted(f, "scored", 50)
    _fingerprinted(f, "scoreless", None)
    _fingerprinted(f, "dead", 99, alive=False)   # eliminated → not in the SELECT cohort
    R._auto_promote_top_n(f, 2)
    assert f.nodes["scored"].selected is True
    assert f.nodes["scoreless"].selected is True  # fills the cap, but ranked after the scored one
    assert f.nodes["dead"].selected is False      # never promoted despite the high score


def test_auto_promote_cap_zero_or_negative_promotes_nothing():
    f = Funnel("e1")
    _fingerprinted(f, "a", 90)
    R._auto_promote_top_n(f, 0)
    assert f.nodes["a"].selected is False


def test_auto_promote_clears_stale_selection_outside_top_n():
    # A pre-selected low-scorer (operator click, or a resumed run's stale flag) must not slip
    # through and push the SELECT cohort past the scored cap — auto-select reconciles to EXACTLY
    # the top-N.
    f = Funnel("e1")
    _fingerprinted(f, "hi", 90)
    lo = _fingerprinted(f, "lo", 10)
    lo.selected = True
    R._auto_promote_top_n(f, 1)
    assert f.nodes["hi"].selected is True
    assert f.nodes["lo"].selected is False   # cleared — cap stays authoritative


# ── run_stage: drain → emit → fold footprint ────────────────────────────────────

async def test_run_stage_forwards_events_and_folds_governor_footprint(monkeypatch):
    async def fake_resolve(funnel, *, governor=None, rerun=False, only=None):
        governor.sent += 3           # the adapter must fold these into the funnel meter
        governor.blocks += 1
        yield {"node": "a", "stage": "resolve", "passed": True, "reason": ""}
        yield {"node": "b", "stage": "resolve", "passed": False, "reason": "no DNS resolution"}
    monkeypatch.setattr(S, "run_resolve", fake_resolve)

    f = Funnel("e1")
    events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(emit)
    await run_stage(Stage.RESOLVE, f)

    assert [e["type"] for e in events] == ["recon_node", "recon_node"]
    assert events[0]["node"] == "a" and events[1]["passed"] is False
    assert f.total_requests == 3     # governor.sent folded in
    assert f.total_blocks == 1


async def test_run_stage_visual_takes_no_governor_and_does_not_touch_meter(monkeypatch):
    seen = {}
    async def fake_visual(funnel, engagement_id, *, rerun=False, only=None):
        seen["engagement_id"] = engagement_id
        yield {"node": "a", "stage": "visual", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_visual", fake_visual)

    f = Funnel("eng-77")
    events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(emit)
    await run_stage(Stage.VISUAL, f)

    assert seen["engagement_id"] == "eng-77"   # VISUAL gets engagement_id, not a governor
    assert f.total_requests == 0               # concurrency-bound stage, no footprint meter fold
    assert events[0]["type"] == "recon_node"


async def test_run_stage_folds_footprint_even_when_runner_raises(monkeypatch):
    async def boom(funnel, *, governor=None, rerun=False, only=None):
        governor.sent += 2
        yield {"node": "a", "stage": "liveness", "passed": True, "reason": ""}
        raise RuntimeError("probe blew up mid-stage")
    monkeypatch.setattr(S, "run_liveness", boom)

    f = Funnel("e1")
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(emit)
    try:
        await run_stage(Stage.LIVENESS, f)
    except RuntimeError:
        pass
    assert f.total_requests == 2   # finally-fold ran despite the error (footprint isn't lost)


# ── run_select: promote then run the pure gate ──────────────────────────────────

async def test_run_select_promotes_then_runs_gate_and_emits(monkeypatch):
    drained = {}
    async def fake_select(funnel, *, rerun=False, only=None):
        # By the time the gate runs, the adapter has already marked the cohort.
        drained["selected"] = {v for v, n in funnel.nodes.items() if n.selected}
        yield {"node": "a", "stage": "select", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_select", fake_select)

    f = Funnel("e1")
    _fingerprinted(f, "a", 90)
    _fingerprinted(f, "b", 10)
    events, emit = _emitter()
    _, run_select = R.build_recon_runners(emit)
    await run_select(f, 1)

    assert drained["selected"] == {"a"}            # top-1 promoted before the gate saw the funnel
    assert events[0] == {"type": "recon_node", "node": "a", "stage": "select",
                         "passed": True, "reason": ""}


# ── intel reindex parity (F3) ───────────────────────────────────────────────────

async def test_run_stage_and_run_select_trigger_intel_reindex(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: calls.append(eng))

    async def fake_resolve(funnel, *, governor=None, rerun=False, only=None):
        yield {"node": "a", "stage": "resolve", "passed": True, "reason": ""}
    async def fake_select(funnel, *, rerun=False, only=None):
        yield {"node": "a", "stage": "select", "passed": True, "reason": ""}
    monkeypatch.setattr(S, "run_resolve", fake_resolve)
    monkeypatch.setattr(S, "run_select", fake_select)

    f = Funnel("eng-9")
    _events, emit = _emitter()
    run_stage, run_select = R.build_recon_runners(emit)
    await run_stage(Stage.RESOLVE, f)
    await run_select(f, 1)
    assert calls == ["eng-9", "eng-9"]   # both stage execution and SELECT refresh the index


async def test_run_stage_reindex_fires_even_on_error(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(R, "_schedule_reindex", lambda eng: calls.append(eng))

    async def boom(funnel, *, governor=None, rerun=False, only=None):
        yield {"node": "a", "stage": "liveness", "passed": True, "reason": ""}
        raise RuntimeError("mid-stage crash")
    monkeypatch.setattr(S, "run_liveness", boom)

    f = Funnel("eng-9")
    _events, emit = _emitter()
    run_stage, _ = R.build_recon_runners(emit)
    try:
        await run_stage(Stage.LIVENESS, f)
    except RuntimeError:
        pass
    assert calls == ["eng-9"]   # finally still refreshed the index
