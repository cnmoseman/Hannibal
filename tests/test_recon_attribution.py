"""Recon Engine P3b — the owner-attribution phase (src.recon.attribution).

attribution_phase runs the attribution engine (passive, no target contact on the auto path), streams
each candidate/ASN as a recon_node, counts distinct owned-domain and ASN candidates, and persists
them for the recon report. It never touches the funnel or scope (ADR R5). The attribution runner and
persistence are injected, so these tests stay offline — no network, no DB.
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.osint.attribution_model import NEEDS_REVIEW, NO_MATCH, VERIFIED
from src.recon import attribution as A
from src.recon import manager as M


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


def _stub_runner(evs):
    async def run(_owner, _seeds, _engagement_id):
        for e in evs:
            yield e
    return run


async def test_attribution_phase_streams_counts_and_persists():
    evs = [
        {"type": "info", "message": "2 candidate domain(s) to verify"},
        {"type": "candidate", "domain": "acme-corp.com", "verdict": VERIFIED, "score": 0.85},
        {"type": "candidate", "domain": "maybe.com", "verdict": NEEDS_REVIEW, "score": 0.0},
        {"type": "candidate", "domain": "nope.com", "verdict": NO_MATCH, "score": 0.0},
        {"type": "asn_candidate", "asn": "64500", "match_quality": "strong"},
        {"type": "ranking", "candidates": []},
    ]
    persisted = []
    async def _persist(collected):
        persisted.append(collected)
    events, emit = _emitter()

    summary = await A.attribution_phase("eng-1", "acme-corp.com", emit=emit,
                                        run_attribution=_stub_runner(evs), persist=_persist)

    assert summary == {"candidates": 3, "owned": 1, "asns": 1}  # 1 VERIFIED of 3 candidate domains
    assert events[0] == {"type": "recon_stage", "event": "start", "stage": "attribution"}
    # candidate streamed as a recon_node (type preserved), with the attribution subtype under "kind"
    assert {"type": "recon_node", "stage": "attribution", "kind": "candidate",
            "domain": "acme-corp.com", "verdict": VERIFIED, "score": 0.85} in events
    assert {"type": "recon_node", "stage": "attribution", "kind": "asn_candidate",
            "asn": "64500", "match_quality": "strong"} in events
    assert events[-1] == {"type": "recon_stage", "event": "done", "stage": "attribution",
                          "candidates": 3, "owned": 1, "asns": 1}
    assert persisted == [evs]  # every event handed to persist (report reads the full set)


async def test_attribution_phase_dedupes_candidate_and_asn():
    # A candidate re-emitted with an updated verdict, and an ASN surfaced via two pivot terms, must
    # each count ONCE — tallies are over distinct domains/ASNs, not raw events.
    evs = [
        {"type": "candidate", "domain": "acme-corp.com", "verdict": NEEDS_REVIEW, "score": 0.0},
        {"type": "candidate", "domain": "acme-corp.com", "verdict": VERIFIED, "score": 0.85},
        {"type": "asn_candidate", "asn": "64500", "pivot_term": "Acme"},
        {"type": "asn_candidate", "asn": "64500", "pivot_term": "Acme Corp"},
    ]
    _events, emit = _emitter()
    summary = await A.attribution_phase("eng-1", "acme-corp.com", emit=emit,
                                        run_attribution=_stub_runner(evs))
    assert summary == {"candidates": 1, "owned": 1, "asns": 1}


async def test_attribution_phase_empty_counts_zero():
    _events, emit = _emitter()
    summary = await A.attribution_phase("eng-1", "acme-corp.com", emit=emit,
                                        run_attribution=_stub_runner([]))
    assert summary == {"candidates": 0, "owned": 0, "asns": 0}


async def test_attribution_phase_persist_error_does_not_sink_phase():
    evs = [{"type": "candidate", "domain": "acme-corp.com", "verdict": VERIFIED, "score": 0.85}]
    async def boom(_collected):
        raise RuntimeError("db locked")
    _events, emit = _emitter()
    summary = await A.attribution_phase("eng-1", "acme-corp.com", emit=emit,
                                        run_attribution=_stub_runner(evs), persist=boom)
    assert summary == {"candidates": 1, "owned": 1, "asns": 0}  # survived the persistence failure


async def test_attribution_phase_runner_error_propagates():
    async def boom_runner(_owner, _seeds, _engagement_id):
        yield {"type": "candidate", "domain": "a.com", "verdict": VERIFIED}
        raise RuntimeError("attribution blew up")
    _events, emit = _emitter()
    with pytest.raises(RuntimeError):
        await A.attribution_phase("eng-1", "acme-corp.com", emit=emit, run_attribution=boom_runner)


def test_has_candidates_discriminates_signal_from_chatter():
    assert A._has_candidates([{"type": "candidate", "domain": "a.com"}]) is True
    assert A._has_candidates([{"type": "asn_candidate", "asn": "1"}]) is True
    assert A._has_candidates([{"type": "info", "message": "x"},
                              {"type": "ranking", "candidates": []}]) is False
    assert A._has_candidates([]) is False


async def test_run_attribution_phase_records_row_only_when_candidates(monkeypatch):
    # The production wrapper is tested by driving its own persist seam: replace attribution_phase
    # with a fake that feeds the wrapper's _persist a candidate set, and assert the row is written
    # (and seeded from the target). Monkeypatching the phase — resolved as a module global inside
    # run_attribution_phase — keeps this offline without the def-time-bound default-runner footgun.
    recorded = []
    monkeypatch.setattr(A, "_record_attribution_run",
                        lambda eng, tgt, evs: recorded.append((eng, tgt, evs)))

    evs = [{"type": "candidate", "domain": "acme-corp.com", "verdict": VERIFIED, "score": 0.85}]
    async def fake_phase(eng, tgt, *, seeds, emit, persist):
        assert seeds == [tgt]          # wrapper seeds attribution from the recon target
        await persist(evs)
        return {"candidates": 1, "owned": 1, "asns": 0}
    monkeypatch.setattr(A, "attribution_phase", fake_phase)

    _events, emit = _emitter()
    summary = await A.run_attribution_phase("eng-1", "acme-corp.com", emit=emit)
    assert summary["candidates"] == 1
    assert recorded == [("eng-1", "acme-corp.com", evs)]


async def test_run_attribution_phase_skips_row_when_empty(monkeypatch):
    recorded = []
    monkeypatch.setattr(A, "_record_attribution_run",
                        lambda eng, tgt, evs: recorded.append(evs))
    # info/ranking only — nothing worth a review row; the wrapper's _persist should skip the DB row.
    evs = [{"type": "info", "message": "0 candidate domain(s) to verify"},
           {"type": "ranking", "candidates": []}]
    async def fake_phase(eng, tgt, *, seeds, emit, persist):
        await persist(evs)
        return {"candidates": 0, "owned": 0, "asns": 0}
    monkeypatch.setattr(A, "attribution_phase", fake_phase)

    _events, emit = _emitter()
    await A.run_attribution_phase("eng-1", "acme-corp.com", emit=emit)
    assert recorded == []


# ── manager wiring: attribution is part of the fresh-run FRONT phase ──────────────
# These prove src.recon.attribution is actually reached in a run (not dead code): the manager runs
# it right after the passive seed, once per fresh run, best-effort, and never on an alive/resumed
# funnel. They live here (not in the 700-line test_recon_manager.py) alongside the phase tests.

def _run(target="example.com", seeded=False):
    return M.ReconRun(run_id="r", engagement_id="eng-1", level=M.Autonomy.AUTO_WITHIN_SCOPE,
                      select_top_n=10, target=target, seeded=seeded)


def _runners_stub(_emit):
    async def run_stage(_stage, _funnel): ...       # never called (drive_fn is stubbed)
    async def run_select(_funnel, _top_n): ...
    return run_stage, run_select


async def _seed_noop(_eng, _tgt, _funnel, *, emit):
    return 0


async def test_drive_fresh_run_runs_attribution_after_seed():
    order = []
    async def seed(_eng, _tgt, _funnel, *, emit):
        order.append("seed")
        return 0
    async def attr(_eng, _tgt, *, emit):
        order.append("attr")
        return {"candidates": 1, "owned": 1, "asns": 0}
    async def drive_fn(_funnel, **_kw):
        order.append("drive")
        return "done"
    async def load(_eng):
        return Funnel("eng-1")   # empty → fresh → FRONT phase runs

    run = _run()
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                           seed_phase=seed, attr_phase=attr, drive_fn=drive_fn,
                           finish=lambda *a, **k: None, registry=M.ReconManager())
    assert status == "done"
    assert order == ["seed", "attr", "drive"]   # attribution runs after the seed, before driving
    assert run.seeded is True


async def test_drive_attribution_failure_does_not_fail_run():
    # Attribution is enrichment, not the active cohort: a failure is logged and the run continues
    # (contrast the seed, whose failure fails the run).
    async def attr_boom(_eng, _tgt, *, emit):
        raise RuntimeError("attribution backend down")
    async def drive_fn(_funnel, **_kw):
        return "done"
    async def load(_eng):
        return Funnel("eng-1")

    run = _run()
    _events, emit = _emitter()
    status = await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                           seed_phase=_seed_noop, attr_phase=attr_boom, drive_fn=drive_fn,
                           finish=lambda *a, **k: None, registry=M.ReconManager())
    assert status == "done"
    assert run.seeded is True


async def test_drive_does_not_reattribute_on_resume():
    # A resumed run (already seeded) must not re-run the FRONT phase — attribution is once-per-run.
    attr_calls = []
    async def attr(_eng, _tgt, *, emit):
        attr_calls.append(1)
        return {"candidates": 0, "owned": 0, "asns": 0}
    async def drive_fn(_funnel, **_kw):
        return "done"
    async def load(_eng):
        return Funnel("eng-1")   # empty, but run.seeded is already True

    run = _run(seeded=True)
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                  seed_phase=_seed_noop, attr_phase=attr, drive_fn=drive_fn,
                  finish=lambda *a, **k: None, registry=M.ReconManager())
    assert attr_calls == []


async def test_drive_alive_funnel_skips_front_phase():
    # A manual/alive pre-seeded funnel is used as-is: neither the seed nor attribution fire.
    seed_calls, attr_calls = [], []
    async def seed(_eng, _tgt, _funnel, *, emit):
        seed_calls.append(1)
        return 0
    async def attr(_eng, _tgt, *, emit):
        attr_calls.append(1)
        return {"candidates": 0, "owned": 0, "asns": 0}
    async def drive_fn(_funnel, **_kw):
        return "done"
    async def load(_eng):
        f = Funnel("eng-1")
        f.nodes["a.example.com"] = Node("a.example.com", NodeType.HOST, stage=Stage.RESOLVE)  # alive
        return f

    run = _run()
    _events, emit = _emitter()
    await M.drive(run, emit=emit, load_funnel=load, build_runners=_runners_stub,
                  seed_phase=seed, attr_phase=attr, drive_fn=drive_fn,
                  finish=lambda *a, **k: None, registry=M.ReconManager())
    assert seed_calls == [] and attr_calls == []
