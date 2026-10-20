"""Recon Engine P3a — the passive-OSINT seed phase (src.recon.seed).

passive_seed runs passive OSINT (no target contact), streams findings, seeds the funnel from the
hosts/IPs they surface, and scope-gates the result. The passive runner + persistence are injected,
so these tests stay offline — no network, no DB.
"""
from __future__ import annotations

import pytest

from src.osint.active_funnel.model import Funnel
from src.recon import seed as S


def _emitter():
    events: list[dict] = []
    async def emit(ev):
        events.append(ev)
    return events, emit


def _stub_passive(findings):
    async def run(_target, _engagement_id):
        for f in findings:
            yield f
    return run


async def test_passive_seed_seeds_streams_and_scope_gates():
    findings = [{"check": "cert_transparency",
                 "data": {"subdomains": ["www.example.com", "api.example.com", "evil.com"]}}]
    persisted = []
    async def _persist(evs):
        persisted.append(evs)
    funnel = Funnel("eng-1")
    scope = {"domains": ["example.com"]}
    events, emit = _emitter()

    added = await S.passive_seed("eng-1", "example.com", funnel, scope, emit=emit,
                                 run_passive=_stub_passive(findings), persist=_persist)

    assert added == 2                                     # alive IN-SCOPE cohort (evil.com dropped)
    assert funnel.nodes["www.example.com"].alive is True
    assert funnel.nodes["api.example.com"].alive is True
    assert funnel.nodes["evil.com"].alive is False        # out-of-scope → eliminated at SEED
    assert events[0] == {"type": "recon_stage", "event": "start", "stage": "passive"}
    assert {"type": "recon_node", "stage": "passive", **findings[0]} in events
    assert events[-1] == {"type": "recon_stage", "event": "done", "stage": "passive", "seeded": 2}
    assert persisted == [findings]                        # the finding events were handed to persist


async def test_passive_seed_counts_mixed_case_hosts():
    # The reported 'seeded' count normalizes the lookup like funnel.seed (strip().lower()), so a
    # mixed-case / whitespaced surfaced host is counted, not undercounted, in the recon_stage
    # done{seeded} the ReconRunner shows.
    findings = [{"check": "cert_transparency",
                 "data": {"subdomains": ["WWW.Example.com", " api.example.com "]}}]
    funnel = Funnel("eng-1")
    events, emit = _emitter()
    async def _persist(_evs):
        pass
    added = await S.passive_seed("eng-1", "example.com", funnel, {"domains": ["example.com"]},
                                 emit=emit, run_passive=_stub_passive(findings), persist=_persist)
    assert added == 2                                       # both in-scope hosts counted
    assert events[-1]["seeded"] == 2                        # count not deflated by case/whitespace


async def test_passive_seed_persist_error_does_not_sink_seed():
    findings = [{"check": "subdomains", "data": {"subdomains": ["a.example.com"]}}]
    funnel = Funnel("eng-1")
    async def boom(_events):
        raise RuntimeError("db locked")
    _events, emit = _emitter()

    added = await S.passive_seed("eng-1", "example.com", funnel, {"domains": ["example.com"]},
                                 emit=emit, run_passive=_stub_passive(findings), persist=boom)
    assert added == 1                                     # seed survived the persistence failure
    assert funnel.nodes["a.example.com"].alive is True


async def test_passive_seed_runner_error_propagates():
    async def boom_runner(_target, _engagement_id):
        yield {"check": "x", "data": {}}
        raise RuntimeError("passive blew up")
    funnel = Funnel("eng-1")
    _events, emit = _emitter()

    with pytest.raises(RuntimeError):
        await S.passive_seed("eng-1", "example.com", funnel, {"domains": ["example.com"]},
                             emit=emit, run_passive=boom_runner)


async def test_passive_seed_empty_findings_seeds_nothing():
    funnel = Funnel("eng-1")
    events, emit = _emitter()
    added = await S.passive_seed("eng-1", "example.com", funnel, {"domains": ["example.com"]},
                                 emit=emit, run_passive=_stub_passive([]))
    assert added == 0
    assert events[-1] == {"type": "recon_stage", "event": "done", "stage": "passive", "seeded": 0}


async def test_run_passive_seed_skips_osint_row_when_sweep_empty(monkeypatch):
    # run_passive_seed must NOT inject an empty 'complete' passive osint_runs row when the sweep
    # surfaced nothing (it would clutter the report run-list / RAG).
    recorded = []
    from src.osint.active_funnel import store
    monkeypatch.setattr(S, "_load_scope_json", lambda eng: {"domains": ["example.com"]})
    monkeypatch.setattr(S, "_record_passive_run", lambda eng, tgt, evs: recorded.append(evs))
    monkeypatch.setattr(store, "save_funnel", lambda f, **k: None)

    async def empty_sweep(_eng, _tgt, funnel, scope, *, emit, persist):
        await persist([])          # the default _persist should skip the DB row on empty
        return 0
    monkeypatch.setattr(S, "passive_seed", empty_sweep)

    _events, emit = _emitter()
    added = await S.run_passive_seed("eng-1", "example.com", Funnel("eng-1"), emit=emit)
    assert added == 0
    assert recorded == []          # empty sweep → no osint_runs row written


async def test_run_passive_seed_records_osint_row_when_sweep_has_findings(monkeypatch):
    recorded = []
    from src.osint.active_funnel import store
    monkeypatch.setattr(S, "_load_scope_json", lambda eng: {"domains": ["example.com"]})
    monkeypatch.setattr(S, "_record_passive_run", lambda eng, tgt, evs: recorded.append(evs))
    monkeypatch.setattr(store, "save_funnel", lambda f, **k: None)

    findings = [{"check": "subdomains", "data": {"subdomains": ["a.example.com"]}}]
    async def real_sweep(_eng, _tgt, funnel, scope, *, emit, persist):
        await persist(findings)
        return 1
    monkeypatch.setattr(S, "passive_seed", real_sweep)

    _events, emit = _emitter()
    await S.run_passive_seed("eng-1", "example.com", Funnel("eng-1"), emit=emit)
    assert recorded == [findings]  # non-empty sweep → persisted
