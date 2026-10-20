"""Recon Engine P3c — the Recon Report (src.api.routes.recon_report).

The pure builder recon_report_html renders a recon run + funnel + attribution + passive OSINT into
standalone HTML; the renderers _attribution_html / _passive_html turn phase data into sections. The
route is scoped to kind='recon'. All DB access is through helpers the tests monkeypatch, so these
stay offline.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.recon_report as R
from src.osint.attribution_model import NEEDS_REVIEW, NO_MATCH, VERIFIED

# ── _attribution_html ────────────────────────────────────────────────────────────

def test_attribution_html_renders_candidates_and_asns():
    events = [
        {"type": "info", "message": "noise"},
        {"type": "candidate", "domain": "acme-labs.com", "verdict": VERIFIED, "score": 0.85},
        {"type": "candidate", "domain": "maybe.com", "verdict": NEEDS_REVIEW, "score": 0.0},
        {"type": "asn_candidate", "asn": "64500", "as_name": "ACME-AS", "match_quality": "strong",
         "pivot_term": "Acme"},
    ]
    count, html = R._attribution_html(events)
    assert count == 3                                  # 2 candidates + 1 ASN
    assert "acme-labs.com" in html and "Verified owned" in html
    assert "AS64500" in html and "ACME-AS" in html and "strong" in html
    assert "NOT automatically in scope" in html         # the ADR R5 review-only lede


def test_attribution_html_dedupes_candidate_keeping_later_verdict():
    events = [
        {"type": "candidate", "domain": "acme-labs.com", "verdict": NEEDS_REVIEW, "score": 0.0},
        {"type": "candidate", "domain": "acme-labs.com", "verdict": VERIFIED, "score": 0.85},  # AI update
        {"type": "asn_candidate", "asn": "64500", "pivot_term": "Acme"},
        {"type": "asn_candidate", "asn": "64500", "pivot_term": "Acme Corp"},
    ]
    count, html = R._attribution_html(events)
    assert count == 2                                  # 1 distinct domain + 1 distinct ASN
    assert "Verified owned" in html and "Needs review" not in html


def test_attribution_html_empty_is_dropped():
    assert R._attribution_html([]) == (0, "")
    assert R._attribution_html([{"type": "info", "message": "x"},
                                {"type": "ranking", "candidates": []}]) == (0, "")


def test_attribution_html_no_match_colour():
    _c, html = R._attribution_html(
        [{"type": "candidate", "domain": "nope.com", "verdict": NO_MATCH, "score": 0.0}])
    assert "No match" in html and "var(--muted)" in html


def test_attribution_html_bool_score_is_not_treated_as_numeric():
    # A bool is an int subclass, so a stray score=True must NOT render as 'True' in the Score column
    # (nor sort as 1) — the numeric-score guard excludes bool. A real 0.0 still renders, proving the
    # guard didn't over-reject falsy numbers.
    _c, html = R._attribution_html([
        {"type": "candidate", "domain": "weird.com", "verdict": VERIFIED, "score": True},
        {"type": "candidate", "domain": "real.com", "verdict": VERIFIED, "score": 0.0},
    ])
    assert ">True<" not in html and ">False<" not in html   # bool never shown as a score
    assert ">0.0<" in html                                   # genuine numeric score still rendered


# ── _passive_html ──────────────────────────────────────────────────────────────

def test_passive_html_renders_resolved_subs_and_emails():
    agg = {
        "subs": {"www.acme.com": {"ips": ["1.2.3.4"]},
                 "dangling.acme.com": {"ips": []}},   # unresolved → filtered out
        "emails": ["ceo@acme.com", "ir@acme.com"],
    }
    count, html = R._passive_html(agg)
    assert count == 3                                  # 1 resolved sub + 2 emails
    assert "www.acme.com" in html and "1.2.3.4" in html
    assert "dangling.acme.com" not in html             # unresolved subdomain excluded
    assert "ceo@acme.com" in html


def test_passive_html_empty_is_dropped():
    assert R._passive_html({"subs": {}, "emails": []}) == (0, "")
    assert R._passive_html({}) == (0, "")


# ── recon_report_html (pure builder) ──────────────────────────────────────────────

def _run(target="acme.com", status="done"):
    return {"target": target, "autonomy": "approve-per-phase", "status": status,
            "started_at": "2026-10-19T10:00:00Z", "finished_at": "2026-10-19T10:05:00Z"}


def test_recon_report_html_includes_populated_sections_only():
    eng = {"id": "eng-1", "name": "Acme Q4"}
    attribution = [{"type": "candidate", "domain": "acme-labs.com", "verdict": VERIFIED, "score": 0.9}]
    passive = {"subs": {"www.acme.com": {"ips": ["1.2.3.4"]}}, "emails": []}
    html = R.recon_report_html(eng, [_run()], active_recon=(0, ""),
                               attribution_events=attribution, passive_agg=passive, redact=True)
    assert "Recon Report — Acme Q4" in html
    assert "Recon Runs" in html and "acme.com" in html   # run target in the runs card
    assert "Owner Attribution" in html and "acme-labs.com" in html
    assert "Passive OSINT" in html and "www.acme.com" in html
    assert "Active Recon" not in html                    # (0, "") funnel section dropped


def test_recon_report_html_lists_all_runs():
    # The runs card must show EVERY recon run (the sections aggregate across all of them), not just
    # the newest — otherwise older runs' findings are misattributed to the latest run.
    eng = {"id": "eng-1", "name": "Acme"}
    runs = [_run(target="acme.com", status="done"), _run(target="acme-old.com", status="halted")]
    html = R.recon_report_html(eng, runs, active_recon=(0, ""), attribution_events=[],
                               passive_agg={}, redact=True)
    assert "acme.com" in html and "acme-old.com" in html   # both runs listed
    assert "halted" in html


def test_recon_report_html_redaction_banner_spliced_then_removed():
    eng = {"id": "eng-1", "name": "Acme"}
    on = R.recon_report_html(eng, [_run()], active_recon=(0, ""), attribution_events=[],
                             passive_agg={}, redact=True)
    off = R.recon_report_html(eng, [_run()], active_recon=(0, ""), attribution_events=[],
                              passive_agg={}, redact=False)
    assert R._REDACT_BANNER_MARK not in on and R._REDACT_BANNER_MARK not in off  # placeholder gone both ways
    assert "Recon Runs" in on                            # the always-on runs card still renders


# ── route: /api/recon/report/{engagement_id} ─────────────────────────────────────

def _client() -> TestClient:
    app = FastAPI()
    app.include_router(R.router)
    return TestClient(app)


def _patch_data(monkeypatch, *, eng, recon_runs, attr_events=()):
    monkeypatch.setattr(R, "_load_engagement", lambda e: eng)
    monkeypatch.setattr(R, "get_recon_runs", lambda e: recon_runs)
    monkeypatch.setattr(R, "_active_recon_html", lambda e: (0, ""))
    monkeypatch.setattr(R, "_aggregate_findings", lambda runs: {"subs": {}, "emails": []})

    def _rows(engagement_id, mode):
        if mode == "attribution" and attr_events:
            import json
            return [{"findings_json": json.dumps(list(attr_events))}]
        return []
    monkeypatch.setattr(R, "_load_recon_osint_runs", _rows)


def test_route_404_unknown_engagement(monkeypatch):
    monkeypatch.setattr(R, "_load_engagement", lambda e: None)
    r = _client().get("/api/recon/report/nope")
    assert r.status_code == 404
    assert "engagement not found" in r.json()["detail"]


def test_route_404_when_no_recon_run(monkeypatch):
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"}, recon_runs=[])
    r = _client().get("/api/recon/report/eng-1")
    assert r.status_code == 404
    assert "no recon run" in r.json()["detail"]


def test_route_renders_recon_report(monkeypatch):
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"},
                recon_runs=[_run()],
                attr_events=[{"type": "candidate", "domain": "acme-labs.com",
                              "verdict": VERIFIED, "score": 0.9}])
    r = _client().get("/api/recon/report/eng-1")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Recon Report — Acme" in r.text
    assert "acme-labs.com" in r.text                     # attribution candidate rendered


def test_route_redact_opt_out(monkeypatch):
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"}, recon_runs=[_run()])
    r = _client().get("/api/recon/report/eng-1?redact=0")
    assert r.status_code == 200
    assert R._REDACT_BANNER_MARK not in r.text           # placeholder resolved either way


def test_route_passes_theme_and_redact_to_builder(monkeypatch):
    # The remaining (non-redact/print/tz/hour) query params are the live UI theme colours and must
    # reach the builder, so the recon report matches the operator's system theme (like the other
    # report routes); redact is parsed out separately and NOT treated as a colour key.
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"}, recon_runs=[_run()])
    captured = {}
    def _fake_builder(eng, runs, *, active_recon, attribution_events, passive_agg, theme=None, redact=True):
        captured["theme"] = theme
        captured["redact"] = redact
        return "<html>ok</html>"
    monkeypatch.setattr(R, "recon_report_html", _fake_builder)
    r = _client().get("/api/recon/report/eng-1?bg=%23123456&bronze=%23c08a3e&redact=0&tz=UTC&hour=24")
    assert r.status_code == 200
    assert captured["redact"] is False                        # ?redact=0 opted out
    assert captured["theme"] == {"bg": "#123456", "bronze": "#c08a3e"}   # colours passed, knobs stripped


def test_route_no_theme_params_passes_none(monkeypatch):
    # No colour params → theme=None so the builder uses its default palette (not an empty dict that
    # would blank every CSS var).
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"}, recon_runs=[_run()])
    captured = {}
    def _fake_builder(eng, runs, *, active_recon, attribution_events, passive_agg, theme=None, redact=True):
        captured["theme"] = theme
        return "<html>ok</html>"
    monkeypatch.setattr(R, "recon_report_html", _fake_builder)
    r = _client().get("/api/recon/report/eng-1")
    assert r.status_code == 200
    assert captured["theme"] is None


def test_route_newest_run_verdict_wins_across_runs(monkeypatch):
    # Regression: osint_runs come newest-first; the route must feed events oldest-first so the
    # NEWEST run's verdict wins the dedup. A domain NO_MATCH in an old run and VERIFIED in the newest
    # must render VERIFIED, not the stale NO_MATCH.
    import json
    monkeypatch.setattr(R, "_load_engagement", lambda e: {"id": "eng-1", "name": "Acme"})
    monkeypatch.setattr(R, "get_recon_runs", lambda e: [_run()])
    monkeypatch.setattr(R, "_active_recon_html", lambda e: (0, ""))
    monkeypatch.setattr(R, "_aggregate_findings", lambda runs: {"subs": {}, "emails": []})
    newest = {"findings_json": json.dumps(
        [{"type": "candidate", "domain": "acme-labs.com", "verdict": VERIFIED, "score": 0.9}])}
    older = {"findings_json": json.dumps(
        [{"type": "candidate", "domain": "acme-labs.com", "verdict": NO_MATCH, "score": 0.0}])}
    monkeypatch.setattr(R, "_load_recon_osint_runs",
                        lambda e, mode: ([newest, older] if mode == "attribution" else []))
    r = _client().get("/api/recon/report/eng-1")
    assert r.status_code == 200
    assert "Verified owned" in r.text and "No match" not in r.text   # newest verdict wins


def test_route_tolerates_non_list_attribution_findings_json(monkeypatch):
    # A bad/legacy attribution row whose findings_json is valid JSON but NOT a list (object/scalar)
    # must be skipped, not reach _attribution_html as non-dicts (which would raise -> 500).
    import json
    _patch_data(monkeypatch, eng={"id": "eng-1", "name": "Acme"}, recon_runs=[_run()])
    monkeypatch.setattr(R, "_load_recon_osint_runs",
                        lambda e, mode: ([{"findings_json": json.dumps({"not": "a list"})}]
                                         if mode == "attribution" else []))
    r = _client().get("/api/recon/report/eng-1")
    assert r.status_code == 200                           # skipped the non-list row, no 500
    assert "Owner Attribution" not in r.text              # nothing usable parsed -> section dropped
