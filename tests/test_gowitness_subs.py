"""Folding gowitness-capture hosts into the engagement subdomain list (in-scope only)."""
from __future__ import annotations

import json

import pytest

from src import database
from src.api.routes.osint import _persist_gowitness_subs
from src.api.routes.report_full import _aggregate_findings
from src.osint import screenshots


# ── host extraction ────────────────────────────────────────────────────────────

def test_hosts_from_web_intel_pulls_url_and_final_url_deduped():
    intel = {"results": [
        {"url": "https://a.acme.com/login", "final_url": "https://sso.acme.com/"},
        {"url": "https://a.acme.com/", "final_url": ""},              # dupe host, no redirect
        {"url": "http://b.acme.com:8080/x", "final_url": "https://b.acme.com/x"},
    ]}
    assert screenshots.hosts_from_web_intel(intel) == ["a.acme.com", "sso.acme.com", "b.acme.com"]


def test_hosts_from_web_intel_empty():
    assert screenshots.hosts_from_web_intel({}) == []
    assert screenshots.hosts_from_web_intel({"results": []}) == []


# ── aggregate folds gowitness_subs into the subdomain list ─────────────────────

def test_aggregate_folds_gowitness_subs():
    run = {"findings_json": json.dumps([
        {"check": "gowitness_subs", "data": {"subdomains": ["new.acme.com", "extra.acme.com"]}},
    ])}
    agg = _aggregate_findings([run])
    assert "new.acme.com" in agg["subs"] and "extra.acme.com" in agg["subs"]
    assert "gowitness" in agg["subs"]["new.acme.com"]["sources"]


# ── persist: scope-gated, IP/dupe-skipping, writes a run ───────────────────────

@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t',?, 'active','now','now')",
                  (json.dumps({"in_scope": ["acme.com"]}),))
    return "e1"


def test_persist_gowitness_subs_scope_filters_and_dedupes(db):
    intel = {"results": [
        {"url": "https://new.acme.com/", "final_url": "https://sso.acme.com/"},   # both in scope
        {"url": "https://known.acme.com/", "final_url": ""},                       # already known
        {"url": "https://evil.example.com/", "final_url": ""},                     # OUT of scope
        {"url": "https://1.2.3.4/", "final_url": ""},                              # bare IP
    ]}
    added = _persist_gowitness_subs("e1", intel, json.dumps({"in_scope": ["acme.com"]}),
                                    "acme.com", existing={"known.acme.com"})
    assert added == ["new.acme.com", "sso.acme.com"]        # in-scope, novel, no IP/dupe

    # A gowitness_subs run was persisted and the aggregator now surfaces the new hosts.
    with database.get_conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM osint_runs WHERE engagement_id='e1'").fetchall()]
    assert len(rows) == 1
    agg = _aggregate_findings(rows)
    assert "new.acme.com" in agg["subs"] and "sso.acme.com" in agg["subs"]


def test_persist_gowitness_subs_no_new_hosts_writes_nothing(db):
    intel = {"results": [{"url": "https://known.acme.com/", "final_url": ""}]}
    added = _persist_gowitness_subs("e1", intel, json.dumps({"in_scope": ["acme.com"]}),
                                    "acme.com", existing={"known.acme.com"})
    assert added == []
    with database.get_conn() as c:
        n = c.execute("SELECT COUNT(*) AS n FROM osint_runs").fetchone()["n"]
    assert n == 0
