"""Reliability fixes for the audit's R2/R3 findings.

  R2  /healthz must not full-scan (SELECT + materialize) the findings/events/audit
      tables on every 5s poll — a cheap COUNT(*) probe carries the same contract.
  R3  loading the dashboard ('/') must not trigger a store.aggregates scan whose
      rows render() then discards.
"""

from __future__ import annotations

import importlib
import inspect

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from command_post import dashboard  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_VIEWER = ("admin", "changeme")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _seed(c: TestClient) -> None:
    body = {"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp-crit", "severity": "critical", "title": "SQLi", "asset": "h1", "source": "nuclei"},
        {"fingerprint": "fp-high", "severity": "high", "title": "XSS", "asset": "h2", "source": "nuclei"},
    ]}
    assert c.post("/v1/push", headers=_ALICE, json=body).status_code == 200


# ── R2: /healthz keeps its contract via a cheap path ───────────────────────────

def test_healthz_contract_shape(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.get("/healthz")
    assert r.status_code == 200
    j = r.json()
    assert j["status"] == "ok"
    # Minimal liveness only — must NOT disclose aggregate activity counts.
    assert set(j) == {"status"}
    for leaked in ("findings", "events", "audit_len"):
        assert leaked not in j


def test_healthz_does_not_scan_the_aggregates_table(monkeypatch):
    # A dict whose full-row read (.values/.items/iteration) explodes — proving the
    # health poll never materializes (or even counts) the finding rows.
    c = _client(monkeypatch)
    _seed(c)
    store = c.app.state.store

    class _CountOnly(dict):
        def values(self):
            raise AssertionError("/healthz must not scan store.aggregates rows")

        def __iter__(self):
            raise AssertionError("/healthz must not scan store.aggregates rows")

    store.aggregates = _CountOnly(store.aggregates)
    r = c.get("/healthz")
    assert r.status_code == 200
    assert "findings" not in r.json()  # no counts exposed, no row scan


def test_pgstore_health_stats_uses_count_not_full_scan():
    # Exercise PgStore.health_stats without a live DB: bypass __init__ (no psycopg
    # connect) and record the SQL it issues. It must be a single COUNT(*) round-trip,
    # never the full-column SELECTs the aggregates/events/audit properties run.
    from command_post.db import PgStore

    pg = object.__new__(PgStore)
    calls: list[str] = []

    def _fake_all(sql, params=()):
        calls.append(sql)
        return [{"findings": 3, "events": 5, "audit": 7}]

    pg._all = _fake_all  # type: ignore[attr-defined]
    stats = pg.health_stats()

    assert stats == {"findings": 3, "events": 5, "audit_len": 7}
    assert len(calls) == 1, "one round-trip, not three property scans"
    sql = calls[0].upper()
    assert sql.count("COUNT(*)") == 3
    assert "FINDINGS_AGG" in sql and "EVENT_LOG" in sql and "AUDIT_CHAIN" in sql


# ── R3: dashboard load performs no discarded scan ──────────────────────────────

def test_render_takes_no_data_argument():
    # The discarded aggregates arg is gone from render()'s signature.
    assert list(inspect.signature(dashboard.render).parameters) == []
    html = dashboard.render()
    assert "COMM" in html and "POST" in html  # data-free shell still renders


def test_dashboard_load_does_not_scan_aggregates(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    store = c.app.state.store

    class _NoScan(dict):
        def values(self):
            raise AssertionError("dashboard load must not scan store.aggregates")

    store.aggregates = _NoScan(store.aggregates)
    r = c.get("/", auth=_VIEWER)
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
