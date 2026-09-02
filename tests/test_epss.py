"""EPSS enrichment for the CVE mirror — batch fetch from FIRST.org + persistence.

Hermetic: FIRST.org is a fake client, the mirror is a tmp SQLite, and the audit
recorder is neutralized so no context/DB is required.
"""
from __future__ import annotations

import asyncio

import pytest

from src.osint import cve_db

_CVE = {
    "id": "CVE-2021-26855",
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]},
    "cisaExploitAdd": "2021-03-03",
}


@pytest.fixture(autouse=True)
def _no_audit(monkeypatch):
    async def noop(*a, **k):
        return None
    monkeypatch.setattr(cve_db.audit_exec, "record_api_call", noop)


def _seed(path):
    with cve_db._connect(path) as c:
        cve_db._upsert(c, cve_db._record(_CVE))


# ── schema migration + set_epss / grade ───────────────────────────────────────

def test_grade_carries_epss_none_until_enriched(tmp_path):
    p = tmp_path / "cve.sqlite"
    _seed(p)
    g = cve_db.grade("CVE-2021-26855", path=p)
    assert g is not None
    assert g["kev"] is True          # KEV still works (cisaExploitAdd)
    assert g["epss"] is None         # not enriched yet


def test_set_epss_and_grade_roundtrip(tmp_path):
    p = tmp_path / "cve.sqlite"
    _seed(p)
    assert cve_db.set_epss("CVE-2021-26855", 0.974, path=p) is True
    assert cve_db.grade("CVE-2021-26855", path=p)["epss"] == pytest.approx(0.974)


def test_set_epss_false_for_unmirrored_or_bad_input(tmp_path):
    p = tmp_path / "cve.sqlite"
    _seed(p)
    assert cve_db.set_epss("CVE-2000-9999", 0.5, path=p) is False   # no such row
    assert cve_db.set_epss("CVE-2021-26855", None, path=p) is False  # nothing to set


# ── fetch_epss (FIRST.org batch) ──────────────────────────────────────────────

class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._p = payload

    def json(self):
        return self._p


class _Client:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status
        self.calls = []

    async def get(self, url, params=None, timeout=None):
        self.calls.append(params)
        return _Resp(self.status, self.payload)

    async def aclose(self):
        pass


def test_fetch_epss_parses_probabilities():
    payload = {"status": "OK", "data": [
        {"cve": "CVE-2021-26855", "epss": "0.97400", "percentile": "0.999"},
        {"cve": "CVE-2019-0708", "epss": "0.90210", "percentile": "0.99"}]}
    out = asyncio.run(cve_db.fetch_epss(["CVE-2021-26855", "CVE-2019-0708"], client=_Client(payload)))
    assert out == pytest.approx({"CVE-2021-26855": 0.974, "CVE-2019-0708": 0.9021})


def test_fetch_epss_empty_ids_makes_no_call():
    client = _Client({"data": []})
    assert asyncio.run(cve_db.fetch_epss([], client=client)) == {}
    assert client.calls == []


def test_fetch_epss_empty_on_non_200():
    assert asyncio.run(cve_db.fetch_epss(["CVE-2021-26855"], client=_Client({"data": []}, status=500))) == {}


def test_fetch_epss_ignores_malformed_rows():
    payload = {"data": [{"cve": "CVE-2021-26855", "epss": "not-a-number"},
                        {"cve": "", "epss": "0.5"},
                        {"cve": "CVE-2019-0708", "epss": "0.42"}]}
    out = asyncio.run(cve_db.fetch_epss(["CVE-2021-26855", "CVE-2019-0708"], client=_Client(payload)))
    assert out == {"CVE-2019-0708": pytest.approx(0.42)}


# ── epss signal adapter wraps cve_db.fetch_epss (single source of truth) ──────
def test_epss_signal_wrapper_delegates_to_cve_db(monkeypatch):
    from src.osint.cve_sources import epss as epss_sig

    async def fake_fetch(ids, *, client=None):
        assert ids == ["CVE-2021-26855"]
        return {"CVE-2021-26855": 0.5}
    monkeypatch.setattr(cve_db, "fetch_epss", fake_fetch)
    out = asyncio.run(epss_sig.enrich(["CVE-2021-26855"], client=None))
    assert out == {"CVE-2021-26855": {"epss": 0.5}}
