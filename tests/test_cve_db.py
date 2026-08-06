"""Offline CVE grading DB: build a compact SQLite from fkie-cad-style NVD 2.0 year feeds
(streamed .xz), then grade CVEs with instant local lookups — no network at grade-time."""
from __future__ import annotations

import asyncio
import json
import lzma

from src.osint import cve_db


def _run(agen):
    async def drive():
        return [ev async for ev in agen]
    return asyncio.run(drive())


# NVD 2.0 `cve` objects, exactly as the fkie-cad per-year feeds store them.
_CVE_A = {"id": "CVE-2019-0211",
          "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
          "weaknesses": [{"description": [{"lang": "en", "value": "CWE-416"}]}],
          "cisaExploitAdd": "2021-11-03"}                      # KEV
_CVE_B = {"id": "CVE-2020-1234",
          "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}]},
          "weaknesses": [{"description": [{"value": "CWE-89"}]}]}   # sqli, no KEV


class _StreamResp:
    def __init__(self, status, data: bytes):
        self.status_code = status
        self._data = data

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def aiter_bytes(self, chunk=65536):
        yield self._data


class _FakeClient:
    """Serves a mapping of url-substring -> raw bytes over the httpx streaming interface."""
    def __init__(self, mapping):
        self._m = mapping

    def stream(self, method, url, timeout=None):
        for key, data in self._m.items():
            if key in url:
                return _StreamResp(200, data)
        return _StreamResp(404, b"")

    async def aclose(self):
        pass


def _xz(cves) -> bytes:
    return lzma.compress(json.dumps(cves).encode())


def test_build_then_grade_offline(tmp_path):
    db = tmp_path / "cve.sqlite"
    client = _FakeClient({"CVE-2019.json.xz": _xz([_CVE_A]),
                          "CVE-2020.json.xz": _xz([_CVE_B])})
    events = _run(cve_db.build_or_update(years=[2019, 2020], client=client, path=db))
    assert events[-1]["done"] is True and events[-1]["count"] == 2

    st = cve_db.status(db)
    assert st["built"] is True and st["count"] == 2 and st["years"] == "2019-2020"

    a = cve_db.grade("CVE-2019-0211", path=db)
    assert a == {"cvss": 7.8, "severity": "high", "cwe": ["CWE-416"],
                 "category": "memory-safety", "kev": True, "epss": None}
    b = cve_db.grade("cve-2020-1234", path=db)                  # case-insensitive
    assert b["cvss"] == 5.0 and b["severity"] == "medium" and b["category"] == "sqli"
    assert b["kev"] is False

    assert cve_db.grade("CVE-1999-9999", path=db) is None       # not in mirror
    assert cve_db.grade("not-a-cve", path=db) is None           # malformed


def test_grade_and_status_when_not_built(tmp_path):
    missing = tmp_path / "nope.sqlite"
    assert cve_db.grade("CVE-2019-0211", path=missing) is None
    assert cve_db.status(missing) == {"built": False, "count": 0, "built_at": "", "years": ""}


def test_build_handles_wrapped_feed_and_bad_feed(tmp_path):
    db = tmp_path / "cve.sqlite"
    # one feed is a single-key-wrapped object (not a bare array); the other 404s.
    wrapped = _xz  # reuse compressor
    client = _FakeClient({"CVE-2019.json.xz":
                          lzma.compress(json.dumps({"cve_count": 1, "cves": [_CVE_A]}).encode())})
    events = _run(cve_db.build_or_update(years=[2019, 2020], client=client, path=db))
    # 2019 parsed from the wrapper; 2020 reported as an error but didn't sink the build
    assert cve_db.grade("CVE-2019-0211", path=db)["category"] == "memory-safety"
    assert any(e.get("error") for e in events) and events[-1]["done"] is True


# ── Lazy per-CVE fetch (single JSON from the GitHub mirror, on demand) ──────────

class _GetResp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


class _GetClient:
    """Serves url-substring -> (status, json) over the httpx `.get()` interface, and counts
    how many network calls actually happened (so we can prove the offline/neg-cache paths)."""
    def __init__(self, mapping):
        self._m = mapping
        self.calls = 0

    async def get(self, url, timeout=None):
        self.calls += 1
        for key, resp in self._m.items():
            if key in url:
                return _GetResp(*resp)
        return _GetResp(404, None)

    async def aclose(self):
        pass


def _no_audit(monkeypatch):
    async def _noop(*a, **k):
        return None
    monkeypatch.setattr(cve_db.audit_exec, "record_api_call", _noop)


def test_raw_cve_url_bucketing():
    # 5-digit sequence: last two digits -> xx
    assert cve_db._raw_cve_url("CVE-2021-44228").endswith(
        "/CVE-2021/CVE-2021-442xx/CVE-2021-44228.json")
    # 4-digit sequence (leading zero preserved)
    assert cve_db._raw_cve_url("CVE-2014-0160").endswith(
        "/CVE-2014/CVE-2014-01xx/CVE-2014-0160.json")
    # case-normalised
    assert cve_db._raw_cve_url("cve-2019-0211").endswith("/CVE-2019-0211.json")


def test_fetch_grade_lazy_then_offline(tmp_path, monkeypatch):
    _no_audit(monkeypatch)
    cve_db._MISSING.clear()
    db = tmp_path / "cve.sqlite"
    client = _GetClient({"CVE-2019-0211.json": (200, _CVE_A)})

    got = asyncio.run(cve_db.fetch_grade("CVE-2019-0211", client=client, path=db))
    assert got == {"cvss": 7.8, "severity": "high", "cwe": ["CWE-416"],
                   "category": "memory-safety", "kev": True, "epss": None}
    assert client.calls == 1                       # one network fetch

    # It was upserted, so a second lookup is served from SQLite with NO new network call.
    again = asyncio.run(cve_db.fetch_grade("CVE-2019-0211", client=client, path=db))
    assert again == got and client.calls == 1
    assert cve_db.grade("CVE-2019-0211", path=db) == got   # plain offline grade() now hits


def test_fetch_grade_404_negative_cache(tmp_path, monkeypatch):
    _no_audit(monkeypatch)
    cve_db._MISSING.clear()
    db = tmp_path / "cve.sqlite"
    client = _GetClient({})                         # everything 404s

    assert asyncio.run(cve_db.fetch_grade("CVE-2000-1111", client=client, path=db)) is None
    assert client.calls == 1 and "CVE-2000-1111" in cve_db._MISSING

    # Negative cache short-circuits the refetch — no second network call.
    assert asyncio.run(cve_db.fetch_grade("CVE-2000-1111", client=client, path=db)) is None
    assert client.calls == 1


def test_fetch_grade_malformed_id_is_none(monkeypatch):
    _no_audit(monkeypatch)
    assert asyncio.run(cve_db.fetch_grade("not-a-cve")) is None
