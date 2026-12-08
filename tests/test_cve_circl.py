"""Hermetic tests for the CIRCL Vulnerability-Lookup known-exploited SIGNAL overlay.

Payloads are trimmed from real https://vulnerability.circl.lu/api/kev responses (2026-12-04).
No live network: the httpx client is stubbed and audit_exec.record_api_call is neutralized.
"""
from __future__ import annotations

import pytest

from src.osint.cve_sources import circl, registry


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    async def _noop(*a, **k):
        return None
    monkeypatch.setattr("src.osint.audit_exec.record_api_call", _noop)
    circl._reset_state()
    yield
    circl._reset_state()


class _Resp:
    def __init__(self, status, payload, headers=None):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        return self._payload


class _Client:
    """Returns queued responses in order (the last one repeats)."""
    def __init__(self, *resps):
        self._resps = list(resps)
        self.calls = []

    async def get(self, url, **kw):
        self.calls.append((url, kw))
        return self._resps.pop(0) if len(self._resps) > 1 else self._resps[0]


def _kev(cid, src, exploited=True):
    return {"vulnerability": {"vulnId": cid, "altId": []},
            "status": {"exploited": exploited, "status_reason": "confirmed"},
            "evidence": ([{"type": "honeypot", "source": src}] if src else [])}


PAYLOAD = {"metadata": {"count": 4, "page": 1, "per_page": 1000}, "data": [
    _kev("CVE-2021-44228", "cisa-kev"),
    _kev("CVE-2021-44228", "shadowserver"),
    _kev("CVE-2023-4966", "SiberKapan"),
    _kev("CVE-2023-4966", ""),                      # a catalogue entry with no evidence block
]}


async def test_marks_exploited_kev_and_catalogues():
    c = _Client(_Resp(200, PAYLOAD))
    out = await circl.enrich(["CVE-2021-44228", "cve-2023-4966", "CVE-2014-0160"], client=c)
    assert out["CVE-2021-44228"] == {"exploited": True, "kev": True,
                                     "exploited_by": ["cisa-kev", "shadowserver"]}
    # Not on CISA's list -> exploited but NOT kev; the evidence-less entry adds no name.
    assert out["CVE-2023-4966"] == {"exploited": True, "exploited_by": ["siberkapan"]}
    assert "CVE-2014-0160" not in out                # in no catalogue -> no overlay
    url, kw = c.calls[0]
    assert url == "https://vulnerability.circl.lu/api/kev"
    assert set(kw["params"]["vuln_ids"].split(",")) == {"CVE-2021-44228", "CVE-2023-4966",
                                                        "CVE-2014-0160"}
    assert "X-API-KEY" not in kw.get("headers", {})


async def test_status_not_exploited_is_ignored():
    payload = {"data": [_kev("CVE-2021-44228", "cisa-kev", exploited=False)]}
    assert await circl.enrich(["CVE-2021-44228"], client=_Client(_Resp(200, payload))) == {}


async def test_api_key_sent_as_header():
    c = _Client(_Resp(200, PAYLOAD))
    await circl.enrich(["CVE-2021-44228"], client=c, api_key="k123")
    assert c.calls[0][1]["headers"]["X-API-KEY"] == "k123"


async def test_batches_of_100_ids():
    ids = [f"CVE-2020-{i:05d}" for i in range(250)]
    c = _Client(_Resp(200, {"data": []}))
    await circl.enrich(ids, client=c)
    assert [len(kw["params"]["vuln_ids"].split(",")) for _, kw in c.calls] == [100, 100, 50]


async def test_cache_avoids_refetch_including_negative_results():
    c = _Client(_Resp(200, PAYLOAD))
    first = await circl.enrich(["CVE-2021-44228", "CVE-2014-0160"], client=c)
    again = await circl.enrich(["CVE-2021-44228", "CVE-2014-0160"], client=c)
    assert first == again and len(c.calls) == 1      # both ids (hit + miss) served from cache


async def test_rate_limit_backs_off_and_returns_partial():
    c = _Client(_Resp(429, {}, {"Retry-After": "60"}))
    assert await circl.enrich(["CVE-2021-44228"], client=c) == {}
    # During the cool-down no request is made at all.
    assert await circl.enrich(["CVE-2023-4966"], client=c) == {}
    assert len(c.calls) == 1


async def test_failures_never_raise_and_are_not_cached():
    class _Boom:
        calls = 0

        async def get(self, *a, **k):
            _Boom.calls += 1
            raise RuntimeError("network down")
    assert await circl.enrich(["CVE-2021-44228"], client=_Boom()) == {}
    # A wrong-shaped 200 body is tolerated too.
    assert await circl.enrich(["CVE-2021-44228"], client=_Client(_Resp(200, ["x"]))) == {}
    # A transport failure is not cached as "not exploited": the next call asks again.
    ok = await circl.enrich(["CVE-2021-44228"], client=_Client(_Resp(200, PAYLOAD)))
    assert ok["CVE-2021-44228"]["exploited"] is True


async def test_no_valid_ids_makes_no_call():
    c = _Client(_Resp(200, PAYLOAD))
    assert await circl.enrich(["not-a-cve", ""], client=c) == {}
    assert c.calls == []


# ── registry wiring: off by default, applied when enabled ─────────────────────
async def _run_auto(monkeypatch, enabled):
    from src.osint import cve_lookup
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd"])
    monkeypatch.setattr(registry, "_circl_enabled", lambda: enabled)

    async def nvd_ok(term, *, api_key, limit, client):
        return [{"cve_id": "CVE-2023-4966", "cvss": 9.4, "severity": "critical", "source": "nvd"}]
    async def no_signal(*a, **k):
        return {}
    calls = []
    async def fake_circl(ids, *, client, api_key=None):
        calls.append(list(ids))
        return {"CVE-2023-4966": {"exploited": True, "kev": True,
                                  "exploited_by": ["cisa-kev", "shadowserver"]}}
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_ok)
    monkeypatch.setattr(registry.epss, "enrich", no_signal)
    monkeypatch.setattr(registry.cvecrowd, "enrich", no_signal)
    monkeypatch.setattr(registry.circl, "enrich", fake_circl)
    records, _ = await registry.discover_all("citrix adc", "13.1", source="auto",
                                             client=_Client(_Resp(200, {})), creds={})
    return records[0], calls


async def test_registry_skips_circl_when_disabled(monkeypatch):
    rec, calls = await _run_auto(monkeypatch, enabled=False)
    assert calls == [] and not rec.get("exploited") and "exploited_by" not in rec


async def test_registry_applies_circl_when_enabled(monkeypatch):
    rec, calls = await _run_auto(monkeypatch, enabled=True)
    assert calls == [["CVE-2023-4966"]]
    assert rec["exploited"] is True and rec["kev"] is True
    assert rec["exploited_by"] == ["cisa-kev", "shadowserver"]


def test_circl_is_off_by_default():
    from src.config import OSINTConfig
    assert OSINTConfig().circl_signals is False


def test_grounding_names_the_catalogues():
    from src.osint import cve_grounding
    line = cve_grounding._line("CVE-2023-4966", {"exploited": True,
                                                 "exploited_by": ["cisa-kev", "shadowserver"]})
    assert "exploited (cisa-kev, shadowserver)" in line
    # Without catalogue names (a CVE Crowd hit) the plain flag is unchanged.
    assert cve_grounding._line("CVE-2023-4966", {"exploited": True}).endswith("exploited")


async def test_truncated_page_does_not_cache_misses():
    page = {"metadata": {"count": 5000, "page": 1, "per_page": 1000},
            "data": [_kev("CVE-2021-44228", "cisa-kev")]}
    c = _Client(_Resp(200, page))
    await circl.enrich(["CVE-2021-44228", "CVE-2014-0160"], client=c)
    await circl.enrich(["CVE-2021-44228", "CVE-2014-0160"], client=c)
    # The hit is cached; the miss is asked for again because page 1 was not the whole answer.
    assert c.calls[1][1]["params"]["vuln_ids"] == "CVE-2014-0160"


# ── signals_for: the overlays for CVE ids already in hand (e.g. Shodan's) ─────
async def test_signals_for_returns_only_set_fields(monkeypatch):
    monkeypatch.setattr(registry, "_circl_enabled", lambda: True)

    async def fake_epss(ids, *, client):
        return {"CVE-2023-4966": {"epss": 0.97}}
    async def fake_crowd(ids, *, client, api_key=None):
        return {"CVE-2023-4966": {"trending": True}}
    async def fake_circl(ids, *, client, api_key=None):
        assert api_key == "k"                        # the saved key is passed through
        return {"CVE-2023-4966": {"exploited": True, "kev": True, "exploited_by": ["cisa-kev"]}}
    monkeypatch.setattr(registry.epss, "enrich", fake_epss)
    monkeypatch.setattr(registry.cvecrowd, "enrich", fake_crowd)
    monkeypatch.setattr(registry.circl, "enrich", fake_circl)
    monkeypatch.setattr("src.osint.cve_db.set_epss", lambda *a, **k: None)
    out = await registry.signals_for(["cve-2023-4966", "CVE-2014-0160"],
                                     client=_Client(_Resp(200, {})),
                                     creds={"circl_api_key": "k"})
    assert out == {"CVE-2023-4966": {"epss": 0.97, "trending": True, "exploited": True,
                                     "kev": True, "exploited_by": ["cisa-kev"]}}


async def test_signals_for_empty_and_failure_return_empty(monkeypatch):
    assert await registry.signals_for([], client=_Client(_Resp(200, {})), creds={}) == {}

    async def boom(*a, **k):
        raise RuntimeError("down")
    monkeypatch.setattr(registry, "_apply_signals", boom)
    assert await registry.signals_for(["CVE-2023-4966"], client=_Client(_Resp(200, {})),
                                      creds={}) == {}


async def test_signals_for_skips_epss_for_ids_already_scored(monkeypatch):
    monkeypatch.setattr(registry, "_circl_enabled", lambda: False)
    asked = []

    async def fake_epss(ids, *, client):
        asked.append(sorted(ids))
        return {}
    async def none(*a, **k):
        return {}
    monkeypatch.setattr(registry.epss, "enrich", fake_epss)
    monkeypatch.setattr(registry.cvecrowd, "enrich", none)
    c = _Client(_Resp(200, {}))
    await registry.signals_for(["CVE-2023-4966", "CVE-2014-0160"], client=c, creds={},
                               skip_epss=["cve-2023-4966"])
    assert asked == [["CVE-2014-0160"]]
    await registry.signals_for(["CVE-2023-4966"], client=c, creds={}, skip_epss=["CVE-2023-4966"])
    assert asked == [["CVE-2014-0160"]]             # nothing left to score: no EPSS call
