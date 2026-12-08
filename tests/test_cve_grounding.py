"""Hermetic tests for chat CVE grounding — no network (fetch_grade is monkeypatched)."""
from __future__ import annotations

import asyncio

import pytest

from src.osint import cve_grounding


def test_extract_dedupes_and_caps():
    text = "See CVE-2021-44228 and cve-2021-44228 again, plus CVE-2014-0160."
    assert cve_grounding._extract(text) == ["CVE-2021-44228", "CVE-2014-0160"]
    many = " ".join(f"CVE-2020-{i:04d}" for i in range(20))
    assert len(cve_grounding._extract(many, limit=8)) == 8


def test_line_formats_fields():
    g = {"cvss": 10.0, "severity": "critical", "kev": True, "category": "rce"}
    assert cve_grounding._line("CVE-2021-44228", g) == "CVE-2021-44228  CVSS 10 critical · KEV · RCE"
    # A real CVE with no score on record still grounds (confirms the ID exists).
    assert "no CVSS on record" in cve_grounding._line("CVE-2000-0001", {"cvss": None})


def test_line_includes_epss_percent():
    g = {"cvss": 9.8, "severity": "critical", "epss": 0.9744, "kev": True, "category": "rce"}
    assert cve_grounding._line("CVE-2019-0708", g) == \
        "CVE-2019-0708  CVSS 9.8 critical · EPSS 97% · KEV · RCE"


def test_ground_enriches_and_shows_epss(monkeypatch):
    _patch(monkeypatch, {"CVE-2019-0708": {"cvss": 9.8, "severity": "critical",
                                           "kev": True, "category": "rce", "epss": None}})
    async def fake_epss(ids, *, client=None):
        return {"CVE-2019-0708": 0.90}
    monkeypatch.setattr(cve_grounding.cve_db, "fetch_epss", fake_epss)
    # Don't touch the real mirror when persisting the enriched score.
    monkeypatch.setattr(cve_grounding.cve_db, "set_epss", lambda *a, **k: True)
    out = asyncio.run(cve_grounding.ground("BlueKeep is CVE-2019-0708."))
    assert "EPSS 90%" in out


def _patch(monkeypatch, table: dict):
    async def fake_fetch(cid, *, client=None, path=None):
        return table.get(cid)
    monkeypatch.setattr(cve_grounding.cve_db, "fetch_grade", fake_fetch)
    # Neutralize the real HTTP client so nothing can touch the network.
    class _Dummy:
        async def aclose(self): ...
    monkeypatch.setattr(cve_grounding.http_client, "async_client", lambda **kw: _Dummy())


def test_ground_appends_block(monkeypatch):
    _patch(monkeypatch, {"CVE-2021-44228": {"cvss": 10.0, "severity": "critical",
                                            "kev": True, "category": "rce"}})
    out = asyncio.run(cve_grounding.ground("Log4Shell is CVE-2021-44228."))
    assert out.startswith("Log4Shell is CVE-2021-44228.")
    assert cve_grounding._HEADER in out
    assert "CVE-2021-44228  CVSS 10 critical · KEV · RCE" in out


def test_ground_noop_when_no_ids(monkeypatch):
    _patch(monkeypatch, {})
    assert asyncio.run(cve_grounding.ground("no cves here")) == "no cves here"


def test_ground_noop_when_nothing_resolves(monkeypatch):
    # Fabricated / unknown ID → fetch returns None → text unchanged (visibly ungrounded).
    _patch(monkeypatch, {})
    text = "I think CVE-2099-99999 is relevant."
    assert asyncio.run(cve_grounding.ground(text)) == text


def test_ground_fail_open_on_error(monkeypatch):
    async def boom(cid, *, client=None, path=None):
        raise RuntimeError("network exploded")
    monkeypatch.setattr(cve_grounding.cve_db, "fetch_grade", boom)
    class _Dummy:
        async def aclose(self): ...
    monkeypatch.setattr(cve_grounding.http_client, "async_client", lambda **kw: _Dummy())
    text = "CVE-2021-44228 mentioned."
    # gather(return_exceptions=True) swallows the per-CVE error → no lines → unchanged.
    assert asyncio.run(cve_grounding.ground(text)) == text


def test_line_renders_trending_and_exploited_chips():
    g = {"cvss": 10.0, "severity": "critical", "kev": True, "category": "rce",
         "trending": True, "exploited": True}
    line = cve_grounding._line("CVE-2021-44228", g)
    assert "· exploited" in line and "· trending" in line
    # absent signals add no chip (back-compat with the existing formatting tests)
    assert "trending" not in cve_grounding._line("CVE-2000-0001", {"cvss": 5.0})


def test_ground_adds_live_signals_and_catalogues(monkeypatch):
    """Chat grounding asks the live signals too, so an exploited CVE names its catalogues."""
    from src.osint.cve_sources import registry
    _patch(monkeypatch, {"CVE-2014-0160": {"cvss": 7.5, "severity": "high", "kev": False,
                                           "category": None, "epss": None}})

    async def fake_signals(ids, *, client=None, skip_epss=()):
        assert ids == ["CVE-2014-0160"] and list(skip_epss) == []   # no stored EPSS yet
        return {"CVE-2014-0160": {"epss": 0.94, "exploited": True, "kev": True,
                                  "exploited_by": ["cisa-kev", "previdian"]}}
    monkeypatch.setattr(registry, "signals_for", fake_signals)
    out = asyncio.run(cve_grounding.ground("Heartbleed is CVE-2014-0160."))
    assert "CVE-2014-0160  CVSS 7.5 high · EPSS 94% · KEV · exploited (cisa-kev, previdian)" in out


def test_ground_survives_signal_failure(monkeypatch):
    from src.osint.cve_sources import registry
    _patch(monkeypatch, {"CVE-2021-44228": {"cvss": 10.0, "severity": "critical",
                                            "kev": True, "category": "rce"}})

    async def boom(ids, **kw):
        raise RuntimeError("down")
    monkeypatch.setattr(registry, "signals_for", boom)
    out = asyncio.run(cve_grounding.ground("CVE-2021-44228"))
    assert "CVE-2021-44228  CVSS 10 critical · KEV · RCE" in out


def test_ground_skips_epss_already_on_record(monkeypatch):
    from src.osint.cve_sources import registry
    _patch(monkeypatch, {"CVE-2019-0708": {"cvss": 9.8, "severity": "critical", "kev": True,
                                           "category": "rce", "epss": 0.97}})
    seen = {}

    async def fake_signals(ids, *, client=None, skip_epss=()):
        seen["skip"] = list(skip_epss)
        return {}
    monkeypatch.setattr(registry, "signals_for", fake_signals)
    out = asyncio.run(cve_grounding.ground("BlueKeep is CVE-2019-0708."))
    assert seen["skip"] == ["CVE-2019-0708"] and "EPSS 97%" in out
