"""Hermetic tests for the pluggable multi-source CVE enrichment layer (src/osint/cve_sources).

No live network: httpx clients are hand-stubbed (the _Resp/_Client pattern from test_cve_lookup),
audit_exec.record_api_call is neutralized, and each new adapter is fed a captured real-shaped
payload. Registry tests exercise merge/de-dup, the None-vs-empty fallback contract, key-absent
skipping, and the never-raises guarantee.
"""
from __future__ import annotations

import pytest

from src.osint import cve_lookup
from src.osint.cve_sources import (base, by_id, cvecrowd, cvedb, epss, euvd, ghsa, nvd, osv,
                                   registry, vulncheck)


# ── stubs ─────────────────────────────────────────────────────────────────────
class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


class _Client:
    """Stand-in for httpx.AsyncClient. Returns the SAME response for every get/post."""
    def __init__(self, resp):
        self._resp = resp
        self.get_calls = []
        self.post_calls = []

    async def get(self, url, **kw):
        self.get_calls.append((url, kw))
        return self._resp

    async def post(self, url, **kw):
        self.post_calls.append((url, kw))
        return self._resp

    async def aclose(self):
        pass


class _BoomClient:
    """Every call raises — proves an adapter swallows client errors (never raises)."""
    async def get(self, *a, **k):
        raise RuntimeError("network down")

    async def post(self, *a, **k):
        raise RuntimeError("network down")

    async def aclose(self):
        pass


@pytest.fixture(autouse=True)
def _neutralize(monkeypatch):
    async def noop(*a, **k):
        return None
    monkeypatch.setattr("src.osint.audit_exec.record_api_call", noop)


# ── per-adapter parse tests (captured real-shaped payloads) ─────────────────────
async def test_osv_maps_aliases_to_cve():
    payload = {"vulns": [{
        "id": "GHSA-abcd", "aliases": ["CVE-2021-23017", "GHSA-abcd"],
        "summary": "nginx resolver off-by-one heap write",
        "severity": [{"type": "CVSS_V3", "score": "9.8"}],
        "database_specific": {"severity": "CRITICAL"}}]}
    out = await osv.discover("nginx", "1.18.0", client=_Client(_Resp(200, payload)), limit=15)
    assert len(out) == 1
    r = out[0]
    assert r["cve_id"] == "CVE-2021-23017" and r["source"] == "osv"
    assert r["sources"] == ["osv"] and r["severity"] == "critical" and r["cvss"] == 9.8


async def test_ghsa_extracts_cve_and_cvss():
    payload = {"data": {"securityVulnerabilities": {"nodes": [{
        "severity": "CRITICAL",
        "advisory": {"summary": "Struts2 OGNL RCE",
                     "identifiers": [{"type": "GHSA", "value": "GHSA-wxyz"},
                                     {"type": "CVE", "value": "CVE-2017-5638"}],
                     "cvss": {"score": 10.0}}}]}}}
    out = await ghsa.discover("struts", "2.5", client=_Client(_Resp(200, payload)), limit=15,
                              token="ghp_x")
    assert out[0]["cve_id"] == "CVE-2017-5638" and out[0]["cvss"] == 10.0
    assert out[0]["severity"] == "critical" and out[0]["source"] == "ghsa"


async def test_ghsa_skips_without_token():
    out = await ghsa.discover("struts", "2.5", client=_Client(_Resp(200, {})), limit=15, token=None)
    assert out is None                                # unavailable → drives fallback, not empty


async def test_vulncheck_parses_nvd_shape_and_sets_exploited():
    payload = {"data": [{
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Log4Shell JNDI RCE"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
        "cisaExploitAdd": "2021-12-10", "vulncheck_kev": True}]}
    out = await vulncheck.discover("log4j", "2.14", client=_Client(_Resp(200, payload)), limit=15,
                                   api_key="vc_x")
    assert out[0]["cve_id"] == "CVE-2021-44228" and out[0]["cvss"] == 10.0
    assert out[0]["exploited"] is True and out[0]["kev"] is True and out[0]["source"] == "vulncheck"


async def test_vulncheck_skips_without_key():
    assert await vulncheck.discover("x", "1", client=_Client(_Resp(200, {})), limit=15,
                                    api_key=None) is None


async def test_euvd_maps_aliases_and_score():
    payload = {"items": [{
        "id": "EUVD-2021-1234", "aliases": "CVE-2021-23017 CVE-2021-99999",
        "baseScore": 9.8, "baseScoreVersion": "3.1", "description": "nginx resolver"}]}
    out = await euvd.discover("nginx", "1.18.0", client=_Client(_Resp(200, payload)), limit=15)
    assert {r["cve_id"] for r in out} == {"CVE-2021-23017", "CVE-2021-99999"}
    assert out[0]["cvss"] == 9.8 and out[0]["source"] == "euvd"


async def test_cvecrowd_signal_marks_trending_and_exploited():
    payload = {"data": [{"cve": "CVE-2021-44228", "exploited": True},
                        {"cve": "CVE-2099-0001"}]}
    out = await cvecrowd.enrich(["CVE-2021-44228", "CVE-2014-0160"],
                                client=_Client(_Resp(200, payload)))
    assert out == {"CVE-2021-44228": {"trending": True, "exploited": True}}
    assert "CVE-2014-0160" not in out                 # not in the trending feed → no overlay


async def test_epss_wrapper_delegates_to_cve_db(monkeypatch):
    payload = {"data": [{"cve": "CVE-2021-26855", "epss": "0.97400"}]}
    out = await epss.enrich(["CVE-2021-26855"], client=_Client(_Resp(200, payload)))
    assert out == {"CVE-2021-26855": {"epss": pytest.approx(0.974)}}


# ── never-raises guarantee (client throws → None for discovery, {} for signal) ──
async def test_every_adapter_swallows_client_errors():
    c = _BoomClient()
    assert await osv.discover("a", "1", client=c, limit=5) is None
    assert await ghsa.discover("a", "1", client=c, limit=5, token="t") is None
    assert await vulncheck.discover("a", "1", client=c, limit=5, api_key="k") is None
    assert await euvd.discover("a", "1", client=c, limit=5) is None
    assert await cvecrowd.enrich(["CVE-2021-44228"], client=c) == {}
    assert await epss.enrich(["CVE-2021-44228"], client=c) == {}


async def test_dict_adapters_return_none_on_wrong_shape_body():
    """A valid-JSON but non-dict 200 body must yield None (never AttributeError). Before the
    isinstance guard the parse loop sat outside the try/except and raised on a bare-list body —
    contained only by the registry wrapper, not by the adapter's own contract."""
    c = _Client(_Resp(200, ["unexpected", "list", "body"]))
    assert await osv.discover("a", "1", client=c, limit=5) is None
    assert await ghsa.discover("a", "1", client=c, limit=5, token="t") is None
    assert await vulncheck.discover("a", "1", client=c, limit=5, api_key="k") is None
    assert await nvd.discover("a", "1", client=c, limit=5) is None
    assert await cvedb.discover("a", "1", client=c, limit=5) is None
    # a scalar body is just as wrong-shaped
    assert await osv.discover("a", "1", client=_Client(_Resp(200, 42)), limit=5) is None


async def test_euvd_parses_bare_list_body():
    """EUVD's /api/search can answer with a bare list; that branch must actually run (it was
    previously dead code behind an unconditional data.get that raised first)."""
    payload = [{"id": "EUVD-2021-1", "aliases": "CVE-2021-23017", "baseScore": 9.8,
                "description": "nginx resolver"}]
    out = await euvd.discover("nginx", "1.18.0", client=_Client(_Resp(200, payload)), limit=15)
    assert [r["cve_id"] for r in out] == ["CVE-2021-23017"]
    assert out[0]["cvss"] == 9.8 and out[0]["source"] == "euvd"
    # a scalar body is still wrong-shaped → None
    assert await euvd.discover("a", "1", client=_Client(_Resp(200, 42)), limit=5) is None


# ── merge_records ───────────────────────────────────────────────────────────────
def test_merge_dedupes_unions_sources_and_nvd_cvss_wins():
    # osv listed FIRST with a weaker score; nvd's authoritative score must win regardless of order.
    osv_recs = [{"cve_id": "CVE-2021-23017", "cvss": 5.0, "severity": "medium", "source": "osv"},
                {"cve_id": "CVE-2020-0001", "cvss": 4.0, "source": "osv"}]
    nvd_recs = [{"cve_id": "cve-2021-23017", "cvss": 9.8, "severity": "critical", "source": "nvd"}]
    merged = base.merge_records([osv_recs, nvd_recs])
    by = {r["cve_id"]: r for r in merged}
    assert set(by) == {"CVE-2021-23017", "CVE-2020-0001"}
    shared = by["CVE-2021-23017"]
    assert shared["cvss"] == 9.8 and shared["severity"] == "critical"   # NVD authority wins
    assert set(shared["sources"]) == {"osv", "nvd"}                     # unioned


def test_merge_ors_signal_flags_and_fills_epss():
    a = [{"cve_id": "CVE-2021-0001", "kev": None, "trending": None, "exploited": None, "source": "nvd"}]
    b = [{"cve_id": "CVE-2021-0001", "kev": True, "trending": True, "epss": 0.5, "source": "cvedb"}]
    r = base.merge_records([a, b])[0]
    assert r["kev"] is True and r["trending"] is True and r["epss"] == 0.5


def test_merge_keeps_records_without_a_cve_id():
    lead = [{"cve_id": None, "edb_id": "50383", "summary": "exploit", "source": "exploitdb"}]
    r = base.merge_records([lead])
    assert len(r) == 1 and r[0].get("edb_id") == "50383"


# ── registry.discover_all: fallback / skip / merge orchestration ──────────────────
async def test_discover_all_none_does_not_suppress_empty(monkeypatch):
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd", "osv"])

    async def nvd_empty(term, *, api_key, limit, client):   # available but empty
        return []
    async def osv_none(product, version, *, client, limit):  # unavailable
        return None
    ss_called = {"v": False}
    async def ss(term):
        ss_called["v"] = True
        return [{"cve_id": "CVE-0000-0000", "source": "exploitdb"}]
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_empty)
    monkeypatch.setattr(registry.osv, "discover", osv_none)
    monkeypatch.setattr(cve_lookup, "_lookup_searchsploit", ss)

    records, used = await registry.discover_all("nginx", "1.0", source="auto",
                                                client=_Client(_Resp(200, {})), creds={})
    assert records == [] and used == ["nvd"]          # nvd available (empty) suppresses fallback
    assert ss_called["v"] is False


async def test_discover_all_all_none_falls_back_to_searchsploit(monkeypatch):
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd", "osv"])

    async def nvd_none(term, *, api_key, limit, client):
        return None
    async def osv_none(product, version, *, client, limit):
        return None
    async def ss(term):
        return [{"cve_id": "CVE-2021-4034", "summary": "pwnkit", "source": "exploitdb"}]
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_none)
    monkeypatch.setattr(registry.osv, "discover", osv_none)
    monkeypatch.setattr(cve_lookup, "_lookup_searchsploit", ss)

    records, used = await registry.discover_all("polkit", "0.105", source="auto",
                                                client=_Client(_Resp(200, {})), creds={})
    assert used == ["exploitdb"] and records[0]["cve_id"] == "CVE-2021-4034"


async def test_discover_all_skips_keyed_provider_without_key(monkeypatch):
    monkeypatch.setattr(registry, "_configured_order", lambda: ["vulncheck", "nvd"])

    async def vc_boom(*a, **k):                        # must never be called (no key)
        raise AssertionError("vulncheck ran without a key")
    async def nvd_ok(term, *, api_key, limit, client):
        return [{"cve_id": "CVE-2021-0001", "cvss": 7.5, "source": "nvd"}]
    monkeypatch.setattr(registry.vulncheck, "discover", vc_boom)
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_ok)

    records, used = await registry.discover_all("nginx", "1.0", source="auto",
                                                client=_Client(_Resp(200, {})), creds={})
    assert used == ["nvd"] and records[0]["cve_id"] == "CVE-2021-0001"


async def test_discover_all_applies_signal_overlays_in_auto(monkeypatch):
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd"])

    async def nvd_ok(term, *, api_key, limit, client):
        return [{"cve_id": "CVE-2021-44228", "cvss": 10.0, "severity": "critical", "source": "nvd"}]
    async def fake_epss(ids, *, client):
        return {"CVE-2021-44228": {"epss": 0.97}}
    async def fake_cc(ids, *, client, api_key=None):
        return {"CVE-2021-44228": {"trending": True, "exploited": True}}
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_ok)
    monkeypatch.setattr(registry.epss, "enrich", fake_epss)
    monkeypatch.setattr(registry.cvecrowd, "enrich", fake_cc)
    monkeypatch.setattr("src.osint.cve_db.set_epss", lambda *a, **k: True)

    records, _ = await registry.discover_all("log4j", "2.14", source="auto",
                                             client=_Client(_Resp(200, {})), creds={})
    r = records[0]
    assert r["epss"] == 0.97 and r["trending"] is True and r["exploited"] is True


async def test_discover_all_single_provider_skips_signals(monkeypatch):
    # source="nvd" back-compat: no signal overlay calls (keeps the single-provider path identical).
    async def nvd_ok(term, *, api_key, limit, client):
        return [{"cve_id": "CVE-2021-0001", "cvss": 7.5, "source": "nvd"}]
    async def epss_boom(*a, **k):
        raise AssertionError("EPSS overlay ran in single-provider mode")
    monkeypatch.setattr(cve_lookup, "_lookup_nvd", nvd_ok)
    monkeypatch.setattr(registry.epss, "enrich", epss_boom)

    records, used = await registry.discover_all("nginx", "1.0", source="nvd",
                                                client=_Client(_Resp(200, {})), creds={})
    assert used == ["nvd"] and records[0]["epss"] is None


async def test_nvd_adapter_uniform_discover_entrypoint():
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2022-26134",
        "descriptions": [{"lang": "en", "value": "Confluence OGNL RCE"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]}
    out = await nvd.discover("Confluence", "7.13", client=_Client(_Resp(200, payload)), limit=15)
    assert out[0]["cve_id"] == "CVE-2022-26134" and out[0]["sources"] == ["nvd"]


async def test_cvedb_adapter_carries_epss_kev():
    payload = {"cves": [{"cve_id": "CVE-2021-0001", "cvss": 8.1, "epss": 0.3, "kev": True,
                         "summary": "x"}]}
    out = await cvedb.discover("nginx", "1.0", client=_Client(_Resp(200, payload)), limit=15)
    assert out[0]["epss"] == 0.3 and out[0]["kev"] is True and out[0]["source"] == "cvedb"


# ── by_id: CVE-id-keyed multi-source resolver ─────────────────────────────────────
async def test_nvd_by_id_parses_cveid_payload_and_categorizes():
    # The cveId endpoint returns the single vulnerability; id-lookup keeps the CWE list (which the
    # keyword nvd.discover drops) so it can fill the exploit category.
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Log4Shell JNDI RCE"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
        "weaknesses": [{"description": [{"value": "CWE-502"}]}],
        "cisaExploitAdd": "2021-12-10"}}]}
    rec = await by_id.nvd_by_id("cve-2021-44228", api_key=None, client=_Client(_Resp(200, payload)))
    assert rec["cve_id"] == "CVE-2021-44228" and rec["cvss"] == 10.0
    assert rec["severity"] == "critical" and rec["category"] == "rce"       # CWE-502 → rce
    assert rec["kev"] is True and rec["sources"] == ["nvd"]


async def test_vulncheck_by_id_parses_and_sets_kev():
    payload = {"data": [{
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Log4Shell"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
        "vulncheck_kev": True}]}
    rec = await by_id.vulncheck_by_id("CVE-2021-44228", api_key="vc_x",
                                      client=_Client(_Resp(200, payload)))
    assert rec["cvss"] == 10.0 and rec["kev"] is True and rec["exploited"] is True
    assert rec["source"] == "vulncheck"


async def test_vulncheck_by_id_skips_without_key():
    assert await by_id.vulncheck_by_id("CVE-2021-0001", api_key=None,
                                       client=_Client(_Resp(200, {}))) is None


async def test_cvedb_by_id_parses_single_cve_endpoint():
    # The single-CVE /cve/{id} endpoint answers with a bare object (not {"cves": [...]}).
    payload = {"cve_id": "CVE-2021-0001", "cvss": 8.1, "epss": 0.3, "kev": True, "summary": "x"}
    rec = await by_id.cvedb_by_id("CVE-2021-0001", client=_Client(_Resp(200, payload)))
    assert rec["cvss"] == 8.1 and rec["epss"] == 0.3 and rec["kev"] is True
    assert rec["source"] == "cvedb"


async def test_osv_by_id_parses_single_vuln_endpoint():
    payload = {"id": "CVE-2021-23017", "aliases": ["CVE-2021-23017"],
               "summary": "nginx resolver off-by-one",
               "severity": [{"type": "CVSS_V3", "score": "9.8"}],
               "database_specific": {"severity": "CRITICAL"}}
    rec = await by_id.osv_by_id("CVE-2021-23017", client=_Client(_Resp(200, payload)))
    assert rec["cve_id"] == "CVE-2021-23017" and rec["severity"] == "critical"
    assert rec["cvss"] == 9.8 and rec["source"] == "osv"


async def test_by_id_adapters_swallow_client_errors_and_reject_malformed():
    c = _BoomClient()
    assert await by_id.nvd_by_id("CVE-2021-0001", api_key=None, client=c) is None
    assert await by_id.vulncheck_by_id("CVE-2021-0001", api_key="k", client=c) is None
    assert await by_id.cvedb_by_id("CVE-2021-0001", client=c) is None
    assert await by_id.osv_by_id("CVE-2021-0001", client=c) is None
    ok = _Client(_Resp(200, {}))
    assert await by_id.nvd_by_id("not-a-cve", api_key=None, client=ok) is None
    assert await by_id.osv_by_id("", client=ok) is None


async def test_resolve_ids_merges_authority_ors_kev_and_fills_epss(monkeypatch):
    # NVD (authority 100) must win CVSS over CVEDB (70); VulnCheck's kev must OR up over an
    # NVD-null kev; category rides from the NVD record; EPSS fills from the batched FIRST overlay.
    monkeypatch.setattr(registry, "_configured_order",
                        lambda: ["nvd", "vulncheck", "cvedb", "osv"])

    async def fake_nvd(cid, *, api_key, client):
        rec = base.normalized(cid, cvss=9.8, severity="critical", source="nvd", sources=["nvd"])
        rec["category"] = "rce"
        return rec

    async def fake_vc(cid, *, api_key, client):
        rec = base.normalized(cid, cvss=None, kev=True, source="vulncheck", sources=["vulncheck"])
        rec["category"] = None
        return rec

    async def fake_cvedb(cid, *, client):
        rec = base.normalized(cid, cvss=7.0, source="cvedb", sources=["cvedb"])
        rec["category"] = None
        return rec

    async def fake_osv(cid, *, client):
        return None

    async def fake_epss(ids, *, client):
        return {"CVE-2021-44228": 0.97}

    monkeypatch.setattr(by_id, "nvd_by_id", fake_nvd)
    monkeypatch.setattr(by_id, "vulncheck_by_id", fake_vc)
    monkeypatch.setattr(by_id, "cvedb_by_id", fake_cvedb)
    monkeypatch.setattr(by_id, "osv_by_id", fake_osv)
    monkeypatch.setattr("src.osint.cve_db.fetch_epss", fake_epss)

    out = await by_id.resolve_ids(["CVE-2021-44228"], client=_Client(_Resp(200, {})),
                                  creds={"vulncheck_api_key": "vc_x"})
    r = out["CVE-2021-44228"]
    assert r["cvss"] == 9.8 and r["severity"] == "critical"     # NVD authority over CVEDB 7.0
    assert r["kev"] is True                                     # OR-ed up from VulnCheck
    assert r["category"] == "rce"                               # NVD CWE-derived category
    assert r["epss"] == pytest.approx(0.97)                     # batched FIRST overlay filled it
    assert set(r["sources"]) == {"nvd", "vulncheck", "cvedb"}


async def test_resolve_ids_skips_vulncheck_without_key(monkeypatch):
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd", "vulncheck"])

    async def vc_boom(cid, *, api_key, client):
        raise AssertionError("vulncheck_by_id ran without a key")

    async def fake_nvd(cid, *, api_key, client):
        rec = base.normalized(cid, cvss=7.5, source="nvd", sources=["nvd"])
        rec["category"] = None
        return rec

    async def no_epss(ids, *, client):
        return {}

    monkeypatch.setattr(by_id, "vulncheck_by_id", vc_boom)
    monkeypatch.setattr(by_id, "nvd_by_id", fake_nvd)
    monkeypatch.setattr("src.osint.cve_db.fetch_epss", no_epss)

    out = await by_id.resolve_ids(["CVE-2021-0001"], client=_Client(_Resp(200, {})), creds={})
    assert out["CVE-2021-0001"]["cvss"] == 7.5              # from_cvss → "high"
    assert out["CVE-2021-0001"]["severity"] == "high" and out["CVE-2021-0001"]["sources"] == ["nvd"]


async def test_resolve_ids_never_raises_on_boom_client(monkeypatch):
    # Real adapters against a client that raises on every call → each returns None → {} (no raise).
    monkeypatch.setattr(registry, "_configured_order", lambda: ["nvd", "osv", "cvedb"])
    out = await by_id.resolve_ids(["CVE-2021-0001", "CVE-2021-0002"], client=_BoomClient(), creds={})
    assert out == {}
