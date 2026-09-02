"""CVE lookup: online source (NVD default) parsing, offline searchsploit fallback
only when the online source is UNAVAILABLE (not merely empty), and caching. No live
network — the httpx client and searchsploit are stubbed."""
import src.osint.cve_lookup as cve


class _Resp:
    def __init__(self, status, payload, headers=None):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        return self._payload


class _Client:
    """Minimal stand-in for httpx.AsyncClient."""
    def __init__(self, resp):
        self._resp = resp
        self.calls = []

    async def get(self, url, **kw):
        self.calls.append((url, kw))
        return self._resp

    async def aclose(self):
        pass


def setup_function(_):
    cve._cache.clear()


async def test_nvd_success_is_parsed():
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2022-26134",
        "descriptions": [{"lang": "en", "value": "Confluence OGNL injection RCE"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
    }}]}
    res = await cve.lookup_cves("Confluence", "7.13", client=_Client(_Resp(200, payload)))
    assert res["source"] == "nvd" and res["count"] == 1
    top = res["cves"][0]
    assert top["cve_id"] == "CVE-2022-26134"
    assert top["cvss"] == 9.8 and top["severity"] == "critical"


# ── CVSS selection: prefer NVD's own score over secondary/CNA scores ──────────

def test_nvd_cvss_prefers_nvd_source_over_secondary():
    """Zerologon-shaped: NVD's authoritative 10.0 is NOT index 0 (Microsoft's
    secondary 5.5 is). Must read the NVD score, not arr[0]."""
    metrics = {"cvssMetricV31": [
        {"type": "Secondary", "source": "secure@microsoft.com",
         "cvssData": {"baseScore": 5.5, "baseSeverity": "MEDIUM"}},
        {"type": "Secondary", "source": "nvd@nist.gov",
         "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}},
    ]}
    assert cve._nvd_cvss(metrics) == (10.0, "critical")


def test_nvd_cvss_prefers_primary_type_when_no_nvd_source():
    metrics = {"cvssMetricV31": [
        {"type": "Secondary", "source": "cna@vendor.com",
         "cvssData": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}},
        {"type": "Primary", "source": "other@analyst.org",
         "cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"}},
    ]}
    assert cve._nvd_cvss(metrics) == (8.8, "high")


def test_nvd_cvss_falls_back_to_first_when_unlabeled():
    metrics = {"cvssMetricV31": [
        {"cvssData": {"baseScore": 7.2, "baseSeverity": "HIGH"}},
        {"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}},
    ]}
    assert cve._nvd_cvss(metrics) == (7.2, "high")


def test_nvd_cvss_v2_severity_on_entry_not_cvssdata():
    """V2 metrics carry baseSeverity on the entry, not inside cvssData."""
    metrics = {"cvssMetricV2": [
        {"type": "Primary", "source": "nvd@nist.gov", "baseSeverity": "HIGH",
         "cvssData": {"baseScore": 9.3}},
    ]}
    assert cve._nvd_cvss(metrics) == (9.3, "high")


async def test_nvd_zerologon_end_to_end_reports_nvd_score():
    """The full lookup path grounds Zerologon at NVD's 10.0 critical, not the
    secondary 5.5 that sits at index 0 of the metrics array."""
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2020-1472",
        "descriptions": [{"lang": "en", "value": "Netlogon elevation of privilege (Zerologon)"}],
        "metrics": {"cvssMetricV31": [
            {"type": "Secondary", "source": "secure@microsoft.com",
             "cvssData": {"baseScore": 5.5, "baseSeverity": "MEDIUM"}},
            {"type": "Secondary", "source": "nvd@nist.gov",
             "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}},
        ]},
    }}]}
    res = await cve.lookup_cves("Netlogon", client=_Client(_Resp(200, payload)))
    top = res["cves"][0]
    assert top["cve_id"] == "CVE-2020-1472"
    assert top["cvss"] == 10.0 and top["severity"] == "critical"


async def test_online_unavailable_falls_back_to_searchsploit(monkeypatch):
    async def fake_ss(term):
        return [{"cve_id": "CVE-2021-4034", "summary": "pwnkit", "source": "exploitdb",
                 "cvss": None, "severity": None, "epss": None, "kev": None}]
    monkeypatch.setattr(cve, "_lookup_searchsploit", fake_ss)

    res = await cve.lookup_cves("PolKit", "0.105", client=_Client(_Resp(503, {})))
    assert res["source"] == "exploitdb"
    assert res["cves"][0]["cve_id"] == "CVE-2021-4034"


async def test_empty_online_result_does_not_fall_back(monkeypatch):
    called = {"ss": False}

    async def fake_ss(term):
        called["ss"] = True
        return []
    monkeypatch.setattr(cve, "_lookup_searchsploit", fake_ss)

    res = await cve.lookup_cves("Nginx", "1.99", client=_Client(_Resp(200, {"vulnerabilities": []})))
    assert res["cves"] == [] and res["source"] == "nvd"
    assert called["ss"] is False   # a valid empty result must NOT trigger the offline fallback


async def test_result_is_cached():
    client = _Client(_Resp(200, {"vulnerabilities": []}))
    await cve.lookup_cves("Apache", "2.4.49", client=client)
    await cve.lookup_cves("Apache", "2.4.49", client=client)
    assert len(client.calls) == 1   # second call served from cache


async def test_blank_product_is_a_noop():
    res = await cve.lookup_cves("   ", client=_Client(_Resp(200, {})))
    assert res["cves"] == [] and res["error"] == "no product"


# ── multi-source (source="auto") delegation to the cve_sources registry ─────────
async def test_lookup_cves_auto_joins_provenance(monkeypatch):
    from src.osint.cve_sources import registry
    captured = {}

    async def fake_discover(product, version, *, source, limit, api_key, client):
        captured['source'] = source
        recs = [{'cve_id': 'CVE-2021-23017', 'cvss': 9.8, 'severity': 'critical',
                 'epss': 0.4, 'trending': True, 'exploited': True,
                 'sources': ['nvd', 'osv'], 'source': 'nvd'}]
        return recs, ['nvd', 'osv']
    monkeypatch.setattr(registry, 'discover_all', fake_discover)

    res = await cve.lookup_cves('nginx', '1.18.0', source='auto')
    assert captured['source'] == 'auto'
    assert res['source'] == 'nvd+osv' and res['count'] == 1
    top = res['cves'][0]
    assert top['epss'] == 0.4 and top['trending'] is True and top['exploited'] is True
    assert set(top['sources']) == {'nvd', 'osv'}


async def test_lookup_cves_honors_single_provider_source(monkeypatch):
    from src.osint.cve_sources import registry
    seen = {}

    async def fake_discover(product, version, *, source, limit, api_key, client):
        seen['source'] = source
        return [], [source]
    monkeypatch.setattr(registry, 'discover_all', fake_discover)

    res = await cve.lookup_cves('nginx', '1.0', source='cvedb')
    assert seen['source'] == 'cvedb' and res['source'] == 'cvedb'
