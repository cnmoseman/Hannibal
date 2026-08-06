"""Active-scan CVE correlation: parse versioned products from Server/X-Powered-By and
look them up. HTTP client + CVE source are stubbed — no live network."""
import src.osint.active as active


def test_fingerprint_products_parses_headers():
    got = active._fingerprint_products("Apache/2.4.49 (Ubuntu)", "PHP/7.4.3")
    assert ("Apache", "2.4.49") in got
    assert ("PHP", "7.4.3") in got
    # IIS with a version, de-duplication, and no-version tokens ignored
    got2 = active._fingerprint_products("Microsoft-IIS/10.0", "Microsoft-IIS/10.0")
    assert got2 == [("Microsoft-IIS", "10.0")]
    assert active._fingerprint_products("nginx", "cloudflare") == []


class _Resp:
    def __init__(self, headers):
        self.headers = headers


class _ClientCtx:
    """Fake async_client(): both the async context manager and the client."""
    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, **kw):
        return self._resp


async def test_cve_correlate_looks_up_each_product(monkeypatch):
    resp = _Resp({"server": "Apache/2.4.49", "x-powered-by": "PHP/7.4.3"})
    monkeypatch.setattr(active.http_client, "async_client", lambda **kw: _ClientCtx(resp))

    async def fake_lookup(product, version=None, **kw):
        return {"product": product, "version": version, "source": "nvd",
                "cves": [{"cve_id": f"CVE-{product}-1", "cvss": 9.8, "summary": "x",
                          "severity": "critical", "epss": None, "kev": None, "source": "nvd"}]}
    monkeypatch.setattr(active, "lookup_cves", fake_lookup)

    res = await active.cve_correlate("acme.com")
    products = {p["product"]: p for p in res["products"]}
    assert set(products) == {"Apache", "PHP"}
    assert products["Apache"]["cves"][0]["cve_id"] == "CVE-Apache-1"
    assert res["count"] == 2


async def test_cve_correlate_no_version_is_noop(monkeypatch):
    resp = _Resp({"server": "cloudflare"})   # no version token
    monkeypatch.setattr(active.http_client, "async_client", lambda **kw: _ClientCtx(resp))

    res = await active.cve_correlate("acme.com")
    assert res["products"] == [] and res["count"] == 0
    assert "note" in res


async def test_cve_correlate_in_run_active(monkeypatch):
    # cve_correlate is registered as a streamed check. Stub the network-heavy checks
    # (raw sockets / nuclei subprocess) so the test stays offline.
    resp = _Resp({"server": "nginx/1.18.0"})
    monkeypatch.setattr(active.http_client, "async_client", lambda **kw: _ClientCtx(resp))

    async def _noop(target):
        return {}
    monkeypatch.setattr(active, "port_scan", _noop)
    monkeypatch.setattr(active, "nuclei_scan", _noop)

    async def fake_lookup(product, version=None, **kw):
        return {"product": product, "version": version, "source": "nvd", "cves": []}
    monkeypatch.setattr(active, "lookup_cves", fake_lookup)

    checks = {c["check"] async for c in active.run_active("acme.com")}
    assert "cve_correlate" in checks
