"""AbuseIPDB IP-reputation check (passive OSINT enrichment).

Behavior-level tests: key gating, structured output on a real response, graceful
errors, scan wiring, summary rendering, and registry presence. httpx is mocked so
no network is touched.
"""
import pytest

from src.osint import passive


class _FakeResp:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json = json_data or {}

    def json(self):
        return self._json


class _FakeClient:
    """Minimal async context-manager stand-in for httpx.AsyncClient."""
    def __init__(self, resp, capture=None):
        self._resp = resp
        self._capture = capture

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, **kwargs):
        if self._capture is not None:
            self._capture["url"] = url
            self._capture.update(kwargs)
        return self._resp


@pytest.mark.asyncio
async def test_abuseipdb_no_key_is_noop(monkeypatch):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {})
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    result = await passive.abuseipdb_host("1.2.3.4")

    assert result == {"configured": False}


@pytest.mark.asyncio
async def test_abuseipdb_returns_structured_reputation(monkeypatch):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"abuseipdb_api_key": "K"})
    captured: dict = {}
    resp = _FakeResp(200, {"data": {
        "ipAddress": "1.2.3.4", "abuseConfidenceScore": 88, "totalReports": 42,
        "numDistinctUsers": 17, "countryCode": "RU", "usageType": "Data Center/Web Hosting",
        "isp": "Evil Hosting", "domain": "evil.example", "isWhitelisted": False,
        "isTor": True, "lastReportedAt": "2026-06-20T10:00:00+00:00",
    }})
    monkeypatch.setattr(passive.ip_intel.httpx, "AsyncClient", lambda *a, **k: _FakeClient(resp, captured))

    result = await passive.abuseipdb_host("1.2.3.4")

    assert result["configured"] is True
    assert result["ip"] == "1.2.3.4"
    assert result["abuse_score"] == 88
    assert result["total_reports"] == 42
    assert result["country"] == "RU"
    assert result["isp"] == "Evil Hosting"
    assert result["is_tor"] is True
    # The key travels as a header, never as a query param.
    assert captured["headers"]["Key"] == "K"
    assert captured["params"]["ipAddress"] == "1.2.3.4"


@pytest.mark.asyncio
async def test_abuseipdb_invalid_key_reports_error(monkeypatch):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"abuseipdb_api_key": "BAD"})
    monkeypatch.setattr(passive.ip_intel.httpx, "AsyncClient",
                        lambda *a, **k: _FakeClient(_FakeResp(401, {})))

    result = await passive.abuseipdb_host("1.2.3.4")

    assert result == {"configured": True, "error": "invalid AbuseIPDB API key"}


@pytest.mark.asyncio
async def test_abuseipdb_unresolvable_target_is_graceful(monkeypatch):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {"abuseipdb_api_key": "K"})
    monkeypatch.setattr(passive._common, "_resolve_ip", lambda t: "")

    result = await passive.abuseipdb_host("not-a-host")

    assert result["configured"] is True
    assert "resolve" in result["error"]


def test_abuseipdb_registered_as_app_native_service():
    from src.osint import api_services

    payload = {s["id"]: s for s in api_services.services_payload({})}
    assert "abuseipdb" in payload
    svc = payload["abuseipdb"]
    assert svc["category"] == "Internet Scan"
    assert svc["fields"][0]["key"] == "abuseipdb_api_key"
    # App-native (queried directly, not via theHarvester).
    assert svc["theharvester"] is False
    # Its credential field is accepted by the /credentials endpoint.
    assert "abuseipdb_api_key" in api_services.all_field_keys()


def test_abuseipdb_status_reflects_configuration():
    from src.osint import api_services

    assert api_services.status_map({})["abuseipdb"] is False
    assert api_services.status_map({"abuseipdb_api_key": "K"})["abuseipdb"] is True
