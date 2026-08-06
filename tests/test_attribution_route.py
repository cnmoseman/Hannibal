"""Attribution API route — SSE discovery stream + standalone verify."""
import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.osint.attribution as A
from src.api.routes.attribution import router


def _client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _sse_events(text: str) -> list[dict]:
    return [json.loads(line[len("data: "):]) for line in text.splitlines()
            if line.startswith("data: ")]


def test_verify_endpoint(monkeypatch):
    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.verisign.com",
                "contacts": {"registrant": {"email": "dnsadmin@test.com"}}, "nameservers": []}
    monkeypatch.setattr(A, "_default_rdap", rdap)

    r = _client().post("/api/attribution/verify",
                       json={"domain": "hello.com", "owner": "Test Inc.",
                             "owned_domains": ["test.com"]})
    assert r.status_code == 200
    body = r.json()
    assert body["domain"] == "hello.com"
    assert body["verdict"] == "verified"
    assert body["signals"][0]["source_server"] == "rdap.verisign.com"


def test_attribute_stream_no_key_emits_info(monkeypatch):
    async def rdap(domain):
        return {"domain": domain, "found": True, "registrant": {}, "emails": [],
                "contacts": {}, "nameservers": []}
    monkeypatch.setattr(A, "_default_rdap", rdap)
    monkeypatch.setattr("src.osint.passive._api_key", lambda *a: "")

    r = _client().post("/api/attribution", json={"seeds": ["test.com"]})
    assert r.status_code == 200
    events = _sse_events(r.text)
    assert events[0]["type"] == "start"
    assert events[-1]["type"] == "done"
    assert any(e.get("type") == "info" and "WhoisXML" in e.get("message", "") for e in events)
