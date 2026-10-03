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


async def _noop_as(domain):
    return {}


async def _noop_org_asns(name):
    return []


def test_verify_endpoint(monkeypatch):
    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.verisign.com",
                "contacts": {"registrant": {"email": "dnsadmin@test.com"}}, "nameservers": []}
    # /verify drives verify_domain, which resolves _default_rdap from
    # attribution_verify's own namespace — patch there, not on the facade.
    # (_default_as_owner is a belt-and-suspenders guard; the /verify path passes
    #  as_owner=None so it never actually resolves that default.)
    monkeypatch.setattr("src.osint.attribution_verify._default_rdap", rdap)
    monkeypatch.setattr("src.osint.attribution_verify._default_as_owner", _noop_as)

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
    monkeypatch.setattr(A, "_default_as_owner", _noop_as)
    monkeypatch.setattr("src.osint.asn_orgname.org_to_asns", _noop_org_asns)
    monkeypatch.setattr("src.osint.passive._api_key", lambda *a: "")
    # Keep the keyless-discovery feeders offline in this route test — the no-key path now runs
    # them; stub the module-level discover so the assertion is deterministic and network-free.
    async def _no_discovery(*a, **k):
        return {}
    monkeypatch.setattr("src.osint.attribution_discover.discover", _no_discovery)

    r = _client().post("/api/attribution", json={"seeds": ["test.com"]})
    assert r.status_code == 200
    events = _sse_events(r.text)
    assert events[0]["type"] == "start"
    assert events[-1]["type"] == "done"
    # The reworded no-key info still names WhoisXML AND now advertises the keyless feeders.
    assert any(e.get("type") == "info" and "WhoisXML" in e.get("message", "")
               and "keyless feeders" in e.get("message", "") for e in events)
