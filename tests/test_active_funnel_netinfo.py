"""Network-owner enrichment at Fingerprint: AS org (Team Cymru) + on-prem/cloud tag,
free and keyless, IP-deduped. Cymru lookup injected (offline)."""
from __future__ import annotations

import asyncio

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.stages import run_fingerprint, _enrich_netinfo


def _drain(gen):
    async def go():
        return [ev async for ev in gen]
    return asyncio.run(go())


def _ready_funnel(mapping: dict[str, str]) -> Funnel:
    """host -> ip, each advanced to VISUAL so it's ready for FINGERPRINT."""
    f = Funnel("e")
    f.seed(list(mapping), [])
    for host, ip in mapping.items():
        f.nodes[host].data["ip"] = ip
        f.nodes[host].advance_to(Stage.VISUAL)
    return f


def test_fingerprint_tags_on_prem_vs_cloud():
    f = _ready_funnel({"a.com": "1.1.1.1", "b.com": "2.2.2.2"})

    async def fp(_node):                       # injected fingerprint → no network
        return {"http_status": 200}

    async def resolve(ip):
        return {"1.1.1.1": {"asn": "64500", "org": "Test Inc."},
                "2.2.2.2": {"asn": "8075", "org": "Microsoft Corporation"}}[ip]

    _drain(run_fingerprint(f, fingerprint=fp, resolve_net=resolve))
    assert f.nodes["a.com"].data["hosting"] == "on-prem"        # own AS
    assert f.nodes["a.com"].data["net_org"] == "Test Inc."
    assert f.nodes["b.com"].data["hosting"] == "cloud"          # Microsoft ∈ shared-infra list
    assert f.nodes["b.com"].data["net_asn"] == "8075"


def test_enrich_netinfo_dedupes_by_ip():
    f = _ready_funnel({"a.com": "9.9.9.9", "b.com": "9.9.9.9"})
    calls: list[str] = []

    async def resolve(ip):
        calls.append(ip)
        return {"asn": "1234", "org": "Shared Host LLC"}

    asyncio.run(_enrich_netinfo(list(f.nodes.values()), resolve=resolve))
    assert calls == ["9.9.9.9"]                                # one lookup for the shared IP
    assert f.nodes["a.com"].data["net_org"] == "Shared Host LLC"
    assert f.nodes["b.com"].data["net_org"] == "Shared Host LLC"


def test_enrich_netinfo_best_effort_on_failure():
    f = _ready_funnel({"a.com": "1.1.1.1"})

    async def resolve(_ip):
        raise RuntimeError("cymru down")

    asyncio.run(_enrich_netinfo(list(f.nodes.values()), resolve=resolve))
    assert "hosting" not in f.nodes["a.com"].data              # unlabeled, not crashed


def test_unresolvable_owner_is_left_unlabeled():
    f = _ready_funnel({"a.com": "1.1.1.1"})

    async def resolve(_ip):
        return {}                                              # Cymru returned nothing

    asyncio.run(_enrich_netinfo(list(f.nodes.values()), resolve=resolve))
    assert "hosting" not in f.nodes["a.com"].data
