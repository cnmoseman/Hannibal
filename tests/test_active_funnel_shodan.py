"""Two-tier Shodan enrichment: free keyless InternetDB (breadth) + keyed /shodan/host
(depth), merged, current-phase, IP-deduped, enrich-only. All IO injected (offline)."""
from __future__ import annotations

import asyncio

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.stages import run_shodan
from src.osint.passive import _extract_shodan_host


async def _noop(_ip):
    return {}


def _collect(funnel, *, internetdb=None, lookup=None, keyed=True):
    async def go():
        return [ev async for ev in run_shodan(
            funnel, internetdb=internetdb or _noop, lookup=lookup or _noop,
            keyed=keyed, gap=0)]                       # no pacing in tests
    return asyncio.run(go())


def _funnel_with_ips(mapping: dict[str, str | None]) -> Funnel:
    f = Funnel("e")
    f.seed(list(mapping), [])
    for host, ip in mapping.items():
        if ip:
            f.nodes[host].data["ip"] = ip
    return f


# ── tier 1: InternetDB breadth (free, keyless) ──────────────────────────────────

def test_internetdb_breadth_enriches_without_a_key():
    f = _funnel_with_ips({"a.com": "1.1.1.1"})

    async def idb(ip):
        return {"ip": ip, "ports": [80, 443], "vulns": ["CVE-1"], "cpes": ["cpe:x"], "tags": ["cloud"]}

    events = _collect(f, internetdb=idb, keyed=False)   # no key → InternetDB only
    blob = f.nodes["a.com"].data["shodan"]
    assert blob["ports"] == [80, 443]
    assert blob["vulns"] == ["CVE-1"] and blob["tags"] == ["cloud"]
    assert blob["sources"] == ["internetdb"]
    assert events and all(e["tier"] == "internetdb" for e in events)


def test_run_shodan_only_scopes_to_selected_hosts():
    # With `only`, Shodan enriches just those hosts, not the whole current-phase cohort.
    f = _funnel_with_ips({"a.com": "1.1.1.1", "b.com": "2.2.2.2"})

    async def idb(ip):
        return {"ip": ip, "ports": [443]}

    async def go():
        return [ev async for ev in run_shodan(f, internetdb=idb, lookup=_noop, keyed=False,
                                              gap=0, only=["a.com"])]
    events = asyncio.run(go())
    assert {e["node"] for e in events} == {"a.com"}         # only the selected host
    assert "shodan" in f.nodes["a.com"].data and "shodan" not in f.nodes["b.com"].data


# ── tier 2: keyed depth merges on top ───────────────────────────────────────────

def test_keyed_depth_unions_lists_and_overlays_depth():
    f = _funnel_with_ips({"a.com": "1.1.1.1"})

    async def idb(ip):
        return {"ip": ip, "ports": [80], "vulns": ["CVE-1"], "tags": ["cloud"]}

    async def keyed(ip):
        return {"configured": True, "ip": ip, "ports": [443], "vulns": ["CVE-2"],
                "services": [{"port": 443, "product": "nginx", "version": "1.20"}],
                "http": {"components": ["React"]}, "cvss": {"CVE-2": 9.8}}

    _collect(f, internetdb=idb, lookup=keyed, keyed=True)
    blob = f.nodes["a.com"].data["shodan"]
    assert blob["ports"] == [80, 443]                   # unioned across tiers
    assert blob["vulns"] == ["CVE-1", "CVE-2"]
    assert blob["services"][0]["version"] == "1.20"     # depth overlaid
    assert blob["cvss"]["CVE-2"] == 9.8
    assert set(blob["sources"]) == {"internetdb", "shodan"}


def test_no_key_skips_the_keyed_tier():
    f = _funnel_with_ips({"a.com": "1.1.1.1"})
    keyed_calls: list[str] = []

    async def idb(ip):
        return {"ip": ip, "ports": [80]}

    async def keyed(ip):
        keyed_calls.append(ip)
        return {"configured": True, "ip": ip, "ports": [443]}

    events = _collect(f, internetdb=idb, lookup=keyed, keyed=False)
    assert keyed_calls == []                            # keyed tier not run
    assert f.nodes["a.com"].data["shodan"]["ports"] == [80]
    assert all(e["tier"] == "internetdb" for e in events)


# ── dedupe / scope / robustness ─────────────────────────────────────────────────

def test_dedupes_by_ip_across_both_tiers():
    f = _funnel_with_ips({"a.com": "1.1.1.1", "b.com": "1.1.1.1", "c.com": "2.2.2.2"})
    idb_calls, keyed_calls = [], []

    async def idb(ip):
        idb_calls.append(ip); return {"ip": ip, "ports": [80]}

    async def keyed(ip):
        keyed_calls.append(ip); return {"configured": True, "ip": ip, "ports": [443]}

    _collect(f, internetdb=idb, lookup=keyed, keyed=True)
    assert sorted(idb_calls) == ["1.1.1.1", "2.2.2.2"]      # one lookup per unique IP, per tier
    assert sorted(keyed_calls) == ["1.1.1.1", "2.2.2.2"]
    assert f.nodes["a.com"].data["shodan"]["ports"] == [80, 443]
    assert f.nodes["b.com"].data["shodan"]["ports"] == [80, 443]


def test_queries_only_the_current_phase_cohort():
    f = _funnel_with_ips({"a.com": "1.1.1.1", "b.com": "2.2.2.2", "c.com": "3.3.3.3"})
    f.nodes["a.com"].advance_to(Stage.FINGERPRINT)
    f.nodes["b.com"].advance_to(Stage.FINGERPRINT)
    f.nodes["c.com"].advance_to(Stage.RESOLVE)             # behind the front
    seen: list[str] = []

    async def idb(ip):
        seen.append(ip); return {"ip": ip, "ports": [443]}

    events = _collect(f, internetdb=idb, keyed=False)
    assert sorted(seen) == ["1.1.1.1", "2.2.2.2"]          # c.com not queried
    assert "shodan" not in f.nodes["c.com"].data
    assert {e["node"] for e in events} == {"a.com", "b.com"}


def test_skips_nodes_without_ip():
    f = _funnel_with_ips({"a.com": "1.1.1.1", "b.com": None})
    seen: list[str] = []

    async def idb(ip):
        seen.append(ip); return {"ip": ip, "ports": [80]}

    events = _collect(f, internetdb=idb, keyed=False)
    assert seen == ["1.1.1.1"]
    assert "shodan" not in f.nodes["b.com"].data
    assert {e["node"] for e in events} == {"a.com"}


def test_tier_error_is_isolated_and_yields_to_data():
    # InternetDB no-ops (no data); keyed fails on one IP, succeeds on the other.
    f = _funnel_with_ips({"a.com": "1.1.1.1", "b.com": "2.2.2.2"})

    async def keyed(ip):
        if ip == "1.1.1.1":
            raise RuntimeError("boom")
        return {"configured": True, "ip": ip, "ports": [22]}

    _collect(f, lookup=keyed, keyed=True)
    assert f.nodes["a.com"].data["shodan"]["error"].startswith("boom")
    assert f.nodes["b.com"].data["shodan"]["ports"] == [22]


def test_enrichment_never_advances_stage_or_eliminates():
    f = _funnel_with_ips({"a.com": "1.1.1.1"})

    async def idb(ip):
        return {"ip": ip, "ports": [443]}

    _collect(f, internetdb=idb, keyed=False)
    assert f.nodes["a.com"].stage == Stage.SEED
    assert f.nodes["a.com"].alive


# ── richer keyed parser ─────────────────────────────────────────────────────────

def test_extract_shodan_host_pulls_depth_fields():
    data = {
        "org": "ACME", "ports": [443], "vulns": ["CVE-1"], "tags": ["cloud", "self-signed"],
        "data": [{
            "port": 443, "transport": "tcp", "product": "nginx", "version": "1.20",
            "cpe23": ["cpe:/a:nginx:nginx:1.20"], "jarm": "abc123",
            "http": {"title": "Home", "server": "nginx", "components": {"React": {}, "jQuery": {}}},
            "ssl": {"cert": {"issuer": {"CN": "R3"}, "expires": "2026-01-01"}},
            "vulns": {"CVE-1": {"cvss": 9.8}},
        }],
    }
    out = _extract_shodan_host(data, "1.1.1.1")
    assert out["services"][0]["version"] == "1.20"
    assert out["services"][0]["cpe"] == ["cpe:/a:nginx:nginx:1.20"]
    assert out["http"]["title"] == "Home"
    assert sorted(out["http"]["components"]) == ["React", "jQuery"]
    assert out["tls"]["jarm"] == "abc123" and out["tls"]["issuer"] == "R3"
    assert out["tags"] == ["cloud", "self-signed"]
    assert out["cvss"]["CVE-1"] == 9.8
