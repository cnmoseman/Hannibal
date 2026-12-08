"""Slice 2 — seed extraction from passive findings + quiet stage runners."""
from __future__ import annotations

import asyncio

import pytest

from src.osint.active_funnel import Funnel, NodeType, Stage
from src.osint.active_funnel.seed import surface_from_events
from src.osint.active_funnel.stages import (
    _capture_headers, _default_fingerprint, _fingerprint_from_probe,
    run_fingerprint, run_liveness, run_resolve, run_takeover, run_visual,
)


# ── reached() cohort (drives re-run) ──────────────────────────────────────────

def test_reached_returns_nodes_at_or_past_stage():
    f = Funnel("e")
    f.seed(["a.com", "b.com", "c.com"], [])
    f.nodes["a.com"].advance_to(Stage.RESOLVE)
    f.nodes["b.com"].advance_to(Stage.VISUAL)
    # c.com stays at SEED. Re-running VISUAL should only touch hosts at/past VISUAL.
    reached_visual = {n.value for n in f.reached(Stage.VISUAL)}
    assert reached_visual == {"b.com"}
    reached_resolve = {n.value for n in f.reached(Stage.RESOLVE)}
    assert reached_resolve == {"a.com", "b.com"}
    # Eliminated nodes are excluded (re-run never resurrects the bucket).
    f.nodes["b.com"].eliminate(Stage.VISUAL, "manual")
    assert {n.value for n in f.reached(Stage.VISUAL)} == set()


# ── seed extraction ───────────────────────────────────────────────────────────

def test_surface_from_events_pulls_hosts_and_ips_from_mixed_shapes():
    events = [
        {"check": "cert_transparency", "data": {"subdomains": ["www.acme.com", "DEV.acme.com"]}},
        {"check": "subfinder", "data": {"subdomains": [{"host": "api.acme.com"}]}},
        {"check": "theharvester", "data": {"hosts": [{"host": "mail.acme.com", "ip": "1.2.3.4"}]}},
        {"check": "shodan", "data": {"ip": "5.6.7.8", "ports": [80, 443]}},
        {"check": "whois", "data": {"parsed": {"registrar": "GoDaddy"}}},  # nothing to harvest
    ]
    hosts, ips, private = surface_from_events(events)
    assert hosts == ["api.acme.com", "dev.acme.com", "mail.acme.com", "www.acme.com"]
    assert ips == ["1.2.3.4", "5.6.7.8"]
    assert private == []


def test_surface_from_events_dedupes_and_strips_scheme_port():
    events = [
        {"data": {"subdomains": ["https://www.acme.com:8443/login", "www.acme.com"]}},
    ]
    hosts, ips, private = surface_from_events(events)
    assert hosts == ["www.acme.com"]
    assert ips == []
    assert private == []


def test_surface_from_events_defensive_on_junk():
    assert surface_from_events([]) == ([], [], [])
    assert surface_from_events([{"data": None}, "nonsense", {"nope": 1}]) == ([], [], [])


def test_surface_from_events_skips_lookalike_domains():
    # dnstwist typosquats are NOT owned by the target — they must never seed the funnel,
    # even though every other check's hosts are harvested normally.
    events = [
        {"check": "subfinder", "data": {"subdomains": ["real.acme.com"]}},
        {"check": "dnstwist", "data": {"registered": [
            {"domain": "acmee.com", "fuzzer": "insertion", "ips": ["6.6.6.6"]},
            {"domain": "acme.co", "fuzzer": "omission"},
        ]}},
    ]
    hosts, ips, private = surface_from_events(events)
    assert hosts == ["real.acme.com"]          # lookalikes excluded
    assert "acmee.com" not in hosts and "acme.co" not in hosts


def test_surface_from_events_diverts_private_ips_to_tally():
    events = [
        {"check": "shodan", "data": {"ip": "8.8.8.8"}},          # public → scanned
        {"check": "theharvester", "data": {"hosts": [
            {"host": "int.acme.com", "ip": "10.0.0.5"},           # private → tally only
            {"host": "dmz.acme.com", "ip": "192.168.1.1"},        # private → tally only
        ]}},
    ]
    hosts, ips, private = surface_from_events(events)
    assert ips == ["8.8.8.8"]
    assert private == ["10.0.0.5", "192.168.1.1"]
    assert hosts == ["dmz.acme.com", "int.acme.com"]             # the hostnames still seed


# ── resolve stage ─────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _no_live_signals(monkeypatch):
    """The online grading path also asks the live signal sources; keep tests offline."""
    async def none(*a, **k):
        return {}
    monkeypatch.setattr("src.osint.cve_sources.registry.signals_for", none)


def _run(gen):
    async def drive():
        return [ev async for ev in gen]
    return asyncio.run(drive())


def _run_coro(coro):
    return asyncio.run(coro)


def test_run_resolve_eliminates_unresolved_passes_resolved_and_ips():
    f = Funnel("e")
    f.seed(["alive.acme.com", "dead.acme.com"], ["9.9.9.9"])

    async def fake_resolve(host):
        return "1.1.1.1" if host == "alive.acme.com" else None

    events = _run(run_resolve(f, resolve=fake_resolve))
    by = {e["node"]: e for e in events}
    assert by["alive.acme.com"]["passed"] and by["alive.acme.com"]["ip"] == "1.1.1.1"
    assert by["9.9.9.9"]["passed"] and by["9.9.9.9"]["ip"] == "9.9.9.9"   # IP passes through
    assert by["dead.acme.com"]["passed"] is False

    assert f.nodes["alive.acme.com"].stage == Stage.RESOLVE
    assert f.nodes["dead.acme.com"].alive is False
    assert f.nodes["dead.acme.com"].eliminated_stage == Stage.RESOLVE


def test_run_resolve_reverse_dns_names_ip_nodes():
    # An IP node passes RESOLVE as before, but now also gets a reverse-DNS (PTR) hostname
    # attached when one exists — the mirror of a hostname resolving forward to an IP.
    f = Funnel("e")
    f.seed([], ["8.8.8.8", "10.0.0.1"])

    async def fake_reverse(ip):
        return "dns.google" if ip == "8.8.8.8" else None

    events = _run(run_resolve(f, reverse=fake_reverse))
    by = {e["node"]: e for e in events}
    # Both IPs still pass through resolve unchanged.
    assert by["8.8.8.8"]["passed"] and by["8.8.8.8"]["ip"] == "8.8.8.8"
    assert by["10.0.0.1"]["passed"] and by["10.0.0.1"]["ip"] == "10.0.0.1"
    # A PTR record attaches a hostname; the event carries it too.
    assert f.nodes["8.8.8.8"].data.get("ptr") == "dns.google"
    assert by["8.8.8.8"]["ptr"] == "dns.google"
    # No PTR → no hostname, host still advances.
    assert "ptr" not in f.nodes["10.0.0.1"].data
    assert f.nodes["10.0.0.1"].stage == Stage.RESOLVE


def test_run_resolve_only_touches_seed_nodes():
    f = Funnel("e")
    f.seed(["a.acme.com"], [])
    f.nodes["a.acme.com"].advance_to(Stage.RESOLVE)   # already past resolve
    events = _run(run_resolve(f, resolve=lambda h: _coro(None)))
    assert events == []   # nothing ready for RESOLVE


async def _coro(v):
    return v


# ── per-host "run step on selected" scoping (only=) ───────────────────────────

def test_run_resolve_only_scopes_to_named_hosts_and_advances_ready():
    # A targeted resolve run touches ONLY the named hosts: a ready (SEED) one advances, a
    # named-but-failing SEED one is dropped, and an unnamed SEED host is left untouched.
    f = Funnel("e")
    f.seed(["pick.com", "dead.com", "untouched.com"], [])

    async def resolve(host):
        return None if host == "dead.com" else "1.1.1.1"

    events = _run(run_resolve(f, resolve=resolve, only=["pick.com", "dead.com"]))
    assert {e["node"] for e in events} == {"pick.com", "dead.com"}      # unnamed host skipped
    assert f.nodes["pick.com"].stage == Stage.RESOLVE                   # ready host advanced
    assert not f.nodes["dead.com"].alive                               # named + failed → dropped
    assert f.nodes["untouched.com"].stage == Stage.SEED                 # untouched, still alive
    assert f.nodes["untouched.com"].alive


# ── run_resolve CNAME capture + run_takeover sweep (dangling-CNAME, W6) ────────

def test_run_resolve_captures_cname_via_injected_resolver():
    # An injected resolve_cname is honored (no network) and the CNAME target is stored on the
    # node + surfaced on the event — the input the takeover sweep reads.
    f = Funnel("e")
    f.seed(["blog.acme.com", "plain.acme.com"], [])

    async def resolve(host):
        return "1.1.1.1"

    async def resolve_cname(host):
        return "acme.github.io" if host == "blog.acme.com" else None

    events = _run(run_resolve(f, resolve=resolve, resolve_cname=resolve_cname))
    by = {e["node"]: e for e in events}
    assert f.nodes["blog.acme.com"].data.get("cname") == "acme.github.io"
    assert by["blog.acme.com"]["cname"] == "acme.github.io"
    assert "cname" not in f.nodes["plain.acme.com"].data


def test_run_resolve_stays_offline_without_injected_cname_resolver():
    # A test that stubs only `resolve` must not trigger the real CNAME path (hermetic).
    f = Funnel("e")
    f.seed(["blog.acme.com"], [])
    events = _run(run_resolve(f, resolve=lambda h: _coro("1.1.1.1")))
    assert "cname" not in f.nodes["blog.acme.com"].data
    assert events[0]["cname"] is None


def test_run_resolve_clears_stale_cname_on_rerun_when_cname_removed():
    # Continuous-monitoring regression: a host whose dangling CNAME was removed between rescans
    # must lose node.data['cname'] on re-resolve, or run_takeover keeps flagging the fixed host.
    f = Funnel("e")
    f.seed(["blog.acme.com"], [])
    f.nodes["blog.acme.com"].data["cname"] = "acme.github.io"   # captured on a prior scan
    f.nodes["blog.acme.com"].advance_to(Stage.RESOLVE)

    async def resolve(host):
        return "1.1.1.1"

    async def no_cname(host):
        return None                                            # CNAME has since been removed

    _run(run_resolve(f, resolve=resolve, resolve_cname=no_cname, rerun=True))
    assert "cname" not in f.nodes["blog.acme.com"].data        # stale value cleared


def test_run_takeover_writes_verdict_from_injected_check_fn():
    f = Funnel("e")
    f.seed(["blog.acme.com", "safe.acme.com"], [])
    f.nodes["blog.acme.com"].data["cname"] = "acme.github.io"
    f.nodes["safe.acme.com"].data["cname"] = "cdn.cloudflare.net"

    async def check_fn(host, cname):
        if host == "blog.acme.com":
            return {"service": "github-pages", "confidence": "confirmed",
                    "detail": "unclaimed", "cname": cname}
        return {"service": None, "confidence": None, "detail": "claimed", "cname": cname}

    events = _run(run_takeover(f, check_fn=check_fn))
    by = {e["node"]: e for e in events}
    assert by["blog.acme.com"]["confidence"] == "confirmed"
    tko = f.nodes["blog.acme.com"].data["takeover"]
    assert tko["service"] == "github-pages" and tko["cname"] == "acme.github.io"
    # A safe verdict writes NO takeover blob (nothing to reconcile as a finding).
    assert "takeover" not in f.nodes["safe.acme.com"].data
    # Takeover is enrich-only — it never eliminates a host.
    assert f.nodes["blog.acme.com"].alive and f.nodes["safe.acme.com"].alive


def test_run_takeover_clears_stale_verdict_when_fixed():
    # A host previously flagged now looks safe → the stale takeover blob is cleared so the
    # finding reconciles to a withdrawal on the next collect.
    f = Funnel("e")
    f.seed(["blog.acme.com"], [])
    f.nodes["blog.acme.com"].data["cname"] = "acme.github.io"
    f.nodes["blog.acme.com"].data["takeover"] = {"service": "github-pages",
                                                 "confidence": "confirmed", "cname": "acme.github.io"}

    async def check_fn(host, cname):
        return {"service": None, "confidence": None, "detail": "claimed", "cname": cname}

    _run(run_takeover(f, check_fn=check_fn))
    assert "takeover" not in f.nodes["blog.acme.com"].data


def test_run_takeover_only_visits_nodes_with_a_cname():
    f = Funnel("e")
    f.seed(["blog.acme.com", "nocname.acme.com"], [])
    f.nodes["blog.acme.com"].data["cname"] = "acme.github.io"
    visited = []

    async def check_fn(host, cname):
        visited.append(host)
        return {"service": "github-pages", "confidence": "potential", "cname": cname}

    _run(run_takeover(f, check_fn=check_fn))
    # Default cohort = alive nodes carrying a CNAME; the no-CNAME host is skipped.
    assert visited == ["blog.acme.com"]


def test_run_liveness_only_refreshes_past_host_without_dropping_it():
    # Re-running Liveness on a host that already advanced to FINGERPRINT refreshes its data but
    # never eliminates it (it's past the previous stage), even if the probe now fails.
    f = Funnel("e")
    f.seed(["past.com", "other.com"], [])
    for v in ("past.com", "other.com"):
        for st in (Stage.RESOLVE, Stage.LIVENESS, Stage.FINGERPRINT):
            f.nodes[v].advance_to(st)

    async def probe(urls):
        return {"past.com": {"http_status": 500, "scheme": "https", "server": "iis", "_probed": True}}

    async def fetch(url):
        raise ConnectionError("no response")

    _run(run_liveness(f, fetch=fetch, probe=probe, only=["past.com"]))
    assert f.nodes["past.com"].alive and f.nodes["past.com"].stage == Stage.FINGERPRINT   # kept
    assert f.nodes["past.com"].data["server"] == "iis"                                    # refreshed
    assert f.nodes["other.com"].data.get("server") is None                               # untouched


def test_run_liveness_only_reinstates_eliminated_pick_for_fresh_verdict():
    # A host this stage previously dropped is reinstated when it's in the `only` set, so a
    # targeted re-run can rescue it if it now responds.
    f = Funnel("e")
    f.seed(["dead.com"], [])
    f.nodes["dead.com"].advance_to(Stage.RESOLVE)
    f.nodes["dead.com"].eliminate(Stage.LIVENESS, "no HTTP/S response")

    async def probe(urls):
        return {"dead.com": {"http_status": 200, "scheme": "https", "_probed": True}}

    async def fetch(url):
        raise ConnectionError("x")

    _run(run_liveness(f, fetch=fetch, probe=probe, only=["dead.com"]))
    assert f.nodes["dead.com"].alive and f.nodes["dead.com"].stage == Stage.LIVENESS   # rescued


def test_run_liveness_only_runs_on_unresolved_seed_hosts():
    # A targeted Liveness run works on freshly-seeded hosts that never went through Resolve — the
    # operator picked them and asked to run Liveness directly. (Regression: the old reached(prev)
    # scoping returned an empty cohort, so it reported "ran on 0 of N".)
    f = Funnel("e")
    f.seed(["up.example", "down.example"], [])           # both still at SEED, no resolve/IP

    async def probe(urls):
        return {"up.example": {"http_status": 200, "scheme": "https", "_probed": True}}

    async def fetch(url):
        raise ConnectionError("no response")

    events = [e for e in _run(run_liveness(f, fetch=fetch, probe=probe,
                                           only=["up.example", "down.example"])) if "node" in e]
    by = {e["node"]: e for e in events}
    assert set(by) == {"up.example", "down.example"}     # both processed — NOT 0
    assert f.nodes["up.example"].alive and f.nodes["up.example"].stage == Stage.LIVENESS  # advanced past SEED
    assert not f.nodes["down.example"].alive             # dead seed host eliminated at liveness
    assert f.nodes["down.example"].eliminated_stage == Stage.LIVENESS


def test_run_visual_only_scopes_to_named_hosts():
    # A targeted Visual run screenshots ONLY the named hosts; unnamed alive hosts are left alone.
    f = Funnel("e")
    f.seed(["a.com", "b.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE); n.advance_to(Stage.LIVENESS)
        n.data["scheme"] = "https"

    async def capture(eng, urls):
        return {"results": [{"url": u, "file": f"{u}.png"} for u in urls]}

    events = _run(run_visual(f, "e", capture=capture, only=["a.com"]))
    assert {e["node"] for e in events} == {"a.com"}
    assert f.nodes["a.com"].data.get("screenshot") == "https://a.com.png"
    assert f.nodes["b.com"].data.get("screenshot") is None       # untouched


# ── liveness stage ────────────────────────────────────────────────────────────

def test_run_liveness_keeps_responders_eliminates_silent():
    f = Funnel("e")
    f.seed(["web.acme.com", "silent.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)   # make them ready for LIVENESS

    async def fake_fetch(url):
        if "web.acme.com" in url and url.startswith("https"):
            return 200, {"server": "nginx", "title": "Home"}
        raise ConnectionError("refused")

    events = _run(run_liveness(f, fetch=fake_fetch))
    by = {e["node"]: e for e in events if "node" in e}   # skip the missing-httpx warning
    assert by["web.acme.com"]["passed"] and by["web.acme.com"]["status"] == 200
    assert by["silent.acme.com"]["passed"] is False

    assert f.nodes["web.acme.com"].stage == Stage.LIVENESS
    assert f.nodes["web.acme.com"].data["server"] == "nginx"
    assert f.nodes["silent.acme.com"].eliminated_stage == Stage.LIVENESS


def test_run_liveness_falls_back_https_to_http():
    f = Funnel("e")
    f.seed(["httponly.acme.com"], [])
    f.nodes["httponly.acme.com"].advance_to(Stage.RESOLVE)

    async def fake_fetch(url):
        if url.startswith("https"):
            raise TimeoutError("tls")
        return 301, {"server": "apache"}

    events = [e for e in _run(run_liveness(f, fetch=fake_fetch)) if "node" in e]
    assert events[0]["passed"] and events[0]["scheme"] == "http" and events[0]["status"] == 301


def test_run_liveness_uses_batched_probe_and_marks_probed():
    # When the batched probe covers a host, its rich data lands on the node (no per-host
    # fetch) and _probed is set so Fingerprint can score without a fresh contact.
    f = Funnel("e")
    f.seed(["web.acme.com", "missed.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    async def fake_probe(urls):
        return {"web.acme.com": {"http_status": 200, "scheme": "https", "title": "Login",
                                 "server": "nginx", "technologies": ["nginx"],
                                 "cdn_name": "cloudflare", "_probed": True}}

    fetch_calls = []

    async def fake_fetch(url):
        fetch_calls.append(url)                       # only the probe-missed host should hit this
        raise ConnectionError("refused")

    events = _run(run_liveness(f, fetch=fake_fetch, probe=fake_probe))
    by = {e["node"]: e for e in events}
    assert by["web.acme.com"]["passed"] and f.nodes["web.acme.com"].data["_probed"] is True
    assert f.nodes["web.acme.com"].data["technologies"] == ["nginx"]
    assert all("web.acme.com" not in u for u in fetch_calls)   # probe covered it, no fetch
    assert by["missed.acme.com"]["passed"] is False            # not probed, fetch failed → dropped


def test_run_liveness_rerun_rescues_dead_keeps_progressed_eliminates_fresh():
    # Option A: a full Liveness re-run re-probes EVERY host that passed Resolve, including the
    # ones liveness previously eliminated. A previously-dead host that now responds is rescued;
    # a host that already advanced past liveness is never dropped even if it now fails; a fresh
    # host still at Resolve that fails is eliminated (a genuine liveness failure).
    f = Funnel("e")
    f.seed(["dead.com", "past.com", "fresh.com"], [])
    for v in ("dead.com", "past.com", "fresh.com"):
        f.nodes[v].advance_to(Stage.RESOLVE)
    f.nodes["dead.com"].eliminate(Stage.LIVENESS, "no HTTP/S response")   # previously dead
    for st in (Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):           # already progressed
        f.nodes["past.com"].advance_to(st)
    # fresh.com stays alive at RESOLVE

    async def probe(urls):
        return {"dead.com": {"http_status": 200, "scheme": "https", "_probed": True}}  # now answers

    async def fetch(url):                       # past.com / fresh.com get no response this run
        raise ConnectionError("no response")

    _run(run_liveness(f, fetch=fetch, probe=probe, rerun=True))

    assert f.nodes["dead.com"].alive and f.nodes["dead.com"].stage == Stage.LIVENESS   # rescued
    assert f.nodes["past.com"].alive and f.nodes["past.com"].stage == Stage.FINGERPRINT  # kept (Option A)
    assert (not f.nodes["fresh.com"].alive
            and f.nodes["fresh.com"].eliminated_stage == Stage.LIVENESS)               # eliminated


def test_run_liveness_prefilter_skips_tcp_dead_hosts():
    # The nmap pre-filter eliminates hosts whose IP has no open web port WITHOUT the slow HTTP
    # probe (discover-style), while hosts with an open port still flow to the httpx path.
    f = Funnel("e")
    f.seed(["alive.com", "dead.com"], [])
    f.nodes["alive.com"].data["ip"] = "1.1.1.1"
    f.nodes["dead.com"].data["ip"] = "9.9.9.9"
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    async def prefilter(ips):
        return {"1.1.1.1"}                       # only alive.com's IP has an open web port

    probed = []

    async def probe(urls):
        probed.extend(urls)
        return {"alive.com": {"http_status": 200, "scheme": "https", "_probed": True}}

    async def fetch(url):
        raise ConnectionError("x")

    events = _run(run_liveness(f, fetch=fetch, probe=probe, prefilter=prefilter))
    by = {e["node"]: e for e in events if "node" in e}
    assert by["alive.com"]["passed"] and f.nodes["alive.com"].alive          # open port → probed alive
    assert not by["dead.com"]["passed"]                                      # no open port → dropped
    assert f.nodes["dead.com"].eliminated_stage == Stage.LIVENESS
    assert all("dead.com" not in u for u in probed)                         # dead host NEVER hit httpx


def test_run_liveness_prefilter_fail_open_probes_everything():
    # When the pre-filter returns None (nmap missing / errored / zero-open), NO host is dropped
    # by it — everything flows to the HTTP probe, so the pre-filter can't cause a false-negative.
    f = Funnel("e")
    f.seed(["a.com", "b.com"], [])
    for n in f.nodes.values():
        n.data["ip"] = "1.2.3.4"
        n.advance_to(Stage.RESOLVE)

    async def prefilter(ips):
        return None                              # fail-open

    probed = []

    async def probe(urls):
        probed.extend(urls)
        return {"a.com": {"http_status": 200, "scheme": "https", "_probed": True},
                "b.com": {"http_status": 200, "scheme": "https", "_probed": True}}

    _run(run_liveness(f, probe=probe, prefilter=prefilter))
    assert any("a.com" in u for u in probed) and any("b.com" in u for u in probed)  # both probed


# ── passive (InternetDB) liveness pre-filter — the stealth-profile counterpart ─────

def test_internetdb_web_alive_partitions_by_record(monkeypatch):
    # Stealth pre-filter: keep hosts with an open web port OR no record (unknown ≠ dead); drop
    # only hosts Shodan positively knows have no web port. Zero packets to the target.
    from src.osint import active_probe
    recs = {
        "1.1.1.1": {"ip": "1.1.1.1", "ports": [80, 443]},          # web port → keep
        "2.2.2.2": {"ip": "2.2.2.2", "ports": [22, 3389]},         # known, no web → DROP
        "3.3.3.3": {"ip": "3.3.3.3", "ports": [], "note": "no InternetDB data for host"},  # 404 → keep
        "4.4.4.4": {"error": "InternetDB rate-limited (429)"},     # lookup failed → keep
    }

    async def fake_idb(ip):
        return recs[ip]

    monkeypatch.setattr("src.osint.passive.internetdb_host", fake_idb)
    keep = _run_coro(active_probe.internetdb_web_alive(list(recs)))
    assert keep == {"1.1.1.1", "3.3.3.3", "4.4.4.4"}              # only the known-no-web host dropped


def test_internetdb_web_alive_fail_open_when_no_decisive_answer(monkeypatch):
    # Every lookup errored → no signal → None (probe everything); can't cause a false-negative.
    async def fake_idb(ip):
        return {"error": "boom"}

    monkeypatch.setattr("src.osint.passive.internetdb_host", fake_idb)
    from src.osint import active_probe
    assert _run_coro(active_probe.internetdb_web_alive(["1.1.1.1", "2.2.2.2"])) is None


def test_internetdb_web_alive_fail_open_when_all_would_drop(monkeypatch):
    # Shodan knows every host and none has a web port → dropping the whole cohort from a passive
    # DB is too drastic, so fail-open (None) rather than nuke the liveness cohort.
    async def fake_idb(ip):
        return {"ip": ip, "ports": [22]}

    monkeypatch.setattr("src.osint.passive.internetdb_host", fake_idb)
    from src.osint import active_probe
    assert _run_coro(active_probe.internetdb_web_alive(["1.1.1.1", "2.2.2.2"])) is None


def test_default_prefilter_is_gated_by_stealth_profile():
    # Only paranoid/sneaky pre-filter passively (InternetDB, no nmap fan-out); polite and up —
    # and the no-profile default — use the active nmap connect scan.
    from src.osint.active_funnel.governor import get_profile
    from src.osint.active_funnel.stages import _default_prefilter
    from src.osint.active_probe import internetdb_web_alive
    for name in ("paranoid", "sneaky"):
        fn, label = _default_prefilter(get_profile(name))
        assert label == "InternetDB" and fn is internetdb_web_alive
    for prof in (get_profile("polite"), get_profile("normal"), get_profile("aggressive"), None):
        _fn, label = _default_prefilter(prof)
        assert label == "nmap"


def test_as_completed_bounds_in_flight_and_yields_all():
    # The fan-out helper keeps at most `limit` coroutines scheduled at once (bounds the task set
    # on a huge cohort) while still yielding every result.
    from src.osint.active_funnel.stages import _as_completed
    live = 0
    max_seen = 0

    async def work(i):
        nonlocal live, max_seen
        live += 1
        max_seen = max(max_seen, live)
        await asyncio.sleep(0)          # let others pile up if the helper were unbounded
        live -= 1
        return i

    async def drive():
        return [r async for r in _as_completed((work(i) for i in range(20)), limit=5)]

    results = asyncio.run(drive())
    assert sorted(results) == list(range(20))      # all completed
    assert max_seen <= 5                            # never more than `limit` in flight


def test_run_visual_chunks_the_gowitness_invocation(monkeypatch):
    # A huge cohort must not hinge on one gowitness process — it's chunked, and results stream.
    from src.osint.active_funnel import stages
    monkeypatch.setattr("src.osint.active_funnel.web_stages._VISUAL_CHUNK", 2)
    f = Funnel("e")
    f.seed(["a.com", "b.com", "c.com", "d.com", "e.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)
        n.advance_to(Stage.LIVENESS)               # ready for VISUAL
    calls = []

    async def capture(eng, urls):
        calls.append(len(urls))
        return {"results": [{"url": u, "file": f"{u}.png"} for u in urls]}

    events = _run(run_visual(f, "e", capture=capture))
    assert len(events) == 5                          # every host processed
    assert calls == [2, 2, 1]                        # chunked at 2 (5 hosts → 2+2+1)
    assert all(f.nodes[v].data.get("screenshot") for v in f.nodes)   # shots landed on every node


def test_run_visual_screenshots_each_responding_port(monkeypatch):
    # A host answering on several web ports gets ONE screenshot per port, stored on the port record.
    f = Funnel("e")
    f.seed(["multi.com"], [])
    n = f.nodes["multi.com"]
    n.advance_to(Stage.RESOLVE); n.advance_to(Stage.LIVENESS)
    n.data.update({"scheme": "https", "port": 443,
                   "ports": [{"port": 443, "scheme": "https"},
                             {"port": 8080, "scheme": "http"},
                             {"port": 8443, "scheme": "https"}]})
    shot_urls = []

    async def capture(eng, urls):
        shot_urls.extend(urls)
        return {"results": [{"url": u, "file": f"{u}.png"} for u in urls]}

    _run(run_visual(f, "e", capture=capture))
    # One URL per responding port, with the non-default ports carrying :port.
    assert set(shot_urls) == {"https://multi.com", "http://multi.com:8080", "https://multi.com:8443"}
    by_port = {p["port"]: p for p in n.data["ports"]}
    assert by_port[8080]["screenshot"] == "http://multi.com:8080.png"
    assert by_port[8443]["screenshot"] == "https://multi.com:8443.png"
    assert n.data["screenshot"] == "https://multi.com.png"      # node-level primary shot


def test_probe_pacing_applies_profile_flags_and_scales_timeout():
    from src.osint.active_funnel.stages import _probe_pacing
    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    # No governor → unpaced, at least the floor timeout.
    flags, t = _probe_pacing(None, 100)
    assert flags == [] and t >= 300.0
    # Polite over a big cohort → httpx rate/concurrency flags + a timeout scaled past 300s
    # (so the paced pass isn't killed and forced onto the slow fallback).
    flags, timeout = _probe_pacing(StealthGovernor(get_profile("polite")), 952)
    assert "-rlm" in flags and "-threads" in flags
    assert timeout > 300.0


def test_probe_pacing_timeout_reflects_ops_per_host_on_slow_profile():
    # A slow profile (sneaky = 90 req/min) over a full chunk must get a timeout that reflects
    # the real request count (both schemes via -no-fallback + a retry), not the old flat 300s
    # floor that killed legit-slow batches and forced the slower per-host fallback.
    from src.osint.active_funnel.stages import _probe_pacing
    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    gov = StealthGovernor(get_profile("sneaky"))
    _, t_liveness = _probe_pacing(gov, 100, ops_per_host=4.0)   # the liveness call
    _, t_light = _probe_pacing(gov, 100, ops_per_host=2.0)
    assert t_liveness > 400.0            # honest budget for the real per-host cost
    assert t_liveness > t_light          # more ops/host → more time


def test_probe_pacing_budgets_for_dead_host_timeout_bound():
    # A re-run over a mostly-dead cohort is TIMEOUT-bound, not rate-bound: dead hosts never hit
    # the rate limit, they just wait out the per-request timeout. Even a FAST profile (where the
    # rate-bound alone would be tiny) needs a budget covering concurrency × timeout, or the batch
    # is spuriously killed and dumped to the slower per-host path.
    from src.osint.active_funnel.stages import _probe_pacing
    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    prof = get_profile("aggressive")                 # high rate → rate-bound term is small
    _, timeout = _probe_pacing(StealthGovernor(prof), 500, ops_per_host=4.0)
    rate_only = (500 * 4.0 / (prof.global_rpm / 60)) * 1.8 + 60
    assert timeout > rate_only                       # the timeout-bound term is what's binding
    assert timeout > 300.0


def test_stealth_fetch_forces_browser_ja3_through_egress(monkeypatch):
    # The liveness escalation fetch must present a real browser TLS fingerprint (curl_cffi) so a
    # host a JA3/JA4 WAF RST'd on the batched Go probe gets a fair retry before elimination —
    # routed through the same egress as the rest of the run.
    from src.osint.active_funnel import stages
    import src.osint.http_client as hc
    import src.osint.egress as eg
    captured = {}

    class _Resp:
        status_code = 200
        headers = {"Server": "nginx"}

    class _Client:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, **kw): return _Resp()

    def fake_async_client(**kw):
        captured.update(kw)
        return _Client()

    monkeypatch.setattr(hc, "async_client", fake_async_client)
    monkeypatch.setattr(eg, "for_host", lambda h: "http://egress:8080")

    status, headers = asyncio.run(stages._stealth_fetch("https://waf.example.com/"))
    assert status == 200 and headers["server"] == "nginx"
    assert captured.get("force_impersonate") is True         # browser JA3 forced on the escalation
    assert captured.get("proxy") == "http://egress:8080"     # and it went through egress


def test_liveness_paces_real_probe_and_warns_when_httpx_missing(monkeypatch):
    f = Funnel("e")
    f.seed(["web.acme.com", "dead.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    captured = {}

    async def fake_result(urls, *, extra_flags=None, timeout=None):
        captured["flags"] = extra_flags
        captured["timeout"] = timeout
        return {}, False, ""                          # did NOT run → full per-host fallback

    async def dead_fetch(url):
        raise ConnectionError("refused")

    monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", fake_result)
    monkeypatch.setattr("src.osint.active_funnel.probe.httpx_available", lambda: False)

    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    events = _run(run_liveness(f, fetch=dead_fetch,
                               governor=StealthGovernor(get_profile("polite"))))

    # The real batched probe was paced (flags + a scaled timeout were passed through).
    assert captured["flags"] and "-rlm" in captured["flags"] and captured["timeout"] >= 300.0
    # And the operator was warned about the slow fallback instead of silently crawling.
    warn = [e for e in events if e.get("type") == "warning"]
    assert warn and "httpx-toolkit not installed" in warn[0]["message"]


def test_liveness_stealth_tls_bypasses_go_batch(monkeypatch):
    """With browser JA3/JA4 impersonation on, Liveness must NOT use the Go batched probe
    (which presents Go's TLS ClientHello); it probes per-host through `fetch`
    (async_client → curl_cffi), so the funnel's first contact carries a browser JA3."""
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    monkeypatch.setattr("src.osint.http_client.tls_impersonation_active", lambda: True)

    batch_called = {"n": 0}

    async def spy_batch(urls, *, extra_flags=None, timeout=None):
        batch_called["n"] += 1
        return {u.split("//")[1]: {"http_status": 200, "_probed": True} for u in urls}, True, ""

    monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", spy_batch)

    fetched = []

    async def fake_fetch(url):
        fetched.append(url)
        return 200, {"server": "nginx"}

    events = _run(run_liveness(f, fetch=fake_fetch))
    node_events = [e for e in events if "node" in e]
    assert batch_called["n"] == 0                                   # Go batch never called
    assert fetched and fetched[0].startswith("https://web.acme.com")  # per-host curl_cffi path
    assert node_events and node_events[0]["passed"]
    info = [e for e in events if e.get("type") == "info"]
    assert info and "impersonation" in info[0]["message"].lower()


def test_liveness_chunks_the_batched_probe(monkeypatch):
    """A cohort larger than the chunk size is probed in multiple batches (streaming +
    no single timeout can dump the whole cohort), and every host still gets a verdict."""
    from src.osint.active_funnel import stages as st
    monkeypatch.setattr(st, "_LIVENESS_CHUNK", 100)
    f = Funnel("e")
    hosts = [f"h{i}.acme.com" for i in range(250)]        # 250 → 3 chunks of ≤100
    f.seed(hosts, [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    calls = {"n": 0}

    async def fake_result(urls, *, extra_flags=None, timeout=None):
        calls["n"] += 1
        assert len(urls) <= 100                            # never a single giant call
        # The real liveness path now feeds BARE hosts + a wide `-ports` flag (httpx enumerates).
        assert extra_flags and "-ports" in extra_flags
        return ({u.split("//")[-1].split("/")[0]: {"http_status": 200, "scheme": "https",
                                                    "_probed": True} for u in urls}, True, "")

    monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", fake_result)
    events = [e for e in _run(run_liveness(f)) if "node" in e]
    assert calls["n"] == 3                                 # 250 hosts → 3 chunks
    assert len(events) == 250 and all(e["passed"] for e in events)


def test_liveness_warning_names_timeout_vs_error(monkeypatch):
    """The batch-didn't-complete warning reports the actual cause (self-diagnosing)."""
    monkeypatch.setattr("src.osint.active_funnel.probe.httpx_available", lambda: True)

    async def ok_fetch(url):
        return 200, {"server": "nginx"}

    def _liveness_warning(reason):
        f = Funnel("e")
        f.seed(["web.acme.com"], [])
        for n in f.nodes.values():
            n.advance_to(Stage.RESOLVE)

        async def failed(urls, *, extra_flags=None, timeout=None):
            return {}, False, reason
        monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", failed)
        events = _run(run_liveness(f, fetch=ok_fetch))
        warn = [e for e in events if e.get("type") == "warning"]
        return warn[0]["message"] if warn else ""

    assert "timed out" in _liveness_warning("timeout")
    err_msg = _liveness_warning("error: too many open files")
    assert "errored" in err_msg and "too many open files" in err_msg


def test_liveness_reprobes_hosts_the_clean_batch_omitted(monkeypatch):
    """A host the batched probe omits is NOT trusted-dead: httpx omitting it can mean
    http-only, JA3/WAF-dropped, slow, or mis-keyed — not down. Omitted hosts are re-verified
    per host, and only eliminated if that also fails. (Fixes live hosts marked dead.)"""
    f = Funnel("e")
    f.seed(["live.acme.com", "httponly.acme.com", "down.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    async def fake_result(urls, *, extra_flags=None, timeout=None):
        # Clean batch returns only the https responder; the other two are omitted.
        return {"live.acme.com": {"http_status": 200, "scheme": "https", "_probed": True}}, True, ""

    fetched = []

    async def spy_fetch(url):
        fetched.append(url)
        if url.startswith("http://httponly.acme.com"):
            return 200, {"server": "nginx"}           # reachable only over http
        raise ConnectionError("refused")              # down.acme.com never answers

    monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", fake_result)
    events = [e for e in _run(run_liveness(f, fetch=spy_fetch)) if "node" in e]

    by = {e["node"]: e for e in events}
    assert by["live.acme.com"]["passed"] is True                     # from the batch
    assert by["httponly.acme.com"]["passed"] is True                 # rescued by per-host re-probe
    assert f.nodes["httponly.acme.com"].data["scheme"] == "http"     # scheme corrected to http
    assert by["down.acme.com"]["passed"] is False                    # re-probed, still dead
    assert fetched                                                   # omitted hosts WERE re-probed


def test_liveness_reprobe_is_bounded(monkeypatch):
    """A firewalled host the batch omitted is bounded by _REPROBE_TIMEOUT, not left to hang."""
    from src.osint.active_funnel import stages as st
    monkeypatch.setattr(st, "_REPROBE_TIMEOUT", 0.05)
    f = Funnel("e")
    f.seed(["hang.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)

    async def fake_result(urls, *, extra_flags=None, timeout=None):
        return {}, True, ""                           # clean batch, host omitted

    async def hang_fetch(url):
        await asyncio.sleep(10)                        # never returns in time
        return 200, {}

    monkeypatch.setattr("src.osint.active_funnel.probe.probe_hosts_result", fake_result)
    events = [e for e in _run(run_liveness(f, fetch=hang_fetch)) if "node" in e]
    assert events[0]["passed"] is False               # timed out → eliminated, didn't hang


def test_fingerprint_from_probe_derives_login_and_waf_no_network():
    f = Funnel("e")
    f.seed(["portal.acme.com"], [])
    n = f.nodes["portal.acme.com"]
    n.data.update({"title": "Employee Login Portal", "cdn_name": "Cloudflare",
                   "server": "nginx", "_probed": True})
    out = _fingerprint_from_probe(n)
    assert out["login_panel"] is True         # inferred from the title
    assert out["waf"] == ["Cloudflare"]       # list[str] — same waf shape as match_signatures


def test_fingerprint_runs_batched_enrichment_off_the_liveness_path(monkeypatch):
    # The heavy TLS/identity/tech signals moved OFF liveness: Fingerprint gathers them in one
    # batched pass over the alive cohort (on each host's live scheme), then scores from it.
    from src.osint.active_funnel.stages import run_fingerprint
    from src.osint.active_funnel import probe as probe_mod
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.data.update({"http_status": 200, "scheme": "https", "_probed": True})
    for st in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL):
        n.advance_to(st)

    monkeypatch.setattr(probe_mod, "httpx_available", lambda: True)
    seen = {}

    async def fake_enrich(urls, **kw):
        seen["urls"] = list(urls)
        return ({"web.acme.com": {"favicon_hash": "9", "jarm": "J",
                                  "technologies": ["nginx"]}}, True, "")

    monkeypatch.setattr(probe_mod, "enrich_hosts_result", fake_enrich)

    async def fake_net(ip):        # avoid the live Team Cymru lookup on the real path
        return {}

    events = _run(run_fingerprint(f, resolve_net=fake_net))
    assert seen["urls"] == ["https://web.acme.com"]              # alive host, on its live scheme
    assert n.data["favicon_hash"] == "9" and n.data["jarm"] == "J"   # enrichment landed on the node
    assert events and events[0]["stage"] == Stage.FINGERPRINT.value


# ── visual stage ──────────────────────────────────────────────────────────────

def test_run_visual_enriches_all_and_never_eliminates():
    f = Funnel("e")
    f.seed(["web.acme.com", "noshot.acme.com"], [])
    for n in f.nodes.values():
        n.advance_to(Stage.RESOLVE)
        n.advance_to(Stage.LIVENESS)
        n.data["scheme"] = "https"

    async def fake_capture(eng, urls):
        return {"shots": [{"url": "https://web.acme.com/", "file": "web.png"}]}

    events = _run(run_visual(f, "e", capture=fake_capture))
    by = {e["node"]: e for e in events}
    assert all(e["passed"] for e in events)             # visual never eliminates
    assert by["web.acme.com"]["screenshot"] == "web.png"
    assert by["noshot.acme.com"]["screenshot"] is None
    assert f.nodes["web.acme.com"].stage == Stage.VISUAL
    assert f.nodes["noshot.acme.com"].stage == Stage.VISUAL   # advanced despite no shot
    assert f.nodes["noshot.acme.com"].alive


def test_run_visual_surfaces_gowitness_not_installed():
    # M7: when gowitness is absent (installed=False), run_visual must emit an explicit
    # not-installed signal and NOT silently advance every host with zero screenshots.
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.advance_to(Stage.RESOLVE)
    n.advance_to(Stage.LIVENESS)
    n.data["scheme"] = "https"

    async def fake_capture(eng, urls):
        return {"installed": False, "results": [], "count": 0}

    events = _run(run_visual(f, "e", capture=fake_capture))
    warn = [e for e in events if e.get("type") == "warning"]
    assert warn and warn[0]["installed"] is False and "gowitness" in warn[0]["message"]
    # the host is NOT advanced — it stays ready for a real VISUAL run once gowitness is installed.
    assert n.stage == Stage.LIVENESS
    assert not any(e.get("passed") for e in events)


def test_run_visual_surfaces_capture_error():
    # gowitness ran but produced nothing (e.g. no Chrome / unreachable): surface the reason.
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.advance_to(Stage.RESOLVE)
    n.advance_to(Stage.LIVENESS)
    n.data["scheme"] = "https"

    async def fake_capture(eng, urls):
        return {"installed": True, "results": [], "count": 0, "error": "gowitness produced no screenshots"}

    events = _run(run_visual(f, "e", capture=fake_capture))
    warn = [e for e in events if e.get("type") == "warning"]
    assert warn and "no screenshots" in warn[0]["message"]
    assert n.stage == Stage.VISUAL                       # enrich-only: still advances


def test_run_visual_rerun_refreshes_in_place_without_moving_stage():
    # A host already advanced to FINGERPRINT should be re-screenshotted by a Visual re-run,
    # refreshing its shot/tech, but its stage pointer must NOT move back to VISUAL.
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
        n.advance_to(s)
    n.data["scheme"] = "https"

    async def fake_capture(eng, urls):
        assert urls == ["https://web.acme.com"]          # reached-cohort was probed
        return {"results": [{"url": "https://web.acme.com/", "file": "fresh.png",
                             "technologies": ["nginx"]}]}

    _run(run_visual(f, "e", capture=fake_capture, rerun=True))
    assert n.data["screenshot"] == "fresh.png"           # refreshed in place
    assert n.data["technologies"] == ["nginx"]
    assert n.stage == Stage.FINGERPRINT                  # progress preserved, not reset


def test_run_visual_keeps_gowitness_technologies_from_results_shape():
    # capture_web_intel returns the rich "results" shape: browser-detected technologies
    # ride along with the shot from the SAME gowitness run. Assert they land on the node.
    f = Funnel("e")
    f.seed(["web.acme.com"], [])
    n = f.nodes["web.acme.com"]
    n.advance_to(Stage.RESOLVE)
    n.advance_to(Stage.LIVENESS)
    n.data["scheme"] = "https"

    async def fake_capture(eng, urls):
        return {"results": [{"url": "https://web.acme.com/", "file": "web.png",
                             "technologies": ["nginx", "", "php"]}]}

    _run(run_visual(f, "e", capture=fake_capture))
    assert n.data["screenshot"] == "web.png"
    assert n.data["technologies"] == ["nginx", "php"]   # falsy entries filtered out


# ── CVE severity enrichment ───────────────────────────────────────────────────

def test_enrich_cve_severity_grades_from_local_db_and_seeds_from_shodan():
    from src.osint.active_funnel.stages import enrich_cve_severity
    f = Funnel("e")
    f.seed(["a.com", "b.com"], [])
    a = f.nodes["a.com"]
    a.advance_to(Stage.FINGERPRINT)
    # a carries two CVEs; the keyed-Shodan tier already scored one of them.
    a.data["shodan"] = {"vulns": ["CVE-2021-1", "CVE-2000-9"], "cvss": {"CVE-2000-9": 5.5}}
    b = f.nodes["b.com"]                                   # no shodan blob → skipped

    def fake_grader(cid):                                  # the local CVE-DB lookup, mocked
        if cid.upper() == "CVE-2021-1":
            return {"cvss": 9.8, "severity": "critical", "category": "rce", "kev": True}
        return None                                        # not in mirror → fall back to Shodan CVSS

    events = _run(enrich_cve_severity(f, grader=fake_grader))
    assert {e["cve"] for e in events} == {"CVE-2021-1", "CVE-2000-9"}
    assert all(e["unique"] == 2 for e in events)          # true CVE count rides on each event
    # both end up graded: CVE-2021-1 from the DB, CVE-2000-9 from the seeded keyed-Shodan CVSS
    assert all(e["outcome"] == "graded" for e in events)

    meta = a.data["shodan"]["cve_meta"]
    # cve_meta now also carries the additive signal fields (epss from the mirror row, plus the
    # live-only trending/exploited which default absent when no version-CVE run set them).
    assert meta["CVE-2021-1"] == {"cvss": 9.8, "severity": "critical", "category": "rce",
                                  "kev": True, "epss": None, "trending": None, "exploited": None}
    # mirror had nothing → severity bucketed from the keyed-Shodan CVSS the run already had.
    assert meta["CVE-2000-9"]["cvss"] == 5.5
    assert meta["CVE-2000-9"]["severity"] == "medium" and meta["CVE-2000-9"]["category"] is None
    assert "cve_meta" not in b.data.get("shodan", {})     # a node without CVEs is untouched


def test_enrich_cve_severity_only_scopes_to_selected():
    from src.osint.active_funnel.stages import enrich_cve_severity
    f = Funnel("e")
    f.seed(["a.com", "b.com"], [])
    for h in ("a.com", "b.com"):
        f.nodes[h].advance_to(Stage.FINGERPRINT)
        f.nodes[h].data["shodan"] = {"vulns": ["CVE-2021-1"]}

    def grader(cid):
        return {"cvss": 9.8, "severity": "critical", "category": "rce", "kev": True}

    _run(enrich_cve_severity(f, grader=grader, only=["a.com"]))
    assert "cve_meta" in f.nodes["a.com"].data["shodan"]              # graded the selected host
    assert "cve_meta" not in f.nodes["b.com"].data.get("shodan", {})  # left the rest alone


def test_enrich_cve_severity_is_a_noop_without_vulns():
    from src.osint.active_funnel.stages import enrich_cve_severity
    f = Funnel("e")
    f.seed(["a.com"], [])
    # grader that would raise if called — proves no grading happens with nothing to grade
    assert _run(enrich_cve_severity(f, grader=lambda cid: 1 / 0)) == []


# ── multi-source online fallback on a mirror miss (default-grader path only) ───────

def _cve_host(hosts):
    """A one-host funnel carrying the given CVE list on its shodan blob, ready to grade."""
    f = Funnel("e")
    f.seed(["a.com"], [])
    a = f.nodes["a.com"]
    a.advance_to(Stage.FINGERPRINT)
    a.data["shodan"] = {"vulns": list(hosts)}
    return f, a


def test_enrich_cve_severity_falls_back_to_multisource_on_mirror_miss(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import by_id
    f, a = _cve_host(["CVE-2021-9999"])                    # not in mirror, not Shodan-seeded

    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: None)      # mirror miss

    async def fake_resolve(ids, **kw):
        assert list(ids) == ["CVE-2021-9999"]              # only the miss set is resolved
        return {"CVE-2021-9999": {"cvss": 9.1, "severity": "critical", "category": "rce",
                                  "kev": False, "epss": 0.42, "sources": ["nvd"]}}
    monkeypatch.setattr(by_id, "resolve_ids", fake_resolve)

    events = _run(enrich_cve_severity(f, lazy=True))       # default grader ⇒ online fallback armed
    ev = events[0]
    assert ev["outcome"] == "graded" and ev["cvss"] == 9.1 and ev["epss"] == 0.42
    meta = a.data["shodan"]["cve_meta"]["CVE-2021-9999"]
    assert meta["cvss"] == 9.1 and meta["severity"] == "critical"
    assert meta["category"] == "rce" and meta["epss"] == 0.42


def test_enrich_cve_severity_ors_in_vulncheck_kev_over_mirror(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import by_id
    f, a = _cve_host(["CVE-2021-8888"])

    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    # mirror row exists but is UNSCORED (null cvss) and flags kev=False → a miss that gets the
    # fallback, and VulnCheck's fresher KEV must OR up over the mirror's False.
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: {
        "cvss": None, "severity": None, "category": None, "kev": False, "epss": None})

    async def fake_resolve(ids, **kw):
        return {"CVE-2021-8888": {"cvss": 7.5, "severity": "high", "category": None,
                                  "kev": True, "epss": None, "sources": ["vulncheck"]}}
    monkeypatch.setattr(by_id, "resolve_ids", fake_resolve)

    _run(enrich_cve_severity(f, lazy=True))
    meta = a.data["shodan"]["cve_meta"]["CVE-2021-8888"]
    assert meta["kev"] is True and meta["cvss"] == 7.5     # KEV OR-ed up from VulnCheck


def test_enrich_cve_severity_mirror_wins_registry_fills_nulls_only(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import by_id
    f, a = _cve_host(["CVE-2021-7777", "CVE-2021-6666"])   # first is a mirror hit, second a miss

    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})

    def fake_grade(cid, *a, **k):
        if cid.upper() == "CVE-2021-7777":
            return {"cvss": 5.0, "severity": "medium", "category": "xss", "kev": False, "epss": None}
        return None
    monkeypatch.setattr(cve_db, "grade", fake_grade)

    async def fake_resolve(ids, **kw):
        # Answer BOTH ids (the hit too) to prove the emit guard ignores the registry for a field
        # the mirror already scored — the null-only fill must not let 9.9/rce overwrite 5.0/xss.
        return {"CVE-2021-7777": {"cvss": 9.9, "severity": "critical", "category": "rce",
                                  "kev": False, "epss": 0.5, "sources": ["nvd"]},
                "CVE-2021-6666": {"cvss": 8.0, "severity": "high", "category": "rce",
                                  "kev": False, "epss": None, "sources": ["nvd"]}}
    monkeypatch.setattr(by_id, "resolve_ids", fake_resolve)

    _run(enrich_cve_severity(f, lazy=True))
    meta = a.data["shodan"]["cve_meta"]
    assert meta["CVE-2021-7777"]["cvss"] == 5.0             # mirror wins
    assert meta["CVE-2021-7777"]["category"] == "xss"       # mirror category kept
    assert meta["CVE-2021-7777"]["epss"] is None            # not filled (cvss wasn't null)
    assert meta["CVE-2021-6666"]["cvss"] == 8.0             # miss filled from the registry
    assert meta["CVE-2021-6666"]["category"] == "rce"


def test_enrich_cve_severity_swallows_resolver_exception(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import by_id
    f = Funnel("e")
    f.seed(["a.com"], [])
    a = f.nodes["a.com"]
    a.advance_to(Stage.FINGERPRINT)
    # one seeded CVE (graded from keyed-Shodan) + one unresolved miss.
    a.data["shodan"] = {"vulns": ["CVE-2021-1", "CVE-2000-9"], "cvss": {"CVE-2000-9": 5.5}}

    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: None)

    async def boom(ids, **kw):
        raise RuntimeError("registry down")
    monkeypatch.setattr(by_id, "resolve_ids", boom)

    events = _run(enrich_cve_severity(f, lazy=True))        # must NOT raise
    outcomes = {e["cve"]: e["outcome"] for e in events}
    assert outcomes["CVE-2000-9"] == "graded"              # keyed-Shodan seed still applied
    assert outcomes["CVE-2021-1"] == "no_data"             # resolver blew up → still no data
    # partial cve_meta was still written despite the resolver failure
    assert a.data["shodan"]["cve_meta"]["CVE-2000-9"]["cvss"] == 5.5


def test_enrich_cve_severity_injected_grader_never_calls_resolver(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import by_id
    f, a = _cve_host(["CVE-2021-1"])

    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": False, "count": 0})

    async def boom(ids, **kw):
        raise AssertionError("resolver ran on the injected-grader path")
    monkeypatch.setattr(by_id, "resolve_ids", boom)

    # An injected grader keeps the stage offline: default_grader is False ⇒ use_registry False.
    events = _run(enrich_cve_severity(f, grader=lambda cid: None, lazy=True))
    assert events[0]["outcome"] == "no_data"               # stayed offline, resolver never ran


# ── header-only fallback for the batched fast path (feeds the CP host detail) ──

class _FakeHeaders(dict):
    def get_list(self, k):
        v = self.get(k)
        return v if isinstance(v, list) else ([v] if v else [])


def _fake_client(resp, monkeypatch):
    import src.osint.http_client as hc
    import src.osint.egress as eg

    class _Client:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, **kw): return resp

    monkeypatch.setattr(hc, "async_client", lambda **kw: _Client())
    monkeypatch.setattr(eg, "for_host", lambda h: None)


def test_capture_headers_fills_header_security_login_waf(monkeypatch):
    # One light GET fills the body/header-only signals the batched fast path can't: response
    # headers (Set-Cookie dropped, cookie NAMES only), the security posture, and a login guess.
    class _Resp:
        status_code = 200
        url = "https://web.acme.com/login"
        text = '<html><form><input type="password"></form></html>'
        headers = _FakeHeaders({"server": "nginx",
                                "strict-transport-security": "max-age=63072000",
                                "set-cookie": "sid=deadbeef; Path=/; Secure"})
    _fake_client(_Resp(), monkeypatch)

    f = Funnel("e"); f.seed(["web.acme.com"], [])
    node = f.nodes["web.acme.com"]; node.data["scheme"] = "https"
    out = _run_coro(_capture_headers(node))

    assert out["resp_headers"].get("server") == "nginx"
    assert "set-cookie" not in out["resp_headers"]        # token value never persisted
    assert out["cookie_names"] == ["sid"]
    assert out["login_panel"] is True                     # password field in the body
    assert isinstance(out["security"], dict) and out["security"].get("grade")


def test_capture_headers_swallows_fetch_error(monkeypatch):
    import src.osint.http_client as hc
    import src.osint.egress as eg

    class _Boom:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, **kw): raise ConnectionError("refused")

    monkeypatch.setattr(hc, "async_client", lambda **kw: _Boom())
    monkeypatch.setattr(eg, "for_host", lambda h: None)
    f = Funnel("e"); f.seed(["web.acme.com"], [])
    assert _run_coro(_capture_headers(f.nodes["web.acme.com"])) == {}   # never raises


def _ready_probed_node(f, value, **data):
    f.seed([value], [])
    n = f.nodes[value]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL):
        n.advance_to(s)
    n.data.update({"scheme": "https", "_probed": True, **data})
    return n


def test_probed_node_missing_headers_triggers_capture(monkeypatch):
    # A _probed node with NO resp_headers (batched httpx lacked -include-response-header) gets
    # the one-shot per-host capture, so headers/security/waf still reach the node (→ the CP).
    from src.osint.active_funnel import stages
    called = {"n": 0}

    async def fake_capture(node):
        called["n"] += 1
        # _capture_status present = we reached the host (a real capture always sets it).
        return {"_capture_status": 200, "resp_headers": {"server": "nginx"},
                "security": {"grade": "D"}, "waf": "cloudflare"}

    monkeypatch.setattr("src.osint.active_funnel.web_stages._capture_headers", fake_capture)

    f = Funnel("e")
    n = _ready_probed_node(f, "web.acme.com", title="Home")

    async def no_net(ip): return {}
    _run(run_fingerprint(f, fingerprint=_default_fingerprint, resolve_net=no_net))

    assert called["n"] == 1
    assert n.data["resp_headers"] == {"server": "nginx"}
    assert n.data["security"] == {"grade": "D"} and n.data["waf"] == "cloudflare"
    assert n.data.get("_hdr_capture_done") is True   # reached host → don't re-fetch on rerun
    assert "_capture_status" not in n.data           # the private marker never persists


def test_transient_capture_failure_stays_retryable(monkeypatch):
    # A total fetch failure (no _capture_status) must NOT set _hdr_capture_done, so a later
    # rerun retries instead of permanently suppressing this host's headers.
    from src.osint.active_funnel import stages

    async def fake_capture(node):
        return {}                                    # timeout/refused → reached nothing

    monkeypatch.setattr("src.osint.active_funnel.web_stages._capture_headers", fake_capture)
    f = Funnel("e")
    n = _ready_probed_node(f, "web.acme.com", title="Home")

    async def no_net(ip): return {}
    _run(run_fingerprint(f, fingerprint=_default_fingerprint, resolve_net=no_net))

    assert "resp_headers" not in n.data
    assert "_hdr_capture_done" not in n.data          # not marked → a rerun will try again


def test_probed_node_with_headers_skips_capture(monkeypatch):
    # If the batched httpx already captured headers, the fast path must NOT re-contact the host.
    from src.osint.active_funnel import stages
    called = {"n": 0}

    async def fake_capture(node):
        called["n"] += 1
        return {}

    monkeypatch.setattr("src.osint.active_funnel.web_stages._capture_headers", fake_capture)

    f = Funnel("e")
    n = _ready_probed_node(f, "web.acme.com", resp_headers={"server": "apache"})

    async def no_net(ip): return {}
    _run(run_fingerprint(f, fingerprint=_default_fingerprint, resolve_net=no_net))

    assert called["n"] == 0                                # already had headers → no extra fetch
    assert n.data["resp_headers"] == {"server": "apache"}


def test_probed_login_title_survives_header_capture(monkeypatch):
    # _fingerprint_from_probe sets login_panel=True from a 'portal' title; the real header fallback
    # (body has NO password field, URL has no /login) must NOT clobber that back to False.
    class _Resp:
        status_code = 200
        url = "https://web.acme.com/"
        text = "<html><body>nothing to see</body></html>"
        headers = _FakeHeaders({"server": "nginx"})
    _fake_client(_Resp(), monkeypatch)

    f = Funnel("e")
    n = _ready_probed_node(f, "web.acme.com", title="Employee Portal")   # no resp_headers yet

    async def no_net(ip): return {}
    _run(run_fingerprint(f, fingerprint=_default_fingerprint, resolve_net=no_net))

    assert n.data["login_panel"] is True                   # title-based guess preserved
    assert n.data["resp_headers"] == {"server": "nginx"}   # and the headers still got captured


def test_fallback_capture_feeds_governor_on_pushback(monkeypatch):
    # A 403/429 on the header-capture fallback GET must reach the governor (adaptive backoff),
    # exactly like the non-fast fingerprint branch — otherwise the fallback ignores WAF pushback.
    from src.osint.active_funnel import stages
    from src.osint.active_funnel.governor import StealthGovernor, get_profile
    gov = StealthGovernor(get_profile("polite"))
    notes = []
    monkeypatch.setattr(gov, "note_block", lambda host: notes.append(("block", host)))
    monkeypatch.setattr(gov, "note_ok", lambda: notes.append(("ok", None)))

    async def fake_capture(node):
        return {"_capture_status": 403, "resp_headers": {"server": "waf"}}

    monkeypatch.setattr("src.osint.active_funnel.web_stages._capture_headers", fake_capture)
    f = Funnel("e")
    n = _ready_probed_node(f, "web.acme.com", title="Home")

    async def no_net(ip): return {}
    _run(run_fingerprint(f, fingerprint=_default_fingerprint, resolve_net=no_net, governor=gov))

    assert ("block", "web.acme.com") in notes                # pushback fed the governor
    assert n.data.get("_hdr_capture_done") is True           # marked, so a rerun won't re-fetch


def test_enrich_cve_severity_keeps_prior_exploited_by():
    """A re-grade must not drop the CIRCL catalogue names a version-CVE run folded in."""
    from src.osint.active_funnel.stages import enrich_cve_severity
    f = Funnel("e")
    f.seed(["a.com"], [])
    a = f.nodes["a.com"]
    a.advance_to(Stage.FINGERPRINT)
    a.data["shodan"] = {"vulns": ["CVE-2021-1"], "cve_meta": {"CVE-2021-1": {
        "cvss": 7.0, "exploited": True, "exploited_by": ["cisa-kev", "shadowserver"]}}}

    def fake_grader(cid):
        return {"cvss": 9.8, "severity": "critical", "category": "rce", "kev": True}

    _run(enrich_cve_severity(f, grader=fake_grader))
    meta = a.data["shodan"]["cve_meta"]["CVE-2021-1"]
    assert meta["cvss"] == 9.8                              # the fresh grade wins
    assert meta["exploited"] is True
    assert meta["exploited_by"] == ["cisa-kev", "shadowserver"]   # prior names kept


def test_enrich_cve_severity_flags_shodan_cves_from_live_signals(monkeypatch):
    """A CVE Shodan reported (never seen by the version-CVE pass) gets the signal overlays."""
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import registry
    f, a = _cve_host(["CVE-2023-4966", "CVE-2014-0160"])
    a.data["shodan"]["cve_meta"] = {"CVE-2023-4966": {"cvss": 9.4, "exploited_by": ["enisa"]}}
    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: {
        "cvss": 9.4, "severity": "critical", "category": "rce", "kev": False, "epss": None})
    asked, skipped = [], []

    async def fake_signals(ids, **kw):
        asked.append(list(ids))
        skipped.append(list(kw.get("skip_epss") or []))
        return {"CVE-2023-4966": {"epss": 0.97, "trending": True, "exploited": True, "kev": True,
                                  "exploited_by": ["shadowserver", "cisa-kev"]}}
    monkeypatch.setattr(registry, "signals_for", fake_signals)

    events = _run(enrich_cve_severity(f, lazy=True))
    assert asked == [["CVE-2023-4966", "CVE-2014-0160"]]   # one call for the whole cohort
    assert skipped == [[]]                                 # mirror rows carry no EPSS yet
    meta = a.data["shodan"]["cve_meta"]
    hit = meta["CVE-2023-4966"]
    assert hit["exploited"] is True and hit["trending"] is True and hit["kev"] is True
    assert hit["epss"] == 0.97
    assert hit["exploited_by"] == ["cisa-kev", "enisa", "shadowserver"]   # unioned with prior
    miss = meta["CVE-2014-0160"]
    assert miss["exploited"] is None and "exploited_by" not in miss
    assert events[0]["exploited_by"] == ["cisa-kev", "shadowserver"]


def test_enrich_cve_severity_signal_failure_still_grades(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import registry
    f, a = _cve_host(["CVE-2023-4966"])
    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: {
        "cvss": 9.4, "severity": "critical", "category": None, "kev": False, "epss": None})

    async def boom(ids, **kw):
        raise RuntimeError("down")
    monkeypatch.setattr(registry, "signals_for", boom)
    _run(enrich_cve_severity(f, lazy=True))
    meta = a.data["shodan"]["cve_meta"]["CVE-2023-4966"]
    assert meta["cvss"] == 9.4 and meta["exploited"] is None


def test_enrich_cve_severity_offline_grader_skips_signals(monkeypatch):
    """An injected grader keeps the stage offline: no signal call."""
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint.cve_sources import registry
    f, a = _cve_host(["CVE-2023-4966"])

    async def boom(ids, **kw):
        raise AssertionError("must not be called")
    monkeypatch.setattr(registry, "signals_for", boom)
    _run(enrich_cve_severity(f, grader=lambda cid: {"cvss": 5.0}, lazy=True))
    assert a.data["shodan"]["cve_meta"]["CVE-2023-4966"]["cvss"] == 5.0


def test_enrich_cve_severity_skips_epss_the_mirror_already_has(monkeypatch):
    from src.osint.active_funnel.stages import enrich_cve_severity
    from src.osint import cve_db
    from src.osint.cve_sources import registry
    f, a = _cve_host(["CVE-2023-4966", "CVE-2014-0160"])
    monkeypatch.setattr(cve_db, "status", lambda *a, **k: {"built": True, "count": 100})
    monkeypatch.setattr(cve_db, "grade", lambda cid, *a, **k: {
        "cvss": 9.4, "severity": "critical", "category": None, "kev": False,
        "epss": 0.5 if cid == "CVE-2023-4966" else None})
    seen = {}

    async def fake_signals(ids, **kw):
        seen["skip"] = sorted(kw.get("skip_epss") or [])
        return {}
    monkeypatch.setattr(registry, "signals_for", fake_signals)
    _run(enrich_cve_severity(f, lazy=True))
    assert seen["skip"] == ["CVE-2023-4966"]
    assert a.data["shodan"]["cve_meta"]["CVE-2023-4966"]["epss"] == 0.5   # stored score kept
