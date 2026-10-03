"""Loud + passive scan/enrichment funnel stages.

The opt-in stages that run only on the selected survivors: run_deep (nuclei /
paths / ffuf), run_ports (port scan), and run_shodan (passive Shodan DB lookup
by IP — Shodan's own data, never a connection to the target). All tool I/O is
injected, so the runners are unit-testable offline.
"""
from __future__ import annotations

import asyncio
from typing import AsyncIterator, Iterable, Optional

from src.common.fanout import as_completed_bounded as _as_completed
from src.osint.active_funnel._stage_common import ShodanLookup, _guarded
from src.osint.active_funnel.governor import StealthGovernor
from src.osint.active_funnel.model import Funnel, Node, STAGE_ORDER, Stage
from src.osint.active_funnel.web_stages import _web_targets


# ── deep + ports (loud, opt-in — run only on the selected survivors) ───────────

async def run_deep(funnel: Funnel, *, nuclei=None, paths=None, fuzz=None,
                   governor: Optional[StealthGovernor] = None,
                   rerun: bool = False,
                   only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Nuclei (tag-selected) + curated common-paths + ffuf content-discovery on the promoted
    nodes. Loud; produces findings, never eliminates. Each tool self-rate-limits; the governor
    caps host fan-out. On re-run, re-scan every alive host already past DEEP, refreshing in place.
    `only` scopes the scan to an explicit host set — the incremental continuous-monitoring path
    re-attacks ONLY the hosts whose inventory content-hash changed since the last scan."""
    if nuclei is None:
        from src.osint.active import nuclei_scan as nuclei
    if paths is None:
        from src.osint.active import common_paths as paths
    if fuzz is None:
        from src.osint.active import ffuf_discover as fuzz
    if only is not None:
        only_set = {v for v in only}
        nodes = [n for n in funnel.alive_nodes() if n.value in only_set]
    else:
        nodes = funnel.reached(Stage.DEEP) if rerun else funnel.ready_for(Stage.DEEP)
    nodes = [n for n in nodes if not n.data.get("duplicate_of")]   # scan each app once

    async def one(node):
        techs = node.data.get("technologies")
        server = node.data.get("server") or ""
        targets = [url for (_s, _p, url) in _web_targets(node)]   # one scan per responding port
        async def do():
            results = []
            for target in targets:
                # Tech-targeted nuclei + curated paths + ffuf directory/file discovery, per port.
                results.append((await nuclei(target, technologies=techs, server=server),
                                await paths(target), await fuzz(target, technologies=techs)))
            return results
        return node, await _guarded(governor, node.value, do)

    async for node, results in _as_completed(one(n) for n in nodes):
        count = 0
        findings: list = []
        found_paths: list = []
        found_fuzz: list = []
        for nres, pres, fres in results:
            count += nres.get("count", 0)
            findings += (nres.get("findings") or [])
            found_paths += pres.get("found", [])
            found_fuzz += fres.get("found", [])
        node.data["nuclei"] = {"count": count, "findings": findings[:20]}
        node.data["paths"] = found_paths
        node.data["fuzz"] = found_fuzz                      # ffuf content-discovery hits
        if not rerun:
            node.advance_to(Stage.DEEP)
        yield {"node": node.value, "stage": Stage.DEEP.value, "passed": True, "reason": "",
               "nuclei_count": count, "paths_found": len(found_paths),
               "fuzz_found": len(found_fuzz)}


async def run_ports(funnel: Funnel, *, portscan=None,
                    governor: Optional[StealthGovernor] = None, rerun: bool = False,
                    tcp: bool = True, udp: bool = False) -> AsyncIterator[dict]:
    """Two-phase privileged nmap on the promoted nodes — the loud PORTS stage. Per host: a fast
    SYN (TCP) / -sU (UDP) discovery over the curated port lists, then `-sV -O` + NSE (`default or
    (safe and vuln)`) on ONLY the ports found open. `tcp`/`udp` are the operator's protocol switch.
    Runs privileged via the shared sudo cache; when no credential is held it yields a
    `sudo_required` event so the UI prompts, then the operator re-runs. Hosts are scanned one at a
    time in RANDOMIZED order (stealth). Loud; enrich-only. On re-run, refresh in place."""
    nodes = funnel.reached(Stage.PORTS) if rerun else funnel.ready_for(Stage.PORTS)
    nodes = [n for n in nodes if not n.data.get("duplicate_of")]   # scan each app once
    real = portscan is None
    if real:
        if not nodes:
            return
        from src.safeguards import sudo_session
        if sudo_session.get_password() is None:
            yield {"type": "sudo_required", "stage": Stage.PORTS.value,
                   "message": "The Ports stage runs privileged nmap (SYN / UDP / OS detection) — "
                              "enter your sudo password to continue."}
            return
        from src.osint.active_probe import nmap_deep_scan
        from src.osint import http_client

        def portscan(host, _prof=governor.profile if governor else None):  # noqa: E306
            # Fresh UA per host (rotation) + the live cached credential each call.
            return nmap_deep_scan(host, profile=_prof, tcp=tcp, udp=udp,
                                  sudo_password=sudo_session.get_password(),
                                  ua=http_client.random_user_agent())
        import random
        random.shuffle(nodes)                          # randomize host order — one host at a time below

    for node in nodes:
        res = await _guarded(governor, node.value, lambda node=node: portscan(node.value))
        if real and res.get("method") == "sudo_failed":
            from src.safeguards import sudo_session      # cache was cleared → re-prompt and stop
            sudo_session.clear()
            yield {"type": "sudo_required", "stage": Stage.PORTS.value,
                   "message": "sudo password rejected — re-enter to continue the Ports scan."}
            return
        node.data["open_ports"] = res.get("open_ports", [])
        if res.get("os"):
            node.data["os"] = res["os"]
        if res.get("host_scripts"):
            node.data["host_scripts"] = res["host_scripts"]
        if not rerun:
            node.advance_to(Stage.PORTS)
        yield {"node": node.value, "stage": Stage.PORTS.value, "passed": True, "reason": "",
               "open_ports": len(res.get("open_ports", [])), "os": node.data.get("os", "")}


# ── shodan enrichment (opt-in, PASSIVE — Shodan's DB by IP, never the target) ───

def _merge_shodan(node: Node, res: dict, *, source: str) -> None:
    """Fold one lookup's result into node.data['shodan'], unioning the list fields (ports/
    vulns/cpes/tags/hostnames) and overlaying the depth fields (services/http/tls/cvss/…).
    A tier error is only recorded while no data has accumulated, so a later tier's data wins
    over an earlier tier's transient failure."""
    if not isinstance(res, dict):
        return
    blob = node.data.setdefault("shodan", {})
    if res.get("error"):
        if not (blob.get("ports") or blob.get("vulns") or blob.get("tags")):
            blob["error"] = res["error"]
        return
    if res.get("ports"):
        blob["ports"] = sorted(set(blob.get("ports", [])) | set(res["ports"]))
    for k in ("vulns", "cpes", "hostnames", "tags"):
        if res.get(k):
            blob[k] = sorted(set(blob.get(k, [])) | set(res[k]))
    for k in ("ip", "org", "isp", "os", "services", "http", "tls"):
        if res.get(k):
            blob[k] = res[k]
    # cvss is a {cve_id: score} map — MERGE it, don't wholesale-replace, so a score seeded by
    # version→CVE correlation (for a CVE this tier doesn't itself carry) survives a later keyed
    # Shodan re-run. Shodan still wins on any CVE it does score.
    if res.get("cvss"):
        blob.setdefault("cvss", {}).update(res["cvss"])
    blob.pop("error", None)                         # got data → clear any earlier tier error
    srcs = set(blob.get("sources") or [])
    srcs.add(source)
    blob["sources"] = sorted(srcs)


async def run_shodan(funnel: Funnel, *,
                     internetdb: Optional[ShodanLookup] = None,
                     lookup: Optional[ShodanLookup] = None,
                     keyed: bool = True, gap: float = 1.1,
                     concurrency: int = 20,
                     only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Two-tier Shodan enrichment for the current-phase cohort. PASSIVE (queries Shodan by
    IP, never the target) so it adds no footprint and runs outside the stealth governor.

    Tier 1 — InternetDB: the FREE, keyless companion API (open ports / CVEs / CPEs / tags),
    ~10k req/s, so the whole cohort is enriched concurrently at no credit or rate cost.
    Tier 2 — the keyed /shodan/host lookup (real-time depth: services + versions, HTTP
    components, TLS/JARM, per-CVE CVSS), run ONLY when a key is configured (`keyed`), paced
    ~1 req/s (Shodan's limit) — credit-free but rate-limited.

    Scope = the funnel's CURRENT PHASE: the alive hosts at the furthest stage any alive node
    has reached (so at Fingerprint with 268 hosts it hits those 268, not the seed). Keyed by
    IP and de-duplicated so shared IPs cost one lookup each. Enrich-only — never advances or
    eliminates; nodes without a resolved IP are skipped."""
    if internetdb is None:
        from src.osint.passive import internetdb_host as internetdb
    if lookup is None:
        from src.osint.passive import shodan_host as lookup
    alive = funnel.alive_nodes()
    if not alive:
        return
    if only is not None:                                     # scope to the hand-picked hosts
        only_set = {v for v in only}
        nodes = [n for n in alive if n.value in only_set and n.data.get("ip")]
    else:
        front = max(STAGE_ORDER.index(n.stage) for n in alive)   # the funnel front = current phase
        nodes = [n for n in alive
                 if STAGE_ORDER.index(n.stage) == front and n.data.get("ip")]
    if not nodes:
        return
    by_ip: dict[str, list[Node]] = {}                        # unique IP → the nodes sharing it
    for n in nodes:
        by_ip.setdefault(n.data["ip"], []).append(n)

    def _counts(ip):
        b = by_ip[ip][0].data.get("shodan", {})
        return {"ports": len(b.get("ports", [])), "vulns": len(b.get("vulns", [])),
                "tags": len(b.get("tags", []))}

    # Tier 1 — InternetDB breadth (free, keyless, bounded-concurrent).
    sem = asyncio.Semaphore(max(1, concurrency))

    async def _idb(ip):
        async with sem:
            try:
                return ip, await internetdb(ip)
            except Exception as exc:
                return ip, {"error": str(exc)[:120]}

    async for ip, res in _as_completed(_idb(ip) for ip in by_ip):
        for node in by_ip[ip]:
            _merge_shodan(node, res, source="internetdb")
        yield {"node": by_ip[ip][0].value, "stage": "shodan", "tier": "internetdb", **_counts(ip)}

    # Tier 2 — keyed depth (real-time), paced to Shodan's ~1 req/s. Skipped without a key.
    if keyed:
        first = True
        for ip in by_ip:
            if not first and gap > 0:
                await asyncio.sleep(gap)
            first = False
            try:
                res = await lookup(ip)
            except Exception as exc:
                res = {"error": str(exc)[:120]}
            for node in by_ip[ip]:
                _merge_shodan(node, res, source="shodan")
            yield {"node": by_ip[ip][0].value, "stage": "shodan", "tier": "shodan", **_counts(ip)}


