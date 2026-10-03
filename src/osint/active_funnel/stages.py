"""Stage runners — execute one funnel stage over its ready nodes, behind the stealth
governor, and apply the pass/eliminate verdict.

Only the QUIET stages live here (resolve, liveness, visual); the loud stages (deep,
ports) arrive in a later slice with the footprint-estimate/confirm gate. Every runner is
an async generator that mutates the funnel in place and yields one event per node, so the
API can stream progress to the dashboard as the surface narrows. All I/O
(resolve/fetch/screenshot) is injected, so the runners are unit-testable offline.
"""
from __future__ import annotations

import asyncio
import logging
from typing import AsyncIterator, Awaitable, Callable, Iterable, Optional

# The bounded fan-out primitives (`_as_completed` / `_FANOUT_LIMIT`) live in src.common.fanout
# now — one shared source reused by both these stage runners and the L3 autopilot batch executor,
# so neither imports the other's internals. Imported at module top as their historical names
# (_FANOUT_LIMIT is re-exported: test_common_fanout asserts stages._FANOUT_LIMIT == fanout value).
from src.common.fanout import FANOUT_LIMIT as _FANOUT_LIMIT, as_completed_bounded as _as_completed  # noqa: F401
from src.osint.active_funnel.governor import STEALTHY_PROFILES, StealthGovernor
from src.osint.active_funnel.model import (
    Funnel, Node, NodeType, STAGE_ORDER, Stage, liveness_verdict, resolve_verdict, select_verdict,
)

# The two post-scan CVE-enrichment stages live in a sibling module (they do no
# probing); re-exported here so active_funnel.stages stays their import surface.
from src.osint.active_funnel.cve_enrich import (  # noqa: F401
    _cpe_pv,
    _severity_bucket,
    _version_pairs,
    enrich_cve_severity,
    enrich_version_cves,
)
# Shared stage-runner helpers, injected-callable aliases and chunk constants —
# the stealth/cohort/pacing primitives every runner builds on (also imported by
# the split-out stage modules).
from src.osint.active_funnel._stage_common import (
    _LIVENESS_CHUNK,
    _REPROBE_TIMEOUT,
    _guarded,
    _probe_pacing,
    _retry_after_seconds,
    _targeted_cohort,
    Fetch,
    Resolve,
    ShodanLookup,
)
# Visual + fingerprint stages live in a sibling module (the HTTP-probing enrich
# stages); _default_port/_web_targets are used here by liveness/deep, the rest
# are re-exported so active_funnel.stages stays their import surface.
from src.osint.active_funnel.web_stages import _default_port, _web_targets
from src.osint.active_funnel.web_stages import (  # noqa: F401
    _capture_headers,
    _default_fingerprint,
    _enrich_netinfo,
    _fingerprint_from_probe,
    run_fingerprint,
    run_visual,
)

log = logging.getLogger(__name__)


# ── resolve ───────────────────────────────────────────────────────────────────

async def run_resolve(funnel: Funnel, *, resolve: Optional[Resolve] = None,
                      reverse: Optional[Resolve] = None,
                      resolve_cname: Optional[Resolve] = None,
                      governor: Optional[StealthGovernor] = None,
                      rerun: bool = False,
                      only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Resolve every host ready for the RESOLVE stage in both directions: a hostname is
    forward-resolved to an IP, and an IP is reverse-resolved (PTR) to a hostname. An IP
    always passes (it resolves to itself); the PTR name, when one exists, is attached as
    `data['ptr']` enrichment. A hostname's CNAME target is also captured as `data['cname']`
    (the input the dangling-CNAME takeover sweep reads). Hosts that don't resolve forward are
    eliminated. On re-run, refresh in place for hosts already past RESOLVE without advancing or
    eliminating any of them. `only` scopes the run to a hand-picked subset (the per-host action)."""
    from src.osint.subdomain_cat import _default_resolve, _default_reverse
    from src.osint import takeover
    resolve = resolve or _default_resolve
    reverse = reverse or _default_reverse
    # CNAME capture fires on the REAL path (no injected resolver) or whenever a resolve_cname
    # is explicitly injected (tests) — so a test that stubs only `resolve` stays fully offline
    # (mirrors the `fingerprint is _default_fingerprint` real-path idiom used elsewhere here).
    run_cname = resolve_cname is not None or resolve is _default_resolve
    resolve_cname = resolve_cname or takeover._default_resolve_cname
    if only is not None:
        nodes = _targeted_cohort(funnel, Stage.RESOLVE, only)
    else:
        nodes = funnel.reached(Stage.RESOLVE) if rerun else funnel.ready_for(Stage.RESOLVE)

    async def one(node):
        if node.ntype == NodeType.IP:
            node.data["ip"] = node.value
            ptr = await _guarded(governor, node.value, lambda: reverse(node.value))
            if ptr:
                node.data["ptr"] = ptr                   # PTR hostname, when one exists
            return node, [node.value]
        ip = await _guarded(governor, node.value, lambda: resolve(node.value))
        if run_cname:
            cname = await _guarded(governor, node.value, lambda: resolve_cname(node.value))
            if cname:
                node.data["cname"] = cname               # dangling-CNAME takeover input
            else:
                # Clear a stale CNAME on re-resolve: a host whose dangling CNAME was removed
                # between rescans must lose it here. Also drop any prior takeover finding — it
                # was predicated on that CNAME, and a now-CNAME-less host never enters the
                # run_takeover cohort (which selects on `cname`), so this is the ONLY place a
                # fixed takeover can reconcile to a withdrawal in the continuous-monitoring loop.
                node.data.pop("cname", None)
                node.data.pop("takeover", None)
        return node, [ip] if ip else []

    async for node, ips in _as_completed(one(n) for n in nodes):
        passed, reason = resolve_verdict(ips)
        if passed:
            node.data["ip"] = ips[0]
            node.advance_to(Stage.RESOLVE)               # monotonic — no-op if already past
        elif STAGE_ORDER.index(node.stage) < STAGE_ORDER.index(Stage.RESOLVE):  # only drop a host not yet past this stage
            node.eliminate(Stage.RESOLVE, reason)
        yield {"node": node.value, "stage": Stage.RESOLVE.value,
               "passed": passed, "reason": reason, "ip": node.data.get("ip"),
               "ptr": node.data.get("ptr"), "cname": node.data.get("cname")}


# ── takeover (dangling-CNAME subdomain takeover sweep) ──────────────────────────

TakeoverCheck = Callable[[str, Optional[str]], Awaitable[object]]


async def run_takeover(funnel: Funnel, *, check_fn: Optional[TakeoverCheck] = None,
                       governor: Optional[StealthGovernor] = None,
                       rerun: bool = False,
                       only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Dangling-CNAME subdomain-takeover sweep. For each alive node that carries a CNAME
    (captured at RESOLVE), reuse Hannibal's existing takeover classifier to decide whether the
    CNAME points at an unclaimed third-party service. Writes `node.data['takeover'] =
    {service, confidence, detail, cname}` for a confirmed/potential verdict and CLEARS a stale
    takeover blob when the host now looks safe (so a fixed takeover reconciles to a withdrawal).

    Enrich-only: never advances or eliminates — a takeover is a FINDING, not a stage gate.
    `check_fn(host, cname)` is injected in tests (no network); the default runs
    ``takeover.check`` with a governor-paced HTTPS fetch, feeding back the CNAME already
    resolved at RESOLVE so no second DNS query is issued. `only` scopes to a hand-picked subset.
    `rerun` is accepted for signature parity with the other stage runners but is intentionally
    unused: takeover is enrich-only and re-sweeps the full alive-with-CNAME cohort on every run,
    so there is no ready-vs-reached distinction to switch on (a fixed takeover reconciles via the
    CNAME clear in run_resolve, not by re-scoping this cohort)."""
    from src.osint import takeover
    if only is not None:
        only_set = {v for v in only}
        nodes = [n for n in funnel.alive_nodes() if n.value in only_set]
    else:
        nodes = [n for n in funnel.alive_nodes() if n.data.get("cname")]

    async def _default_check(host: str, cname: Optional[str]):
        async def _fetch(url):
            return await _guarded(governor, host, lambda: takeover._default_fetch(url))

        async def _resolve(_h):
            return cname                                  # reuse the RESOLVE-captured CNAME
        return await takeover.check(host, resolve_cname=_resolve, fetch=_fetch)

    async def one(node):
        cname = node.data.get("cname")
        if check_fn is not None:
            return node, await check_fn(node.value, cname)
        if not cname:
            return node, None
        return node, await _default_check(node.value, cname)

    async for node, v in _as_completed(one(n) for n in nodes):
        if v is None:
            continue
        if isinstance(v, dict):
            service, confidence = v.get("service"), v.get("confidence")
            detail, vcname = v.get("detail", ""), v.get("cname")
        else:                                             # a takeover.Verdict
            service, confidence = getattr(v, "service", None), getattr(v, "confidence", None)
            detail, vcname = getattr(v, "detail", ""), getattr(v, "cname", None)
        vcname = vcname or node.data.get("cname")
        if confidence in ("confirmed", "potential"):
            node.data["takeover"] = {"service": service, "confidence": confidence,
                                     "detail": detail, "cname": vcname}
        else:
            node.data.pop("takeover", None)               # claimed/fixed → drop stale takeover
        yield {"node": node.value, "stage": "takeover", "passed": True, "reason": "",
               "service": service, "confidence": confidence, "cname": vcname}


# ── liveness ──────────────────────────────────────────────────────────────────

async def _stealth_fetch(url: str) -> tuple[Optional[int], dict]:
    """Browser-JA3 (curl_cffi) fetch — the liveness escalation for hosts the batched Go probe
    couldn't reach. That probe presents Go's TLS ClientHello, so a JA3/JA4-fingerprinting WAF
    RSTs it however browser-like the headers are (a real, common false-negative). Re-probe the
    non-responder with a real Chrome fingerprint before calling it dead, through the same
    egress as the rest of the run. `force_impersonate` no-ops to a plain client when curl_cffi
    isn't installed, so this never regresses the no-dep path."""
    from src.osint import http_client, egress
    host = url.split("//", 1)[-1].split("/")[0].split(":")[0]
    async with http_client.async_client(follow_redirects=True, force_impersonate=True,
                                         proxy=egress.for_host(host)) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}


def _default_prefilter(profile) -> tuple[Callable, str]:
    """Pick the liveness pre-filter for the active stealth profile, returning (prefilter, label).

    Stealthy profiles (paranoid/sneaky/polite) dead-skip PASSIVELY via Shodan InternetDB — zero
    packets to the target, so no nmap fan-out to trip an IDS/GreyNoise port-scan signature. Loud
    profiles (normal/aggressive, and the no-governor default) keep the fast active nmap scan. Both
    return a set of IPs-to-keep and are fail-open, so the pre-filter can't cause a false-negative."""
    if getattr(profile, "name", "") in STEALTHY_PROFILES:
        from src.osint.active_probe import internetdb_web_alive
        return internetdb_web_alive, "InternetDB"
    from src.osint.active_probe import nmap_web_alive
    return (lambda ips: nmap_web_alive(ips, profile=profile)), "nmap"


async def run_liveness(funnel: Funnel, *, fetch: Optional[Fetch] = None,
                       probe: Optional[Callable] = None,
                       prefilter: Optional[Callable] = None,
                       governor: Optional[StealthGovernor] = None,
                       rerun: bool = False,
                       only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Determine liveness for every node ready for LIVENESS via the batched httpx probe
    (status/title/server/tech/TLS/CDN/favicon/JARM in one pass), run in CHUNKS so results
    STREAM to the dashboard and no single timeout can dump the whole cohort to the slow
    path — a chunk that doesn't complete falls back to per-host GETs for just that chunk.
    A host the (completed) probe didn't return is NOT assumed dead — the Go probe's non-browser
    TLS may have been RST'd by a JA3/JA4 WAF — so it's re-probed per host with a browser-JA3
    (curl_cffi) fetch before any elimination. Any response = alive; no web service after that
    escalation = eliminated. On re-run, refresh in place without advancing or eliminating.
    `only` scopes the run to a hand-picked subset (the per-host toolbar action)."""
    from src.osint.active_funnel.probe import probe_hosts, probe_hosts_result, httpx_available
    from src.osint.http_client import tls_impersonation_active
    fetch = fetch or _stealth_fetch
    probe = probe or probe_hosts
    # The Go httpx-toolkit batch presents Go's TLS ClientHello, not a browser's — a JA3/JA4
    # WAF blocks it however browser-like the headers are. When high-stealth impersonation is
    # on, skip the batch and probe per-host through `fetch` (async_client → curl_cffi), so the
    # funnel's FIRST contact — the one most likely to trip a challenge — carries browser JA3.
    # Cost: no JARM/favicon/tech from the batch this pass; Fingerprint re-fetches (also JA3).
    stealth_tls = probe is probe_hosts and tls_impersonation_active()
    # First run: the freshly-ready hosts. Re-run (Option A): re-probe EVERY host that passed the
    # previous stage — including the ones liveness previously eliminated (reinstated inside
    # rerun_cohort), so the improved probe (browser-TLS) can rescue false-negatives. Hosts that
    # already advanced past liveness are re-probed too but never dropped on a re-run (verdict below).
    if only is not None:
        nodes = _targeted_cohort(funnel, Stage.LIVENESS, only)
    else:
        nodes = funnel.rerun_cohort(Stage.LIVENESS) if rerun else funnel.ready_for(Stage.LIVENESS)
    _liveness_idx = STAGE_ORDER.index(Stage.LIVENESS)   # a host is droppable only if it hasn't passed this stage yet

    # ── nmap pre-filter (discover-style) — skip the HTTP layer for TCP-dead hosts ──────────
    # A fast connect scan on the web ports says which IPs have anything listening; httpx only
    # needs to touch those. The genuinely-dead cohort (no open port) is eliminated here without
    # the slow per-host HTTP timeout that made big re-runs crawl. Fail-open by design: the
    # scanner returns None on any error / zero-open, so the pre-filter can never drop a host it
    # couldn't confirm dead. Real path only (injected probes skip it unless a prefilter is given).
    prefilter_label = "nmap"
    if prefilter is None and probe is probe_hosts and not stealth_tls:
        prefilter, prefilter_label = _default_prefilter(governor.profile if governor else None)
    if prefilter is not None and nodes:
        # Passive InternetDB has no record for scanner-blocking / new hosts, so its dead-skip is
        # "Shodan positively knows this host and it has no web port" — hence a distinct reason.
        drop_reason = ("no web port in Shodan data" if prefilter_label == "InternetDB"
                       else "no open web port")
        ips = [n.data.get("ip") for n in nodes if n.data.get("ip")]
        open_ips = await prefilter(ips) if ips else None
        if open_ips is not None:
            survivors, dropped = [], 0
            for n in nodes:
                ip = n.data.get("ip")
                if ip and ip not in open_ips:
                    if STAGE_ORDER.index(n.stage) < _liveness_idx:   # Option A: never drop a progressed host
                        n.eliminate(Stage.LIVENESS, drop_reason)
                        dropped += 1
                        yield {"node": n.value, "stage": Stage.LIVENESS.value, "passed": False,
                               "reason": drop_reason, "status": None,
                               "scheme": n.data.get("scheme")}
                else:
                    survivors.append(n)
            if dropped:
                if prefilter_label == "InternetDB":
                    msg = (f"InternetDB pre-filter — {dropped} host(s) with no web port in Shodan's "
                           "passive data skipped (zero packets sent; hosts with no InternetDB "
                           "record were still probed).")
                else:
                    msg = (f"nmap pre-filter — {dropped} host(s) with no open web port skipped "
                           "(TCP-unreachable; httpx couldn't have connected either).")
                yield {"type": "info", "message": msg}
            nodes = survivors

    warned = False
    absent_noted = False

    for start in range(0, len(nodes), _LIVENESS_CHUNK):
        chunk = nodes[start:start + _LIVENESS_CHUNK]
        # Batched pass over just this chunk. The REAL probe is paced by the stealth profile
        # (rate/concurrency + a scaled timeout) and reports whether it completed; injected
        # fakes (tests) keep the one-arg signature and are never trusted (ran=False).
        urls = [f"{n.data.get('scheme', 'https')}://{n.value}" for n in chunk]
        reason = ""
        if stealth_tls:
            # Forced per-host: leave probed empty so every host takes the curl_cffi `fetch`
            # path below. ran stays False so a missing host means "unknown", not "dead".
            probed, ran = {}, False
        elif probe is probe_hosts:
            # Feed BARE hosts + a scheme-pinned wide `-ports` set so httpx enumerates the web-port
            # range (an app on :8080 isn't "dead") and records EVERY responding port per host.
            # The set narrows to 80/443 on the stealthy profiles. ops_per_host scales with the port
            # count (each scheme:port is ~1 request, ×`-retries 1`) so the timeout budget tracks the
            # real request volume — a 10-port wide chunk is ~5× a 2-port narrow one.
            from src.osint.active_funnel.probe import liveness_ports
            prof = governor.profile if governor else None
            ports_val = liveness_ports(prof)
            n_ports = ports_val.count(",") + 1
            hosts = [n.value for n in chunk]
            flags, timeout = _probe_pacing(governor, len(hosts), ops_per_host=max(4.0, n_ports * 1.5))
            flags = flags + ["-ports", ports_val]
            probed, ran, reason = await probe_hosts_result(hosts, extra_flags=flags, timeout=timeout)
        else:
            probed, ran = await probe(urls), False

        # One-time note on the active probe mode; distinct message per reason.
        if probe is probe_hosts and not ran and not warned:
            warned = True
            if stealth_tls:
                yield {"type": "info", "message":
                       "High-stealth TLS impersonation on — probing hosts one-by-one through "
                       "curl_cffi (browser JA3/JA4). Slower, but the batched Go probe can't "
                       "present a browser TLS fingerprint."}
            elif not httpx_available():
                yield {"type": "warning", "message":
                       "httpx-toolkit not installed — probing hosts one-by-one (slow, up to "
                       "20s each). Install httpx-toolkit for a fast, stealth-paced pass."}
            else:
                if reason == "timeout":
                    what = "timed out"
                elif reason.startswith("error"):
                    what = f"errored ({reason[7:][:80]})"
                else:
                    what = "didn't complete"
                yield {"type": "warning", "message":
                       f"Fast probe {what} on a batch — verifying those hosts individually "
                       "(slower). See the server log for the specific cause."}

        # A CLEAN batch still omits any host httpx couldn't get an HTTP response from over
        # https with Go's TLS — which is NOT proof of death (http-only, a JA3/WAF that drops
        # Go's ClientHello, a slow host, or a mis-keyed value all look identical to "omitted").
        # Re-verify those per host below; note it once so a slower pass is explained.
        if probe is probe_hosts and ran and not absent_noted:
            missing = sum(1 for n in chunk if n.value not in probed)
            if missing:
                absent_noted = True
                yield {"type": "info", "message":
                       f"{missing} host(s) not returned by the fast probe — verifying "
                       "individually (may be http-only or WAF-blocked, not necessarily down)."}

        async def one(node, probed=probed, ran=ran):
            rec = probed.get(node.value)
            if rec:                                   # batched probe already contacted it
                return node, dict(rec), rec.get("http_status"), None
            # Absent from the batch → verify per host (https then http, browser-capable fetch)
            # before eliminating. httpx omitting a host doesn't prove it's dead. Bounded by
            # _REPROBE_TIMEOUT so a firewalled cohort can't crawl (the perf reason the old code
            # trusted the omission — at the cost of silently dropping live hosts).
            async def do():
                for scheme in ("https", "http"):
                    try:
                        status, headers = await fetch(f"{scheme}://{node.value}/")
                    except Exception:
                        continue
                    return scheme, status, headers
                return None, None, {}
            try:
                scheme, status, headers = await asyncio.wait_for(
                    _guarded(governor, node.value, do), timeout=_REPROBE_TIMEOUT)
            except asyncio.TimeoutError:
                scheme, status, headers = None, None, {}
            data = {"http_status": status, "scheme": scheme,
                    "title": (headers or {}).get("title", ""),
                    "server": (headers or {}).get("server") or (headers or {}).get("x-powered-by")}
            if scheme and status is not None:          # a single default-port web surface
                port = _default_port(scheme)
                data["port"] = port
                data["ports"] = [{"port": port, "scheme": scheme, "http_status": status,
                                  "title": data["title"], "server": data["server"]}]
            return node, data, status, headers

        async for node, data, status, headers in _as_completed(one(n) for n in chunk):
            if governor is not None:
                if status in (403, 429):
                    governor.note_block(node.value, _retry_after_seconds(headers))   # back off
                elif status is not None:
                    governor.note_ok()               # clean response → let pacing recover
            passed, reason = liveness_verdict(status)
            if passed:
                node.data.update({k: v for k, v in data.items() if v not in (None, "", [], {})})
                node.apply_overrides()               # operator's manual edits win over the probe
                node.advance_to(Stage.LIVENESS)      # promotes a ready/reinstated host; no-op if already past
            elif STAGE_ORDER.index(node.stage) < _liveness_idx:
                # Fail. Only eliminate a host that hasn't already passed liveness (a fresh/seed host
                # or a reinstated dead one). A re-run NEVER drops a host that already advanced past
                # liveness (Option A) — a transient blip can't delete something with downstream work.
                node.eliminate(Stage.LIVENESS, reason)
            yield {"node": node.value, "stage": Stage.LIVENESS.value, "passed": passed,
                   "reason": reason, "status": status, "scheme": node.data.get("scheme")}


# ── select (pure judgment gate — no network) ──────────────────────────────────

async def run_select(funnel: Funnel, *, rerun: bool = False,
                     only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Advance ONLY the nodes the operator hand-picked; the rest are eliminated. No target
    contact — pure judgment gate. On re-run, promote any newly-picked host already at
    SELECT without eliminating the rest (keeps progress). `only` scopes the run to a
    hand-picked subset (the per-host toolbar action)."""
    _select_idx = STAGE_ORDER.index(Stage.SELECT)
    if only is not None:
        nodes = _targeted_cohort(funnel, Stage.SELECT, only)
    else:
        nodes = funnel.reached(Stage.SELECT) if rerun else funnel.ready_for(Stage.SELECT)
    for node in nodes:
        passed, reason = select_verdict(node.selected)
        if passed:
            node.advance_to(Stage.SELECT)
        elif STAGE_ORDER.index(node.stage) < _select_idx:  # only drop a host not yet past this stage
            node.eliminate(Stage.SELECT, reason)
        yield {"node": node.value, "stage": Stage.SELECT.value,
               "passed": passed, "reason": reason, "score": node.data.get("score")}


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


