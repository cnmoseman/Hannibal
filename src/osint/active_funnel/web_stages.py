"""Visual (screenshot) and fingerprint (+ EASM score) funnel stages.

The HTTP-probing enrichment stages: run_visual captures a screenshot over each
responding web port, and run_fingerprint grabs headers/TLS/JARM/tech + netinfo
and computes the EASM score. Includes the shared web-target / host:port helpers
(_default_port, _web_targets) that the liveness and deep stages also use. All
I/O (capture / fingerprint / net-resolve) is injected, so the runners are
unit-testable offline.
"""
from __future__ import annotations

import asyncio
from typing import AsyncIterator, Iterable, Optional

from src.common.fanout import FANOUT_LIMIT as _FANOUT_LIMIT, as_completed_bounded as _as_completed
from src.osint.active_funnel._stage_common import (
    _LIVENESS_CHUNK,
    _VISUAL_CHUNK,
    _guarded,
    _probe_pacing,
    _targeted_cohort,
    Capture,
    Fingerprint,
    NetResolve,
)
from src.osint.active_funnel.cluster import apply_clusters
from src.osint.active_funnel.governor import StealthGovernor
from src.osint.active_funnel.model import Funnel, Node, Stage
from src.osint.active_funnel.scoring import score_node
from src.webscan import fingerprint as fingerprint_id


# ── visual (screenshot) ───────────────────────────────────────────────────────

def _default_port(scheme: str) -> int:
    return 443 if (scheme or "https") == "https" else 80


def _hostport_key(host: str, scheme: str, port) -> str:
    """Stable host:port key for matching a probe/screenshot result back to a port record."""
    return f"{host}:{int(port) if port else _default_port(scheme)}"


def _hostport_of_url(url: str) -> str:
    """host:port from a URL, filling the scheme-default port when none is present."""
    u = (url or "").strip().lower()
    scheme = "https"
    if u.startswith("http"):
        scheme = u.split(":", 1)[0]
        u = u.split("//", 1)[-1]
    hp = u.split("/")[0].split("?")[0]
    if ":" in hp:
        host, _, port = hp.rpartition(":")
        try:
            return f"{host}:{int(port)}"
        except ValueError:
            pass
    return f"{hp}:{_default_port(scheme)}"


def _web_targets(node) -> list[tuple[str, int, str]]:
    """(scheme, port, url) for every responding web port on `node` — the URLs the enrich/loud
    stages should hit (host-node + port-children model). The port is omitted from the URL when
    it's the scheme default, so a single-default-port host behaves exactly as before. Falls back
    to the node's primary scheme when no port list was captured (injected-probe tests)."""
    host = node.value
    ports = node.data.get("ports") or []
    if not ports:
        scheme = node.data.get("scheme") or "https"
        port = node.data.get("port") or _default_port(scheme)
        return [(scheme, port, f"{scheme}://{host}")]
    out: list[tuple[str, int, str]] = []
    for p in ports:
        scheme = p.get("scheme") or "https"
        port = p.get("port") or _default_port(scheme)
        default = port == _default_port(scheme)
        out.append((scheme, port, f"{scheme}://{host}" if default else f"{scheme}://{host}:{port}"))
    return out


def _merge_port_enrichment(node, eports: list[dict]) -> None:
    """Fold a fresh enrichment pass's per-port summaries into node.data['ports'] by (scheme,port),
    preserving any screenshot already captured at Visual. New ports (rare) are appended."""
    existing = {(p.get("scheme"), p.get("port")): p for p in (node.data.get("ports") or [])}
    for ep in eports:
        cur = existing.get((ep.get("scheme"), ep.get("port")))
        if cur is None:
            node.data.setdefault("ports", []).append(ep)
        else:
            shot = cur.get("screenshot")
            cur.update({k: v for k, v in ep.items() if v not in (None, "", [], {})})
            if shot:
                cur["screenshot"] = shot


async def run_visual(funnel: Funnel, engagement_id: str, *,
                     capture: Optional[Capture] = None,
                     rerun: bool = False,
                     only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Screenshot every alive web node ready for VISUAL, keeping gowitness's page metadata
    (browser-detected technologies) as enrichment. Enrich-only — screenshots never
    eliminate; the operator drops parked/uninteresting pages by hand afterward. On re-run,
    re-screenshot every alive host already past VISUAL, refreshing shots/tech in place.
    `only` scopes the run to a hand-picked subset (the per-host toolbar action)."""
    if capture is None:
        # capture_web_intel keeps technologies/title/server from the SAME gowitness run
        # (capture_screenshots discarded them). Returns {"results": [...]}.
        from src.osint.screenshots import capture_web_intel as _cap
        from src.osint.active_funnel.governor import get_profile, visual_threads
        threads = visual_threads(get_profile(funnel.stealth_profile))   # stealth dial → gowitness concurrency
        async def capture(eng, urls):  # noqa: E306 - thin default adapter
            # Screenshot EVERY alive host, not a slice — capture_web_intel's default cap
            # would silently truncate the cohort. gowitness --threads (from the profile)
            # bounds concurrency/memory, so only wall-time grows with the count.
            return await _cap(eng, urls, cap=len(urls), threads=threads)
    if only is not None:
        nodes = _targeted_cohort(funnel, Stage.VISUAL, only)
    else:
        nodes = funnel.reached(Stage.VISUAL) if rerun else funnel.ready_for(Stage.VISUAL)
    # Chunk the gowitness invocation so a huge cohort can't hinge on one long-running process
    # and results stream per chunk. Each host is one headless Chrome; --threads bounds
    # concurrency, chunking bounds the batch size + the blast radius of a single failed run.
    err_warned = False
    for start in range(0, len(nodes), _VISUAL_CHUNK):
        chunk = nodes[start:start + _VISUAL_CHUNK]
        # One screenshot per responding web port across the chunk (host-node + port-children).
        urls = [url for n in chunk for (_s, _p, url) in _web_targets(n)]
        result = await capture(engagement_id, urls) if urls else {}
        # gowitness absent → capture_web_intel returns installed=False. Advancing every node with
        # zero screenshots and a clean passed=True is a SILENT failure indistinguishable from
        # "these hosts have no web surface". Mirror the per-host fuzz path (which reports
        # `installed`): surface it as an explicit signal and DON'T advance — the hosts stay ready
        # for VISUAL so a real run picks them up once gowitness is installed.
        if urls and result.get("installed") is False:
            yield {"type": "warning", "stage": Stage.VISUAL.value, "installed": False,
                   "message": "gowitness is not installed — screenshots skipped. Install "
                              "gowitness to capture visual recon of these hosts."}
            return
        # gowitness ran but produced nothing (no Chrome / unreachable hosts): still enrich-only,
        # but surface the reason ONCE so zero shots isn't mistaken for "no web hosts".
        if urls and result.get("error") and not err_warned:
            err_warned = True
            yield {"type": "warning", "stage": Stage.VISUAL.value,
                   "message": f"gowitness captured no screenshots: {result['error']}"}
        # Accept both shapes: capture_web_intel's rich "results" and the plain "shots".
        rows = result.get("results") or result.get("shots") or []
        by_key = {_hostport_of_url(r.get("url", "")): r for r in rows}
        for node in chunk:
            plist = node.data.get("ports") or []
            primary_shot = None
            for p in plist:
                row = by_key.get(_hostport_key(node.value, p.get("scheme", "https"), p.get("port"))) or {}
                shot = row.get("file")
                if shot:
                    p["screenshot"] = shot
                    if primary_shot is None:
                        primary_shot = shot
                techs = row.get("technologies")
                if techs:
                    p["technologies"] = [t for t in techs if t]
            if not plist:                       # injected-probe path (no port list) — host-keyed
                row = next((r for k, r in by_key.items() if k.rsplit(":", 1)[0] == node.value), {})
                primary_shot = row.get("file")
                techs = row.get("technologies")
                if techs:
                    node.data["technologies"] = [t for t in techs if t]
            if primary_shot:                    # node-level primary shot/tech (backward compat)
                node.data["screenshot"] = primary_shot
            first_tech = next((p.get("technologies") for p in plist if p.get("technologies")), None)
            if first_tech and not node.data.get("technologies"):
                node.data["technologies"] = first_tech
            node.apply_overrides()              # operator's manual tech/title edits win over gowitness
            node.advance_to(Stage.VISUAL)       # enrich-only: everyone advances (monotonic — no-op if already past)
            yield {"node": node.value, "stage": Stage.VISUAL.value, "passed": True,
                   "reason": "", "screenshot": node.data.get("screenshot")}


# ── fingerprint (+ EASM score) ────────────────────────────────────────────────

async def _default_fingerprint(node: Node) -> dict:
    """One GET + TLS handshake → headers/title/login/waf/tls/security signals, plus a deep
    httpx tech-detect pass unioned with the gowitness technologies from Visual. Best-effort."""
    from src.osint import http_client, egress
    from src.osint.active_funnel.tech_detect import httpx_technologies, merge_tech
    from src.osint.active_probe import analyze_security_headers, tls_inspect
    from src.webscan.waf import match_signatures
    scheme = node.data.get("scheme") or "https"
    url = f"{scheme}://{node.value}/"
    out: dict = {}
    try:
        async with http_client.async_client(verify=False, follow_redirects=True,
                                            proxy=egress.for_host(node.value)) as client:
            r = await client.get(url, timeout=10.0)
            headers = {k.lower(): v for k, v in r.headers.items()}
            body = r.text[:8000]
            out["http_status"] = r.status_code
            out["server"] = headers.get("server") or headers.get("x-powered-by")
            out["login_panel"] = 'type="password"' in body.lower() or "/login" in str(r.url).lower()
            out["waf"] = match_signatures(headers, body)
            try:
                cookies = r.headers.get_list("set-cookie")
            except Exception:
                cookies = []
            out["security"] = analyze_security_headers(headers, cookies)
            # Signature inputs for header/cookie fingerprinting. Store cookie NAMES only (never
            # the session-token values) and drop Set-Cookie from the kept headers, so no secret
            # is persisted; values are capped since we only substring-match them.
            out["cookie_names"] = [c.split("=", 1)[0].strip()
                                   for c in cookies if c and "=" in c]
            out["resp_headers"] = {k: str(v)[:200] for k, v in headers.items()
                                   if k != "set-cookie"}
    except Exception as exc:
        out["error"] = str(exc)[:120]
    try:
        out["tls"] = await tls_inspect(node.value)
    except Exception:
        pass
    # Deep tech fingerprint: httpx's fingerprint DB catches backend/version detail the
    # gowitness browser sniff misses. Union so the node keeps both sets (enrich-only).
    extra_tech = await httpx_technologies(url)
    if extra_tech:
        out["technologies"] = merge_tech(node.data.get("technologies"), extra_tech)
    return out


async def _capture_headers(node: Node) -> dict:
    """One LIGHT per-host GET to fill the body/header-only signals the batched fast path can't:
    response headers (the CP 'Headers' view + product fingerprinting), the security-header
    posture, a login-panel guess, and the WAF. Deliberately header-only — no tech-detect / TLS
    handshake (the batched enrich already set those). Used only for _probed nodes the batched
    httpx left WITHOUT resp_headers (e.g. a toolkit build lacking -include-response-header), so a
    modern httpx pays nothing. Best-effort: ANY error yields {} and the node keeps its batched
    signals. Cookie NAMES only (never token values); Set-Cookie dropped from the kept headers."""
    from src.osint import http_client, egress
    from src.osint.active_probe import analyze_security_headers
    from src.webscan.waf import match_signatures
    scheme = node.data.get("scheme") or "https"
    url = f"{scheme}://{node.value}/"
    out: dict = {}
    try:
        async with http_client.async_client(verify=False, follow_redirects=True,
                                             proxy=egress.for_host(node.value)) as client:
            r = await client.get(url, timeout=10.0)
            # The caller feeds this status to the governor (403/429 = pushback) so the fallback
            # GET paces like the rest of the run. Under a leading underscore so it's stripped
            # before the result merges into node.data (never persisted / pushed to the CP).
            out["_capture_status"] = r.status_code
            headers = {k.lower(): v for k, v in r.headers.items()}
            # Body sniff for the login form, bounded to 8000 chars — mirrors _default_fingerprint's
            # per-host fetch (this runs over the operator's own scoped recon, not the open internet).
            body = (r.text or "")[:8000]
            try:
                cookies = r.headers.get_list("set-cookie")
            except Exception:
                cookies = []
            # Only set resp_headers when non-empty: an empty dict is falsy, so writing {} would make
            # the gate ('if not resp_headers') re-fetch this host on every rerun. The caller's
            # capture-done flag covers the genuinely header-less host instead.
            rh = {k: str(v)[:200] for k, v in headers.items() if k != "set-cookie"}
            if rh:
                out["resp_headers"] = rh
            out["security"] = analyze_security_headers(headers, cookies)
            waf = match_signatures(headers, body)
            if waf:
                out["waf"] = waf                     # list[str] — the funnel's waf contract
            # Only ASSERT a login panel (a positive signal); never write False — so merging this on
            # the fast path can't clobber a title-based login_panel=True from _fingerprint_from_probe.
            if 'type="password"' in body.lower() or "/login" in str(r.url).lower():
                out["login_panel"] = True
            names = [c.split("=", 1)[0].strip() for c in cookies if c and "=" in c]
            if names:
                out["cookie_names"] = names
    except Exception:
        pass
    return out


def _fingerprint_from_probe(node: Node) -> dict:
    """Score signals derived from the batched-probe data already on the node — NO new network
    contact. The probe supplied status/server/tech/TLS in the Liveness pass; here we add the
    two body-only signals it can't: a login-panel guess from the title (no body available) and
    the WAF from httpx's CDN/WAF fingerprint. Missing-security-headers is unavailable without a
    body fetch, so it's simply not scored on this path."""
    title = (node.data.get("title") or "").lower()
    out: dict = {}
    if any(w in title for w in ("login", "sign in", "log in", "portal", "webmail", "owa", "citrix")):
        out["login_panel"] = True
    if node.data.get("cdn_name"):
        out["waf"] = [node.data["cdn_name"]]     # list[str] — same waf shape as match_signatures
    return out


async def _enrich_netinfo(nodes, *, resolve: Optional[NetResolve] = None) -> None:
    """Attach the AS owner of each node's IP + an on-prem/cloud tag, so the operator can
    tell a directly-owned host (org routes its own space) from one behind a cloud/CDN.

    Free + keyless via Team Cymru (`_asn_for_ip`) — NO target contact — and classified with
    the same shared-infra list the scope-expander uses. De-duped by IP. Best-effort: a host
    whose owner can't be resolved is left unlabeled."""
    by_ip: dict[str, list] = {}
    for n in nodes:
        ip = n.data.get("ip")
        if ip:
            by_ip.setdefault(ip, []).append(n)
    if not by_ip:
        return
    from src.osint.asn_expand import _is_shared_infra
    ips = list(by_ip)

    async def _lookup_all(make_coro) -> list:
        # Bounded batches so a huge unique-IP set can't fire thousands of concurrent Team Cymru
        # lookups (and task objects) at once. Order preserved so it still zips with `ips`.
        out: list = []
        for start in range(0, len(ips), _FANOUT_LIMIT):
            batch = ips[start:start + _FANOUT_LIMIT]
            out.extend(await asyncio.gather(*[make_coro(ip) for ip in batch],
                                            return_exceptions=True))
        return out

    if resolve is None:
        import httpx
        from src.osint.passive import _asn_for_ip
        async with httpx.AsyncClient() as client:
            infos = await _lookup_all(lambda ip: _asn_for_ip(client, ip))
    else:
        infos = await _lookup_all(resolve)
    for ip, info in zip(ips, infos):
        if not isinstance(info, dict):
            continue
        org, asn = info.get("org", ""), info.get("asn", "")
        if not (org or asn):
            continue
        hosting = "cloud" if (org and _is_shared_infra(org)) else ("on-prem" if org else "unknown")
        for n in by_ip[ip]:
            n.data["net_org"] = org
            n.data["net_asn"] = asn
            n.data["hosting"] = hosting


async def run_fingerprint(funnel: Funnel, *, fingerprint: Optional[Fingerprint] = None,
                          governor: Optional[StealthGovernor] = None,
                          resolve_net: Optional[NetResolve] = None,
                          rerun: bool = False,
                          only: Optional[Iterable[str]] = None) -> AsyncIterator[dict]:
    """Attach an EASM score to every node ready for FINGERPRINT. When the batched Liveness
    probe already gathered the host's data (the common path), score from that with NO new
    network contact; otherwise fall back to a per-host GET+TLS fingerprint. Enrich-only —
    scoring never eliminates. On re-run, re-score every alive host already past FINGERPRINT.
    `only` scopes the run to a hand-picked subset (the per-host toolbar action)."""
    fingerprint = fingerprint or _default_fingerprint
    if only is not None:
        nodes = _targeted_cohort(funnel, Stage.FINGERPRINT, only)
    else:
        nodes = funnel.reached(Stage.FINGERPRINT) if rerun else funnel.ready_for(Stage.FINGERPRINT)

    # Batched ENRICHMENT — moved OFF the liveness path. The heavy TLS/identity/tech signals
    # used to ride the liveness probe, whose per-host amplification blew the batch timeout.
    # Gather them here instead, but in CHUNKS (same cap as liveness) so the pass scales to any
    # cohort size — one unbounded call over thousands of hosts with -jarm/-favicon/-tls-grab
    # would itself time out. A hung enrichment sub-op can no longer sink the liveness verdict;
    # the scoring loop below reads this with no per-host contact (the `_probed` fast path).
    # Real path only; injected fingerprints (tests) and an absent httpx skip it and fall back
    # to the per-host fetch below.
    if fingerprint is _default_fingerprint and nodes:
        from src.osint.active_funnel.probe import enrich_hosts_result, httpx_available
        if httpx_available():
            for start in range(0, len(nodes), _LIVENESS_CHUNK):
                chunk = nodes[start:start + _LIVENESS_CHUNK]
                # Enrich EVERY responding web port (explicit per-port URLs); parse_probe_json
                # groups them back per host → the primary enriches the node's top-level fields and
                # the refreshed port summaries fold into node.data["ports"] (screenshots preserved).
                urls = [url for n in chunk for (_s, _p, url) in _web_targets(n)]
                eflags, etimeout = _probe_pacing(governor, len(urls), ops_per_host=8.0)
                enriched, ran, _reason = await enrich_hosts_result(
                    urls, extra_flags=eflags, timeout=etimeout)
                if ran:
                    for n in chunk:
                        rec = enriched.get(n.value)
                        if rec:
                            eports = rec.pop("ports", None)
                            n.data.update({k: v for k, v in rec.items()
                                           if v not in (None, "", [], {})})
                            if eports:
                                _merge_port_enrichment(n, eports)

    async def one(node):
        # Reuse the batched-probe data (no new contact) unless a fingerprint fn was injected
        # (tests) or the host was never probed (httpx absent → fall back to a real fetch).
        if fingerprint is _default_fingerprint and node.data.get("_probed"):
            out = _fingerprint_from_probe(node)
            # The batched fast path never sees the response body/headers. If the batched httpx
            # didn't capture them (a toolkit build without -include-response-header), fetch them
            # ONCE per host so the CP still gets headers + security posture + login/waf. Gated on
            # resp_headers being ABSENT (and not already tried), so a modern httpx pays nothing and
            # a genuinely header-less host isn't re-fetched every rerun.
            if not node.data.get("resp_headers") and not node.data.get("_hdr_capture_done"):
                cap = await _guarded(governor, node.value, lambda: _capture_headers(node))
                status = cap.pop("_capture_status", None)
                out.update(cap)
                # Only mark done when we actually REACHED the host (got a status): then empty
                # headers mean it is genuinely header-less and re-fetching is pointless. A total
                # failure (timeout/refused → status None) leaves the flag UNSET so a later rerun
                # retries — a transient blip must not permanently suppress this host's headers.
                if status is not None:
                    out["_hdr_capture_done"] = True
                    # Same adaptive backoff the non-fast branch applies: 403/429 = pushback.
                    if governor is not None:
                        if status in (403, 429):
                            governor.note_block(node.value)
                        else:
                            governor.note_ok()
            return node, out
        fp = await _guarded(governor, node.value, lambda: fingerprint(node))
        # A 403/429 during fingerprinting means the target is pushing back — slow down.
        if governor is not None:
            if fp.get("http_status") in (403, 429):
                governor.note_block(node.value)
            elif fp.get("http_status") is not None:
                governor.note_ok()               # clean response → let pacing recover
        return node, fp

    async for node, fp in _as_completed(one(n) for n in nodes):
        node.data.update({k: v for k, v in fp.items() if k != "error"})
        # Product/service fingerprints from the host's signals: the free Server banner +
        # favicon (every host), plus header/cookie matches when a per-host GET captured them.
        # A host can carry several (e.g. a CDN edge fronting an IdP). Recognized roles promote
        # the host's sensitivity in the score below. Pure, no extra network contact here.
        idents = fingerprint_id.identify_all(
            server=node.data.get("server", ""), favicon_hash=node.data.get("favicon_hash", ""),
            headers=node.data.get("resp_headers"), cookie_names=node.data.get("cookie_names"))
        if idents:
            node.data["fingerprints"] = [f.as_dict() for f in idents]
        node.apply_overrides()                       # operator edits win before we score
        score, breakdown = score_node(node.value, node.data)
        node.data["score"] = score
        node.data["score_breakdown"] = breakdown
        node.advance_to(Stage.FINGERPRINT)           # monotonic — no-op if already past
        yield {"node": node.value, "stage": Stage.FINGERPRINT.value, "passed": True,
               "reason": "", "score": score, "server": node.data.get("server")}

    # Network owner + on-prem/cloud tag (free Team Cymru, no target contact) for triage.
    # Only on the real path (or when a resolver is injected), so unit tests that stub the
    # fingerprint fn never reach the live Cymru service.
    if resolve_net is not None or fingerprint is _default_fingerprint:
        await _enrich_netinfo(nodes, resolve=resolve_net)

    # Auto-dedupe now that the cohort is fingerprinted: fold same-app hosts (favicon+IP)
    # under a representative so Select shows one row per app and the loud stages scan each
    # app once, not once per duplicate subdomain.
    apply_clusters(funnel)


