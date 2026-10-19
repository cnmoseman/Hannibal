"""Attack-surface probe — run the EASM detection modules against an engagement's
discovered hosts and collect the scorer signals they produce.

This is the wiring that makes the pure detection modules (takeover, TLS, security
headers, login panels, web signals, server hygiene, mail posture) actually feed the
attack-surface scorer during a scan. Each module already emits scorer keys; this
orchestrator fans them out per host and returns:

    {"mail": [<scorer mail dict>], "asset_signals": [{"host": h, "signals": [...]}]}

which ``rescore_engagement`` merges into the aggregate before scoring.

``probe_surface`` takes injected IO (page fetch, TLS gather, DNS resolvers) so it is
unit-tested offline. ``probe_engagement_surface`` is the DB-backed entry point the
scan handler awaits; it wires the real network defaults.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

from src.osint import login_panel, mail_posture, security_headers, server_hygiene
from src.osint import takeover, tls_posture, web_signals

log = logging.getLogger(__name__)

# page_fetch(url) -> (status, headers, body). No redirect-following, so server_hygiene
# can see a 3xx Location for downgrade detection.
PageFetch = Callable[[str], Awaitable[tuple[Optional[int], dict, str]]]


def _host_of(url: str) -> str:
    try:
        net = urlparse(url if "://" in url else f"https://{url}").netloc
    except Exception:
        return ""
    return net.split("@")[-1].split(":")[0].lower().strip()


def _classify_response(url: str, status: Optional[int], headers: dict, body: str) -> set[str]:
    """Union the scorer signals from every response-based classifier (pure)."""
    sigs: set[str] = set()
    title = login_panel.extract_title(body)
    sigs |= login_panel.classify(url, title=title, body=body).signals
    sigs |= web_signals.classify_response(url=url, status=status, headers=headers, body=body).signals
    sigs |= server_hygiene.classify_response(url=url, status=status, headers=headers).signals
    sigs |= security_headers.analyze_headers(headers).signals
    return sigs


async def _probe_web_host(host: str, url: str, *, page_fetch: PageFetch,
                          tls_gather, resolve_cname) -> set[str]:
    """Full probe of one live web host: response classifiers + TLS + takeover."""
    sigs: set[str] = set()

    try:
        status, headers, body = await page_fetch(url)
        sigs |= _classify_response(url, status, headers, body)
    except Exception:
        pass

    try:
        tp = await tls_posture.assess(host, gather=tls_gather)
        sigs |= tp.signals
    except Exception:
        pass

    sigs |= await _takeover_signal(host, page_fetch=page_fetch, resolve_cname=resolve_cname)
    return sigs


async def _takeover_signal(host: str, *, page_fetch: PageFetch, resolve_cname) -> set[str]:
    async def _tk_fetch(u: str) -> tuple[Optional[int], str]:
        status, _headers, body = await page_fetch(u)
        return status, body

    try:
        v = await takeover.check(host, resolve_cname=resolve_cname, fetch=_tk_fetch)
    except Exception:
        return set()
    if v.confidence == "confirmed":
        return {"confirmed_takeover"}
    if v.confidence == "potential":
        return {"potential_takeover"}
    return set()


async def _default_page_fetch(url: str) -> tuple[Optional[int], dict, str]:
    from src.osint import http_client
    async with http_client.async_client(follow_redirects=False) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text[:40000]


async def probe_surface(*, apex: str, web_urls: list[str], subdomains: list[str],
                        page_fetch: Optional[PageFetch] = None, tls_gather=None,
                        resolve_cname=None, resolve_txt=None, has_dnssec=None,
                        concurrency: int = 10) -> dict:
    """Fan the detection modules across an engagement's hosts (injected IO)."""
    page_fetch = page_fetch or _default_page_fetch
    sem = asyncio.Semaphore(max(1, concurrency))

    # One representative URL per live web host (dedup; keep the first).
    web_by_host: dict[str, str] = {}
    for u in web_urls or []:
        h = _host_of(u)
        if h and h not in web_by_host:
            web_by_host[h] = u

    asset_signals: list[dict] = []

    async def do_web(host: str, url: str) -> None:
        async with sem:
            sigs = await _probe_web_host(host, url, page_fetch=page_fetch,
                                         tls_gather=tls_gather, resolve_cname=resolve_cname)
        if sigs:
            asset_signals.append({"host": host, "signals": sorted(sigs)})

    # Subdomains that aren't live web hosts still get a (cheap) takeover check.
    extra_hosts = {(_host_of(s) or s.lower().strip()) for s in (subdomains or [])}
    extra_hosts -= set(web_by_host)
    extra_hosts.discard("")

    async def do_takeover_only(host: str) -> None:
        async with sem:
            sigs = await _takeover_signal(host, page_fetch=page_fetch, resolve_cname=resolve_cname)
        if sigs:
            asset_signals.append({"host": host, "signals": sorted(sigs)})

    # Mail posture on the apex (org-level).
    async def do_mail() -> list[dict]:
        if not apex:
            return []
        try:
            mp = await mail_posture.assess(apex, resolve_txt=resolve_txt, has_dnssec=has_dnssec)
            return [mail_posture.to_scorer_mail(mp)]
        except Exception:
            return []

    tasks = [do_web(h, u) for h, u in web_by_host.items()]
    tasks += [do_takeover_only(h) for h in extra_hosts]
    mail_task = asyncio.ensure_future(do_mail())
    await asyncio.gather(*tasks)
    mail = await mail_task

    return {"mail": mail, "asset_signals": asset_signals}


async def probe_engagement_surface(engagement_id: str) -> dict:
    """DB-backed entry point: aggregate the engagement's runs, then probe. Best-effort
    — returns {} on any failure so the scan lifecycle is never sunk."""
    try:
        from src.api.routes.report_full import _aggregate_findings
        from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
        with get_conn() as conn:
            runs = [dict(r) for r in conn.execute(
                # Exclude recon-only modes (attribution): surface scoring reads scan findings, not
                # the recon engine's phase rows.
                f"SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'"
                f"{EXCLUDE_RECON_REPORT_MODES_SQL}",
                (engagement_id,)).fetchall()]
        if not runs:
            return {}
        agg = _aggregate_findings(runs)
        apex = _host_of(str(runs[-1].get("target") or ""))
        web_urls = [str(w.get("url")) for w in (agg.get("web") or []) if w.get("url")]
        subs = list((agg.get("subs") or {}).keys())
        return await probe_surface(apex=apex, web_urls=web_urls, subdomains=subs)
    except Exception:
        log.warning("surface probe failed for %s", engagement_id, exc_info=True)
        return {}
