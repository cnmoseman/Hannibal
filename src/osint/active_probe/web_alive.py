"""Web-liveness pre-filters — an active nmap connect-scan pass and the passive Shodan
InternetDB counterpart — each returning the subset of IPs worth probing with httpx."""
from __future__ import annotations

import asyncio
import logging
import shutil
from typing import Optional
from xml.etree import ElementTree as ET

from src.osint import audit_exec

from ._common import _SAFE_HOST_RE, _safe_fromstring

log = logging.getLogger(__name__)

# Web ports the liveness pre-filter checks — the same set httpx would probe, so a host with
# NONE open is one httpx couldn't have reached anyway (a filtered/closed port to nmap's connect
# scan is filtered/closed to httpx's connect too).
_WEB_ALIVE_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 8081, 9443]

# Stealth profile → nmap timing template. Port scanning is target-facing, so the quieter profiles
# get slower templates. `polite` is the gentlest ACTIVE tier (paranoid/sneaky pre-filter passively
# via InternetDB, so their entries here are only a fallback) and maps to nmap's own "Polite" -T2:
# serialized probes with a ~0.4s inter-probe delay.
_NMAP_TIMING = {"paranoid": "-T1", "sneaky": "-T2", "polite": "-T2",
                "normal": "-T4", "aggressive": "-T5"}


def _parse_nmap_open_hosts(xml_str: str) -> set[str]:
    """IPs with ≥1 OPEN port from a bulk `nmap -oX -` run (multiple <host> elements)."""
    out: set[str] = set()
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        if not any((p.find("state") is not None and p.find("state").get("state") == "open")
                   for p in host.findall("ports/port")):
            continue
        for addr in host.findall("address"):
            if addr.get("addr"):
                out.add(addr.get("addr"))
    return out


async def nmap_web_alive(ips: list[str], *, profile=None,
                         ports: Optional[list[int]] = None,
                         timeout: Optional[float] = None) -> Optional[set[str]]:
    """Fast nmap CONNECT scan over `ips` on web ports; return the set of IPs with ≥1 open port.

    The liveness PRE-FILTER: httpx only needs to probe hosts whose IP has an open web port, so
    the genuinely-TCP-dead cohort is skipped before the expensive HTTP layer. `-sT` (connect) is
    a faithful proxy for 'can httpx connect' — a filtered/closed port to nmap is filtered/closed
    to httpx too — and it catches WAF hosts (their 443 IS open; the WAF only RSTs later at TLS/
    HTTP), so those still pass through to the browser-TLS escalation.

    FAIL-OPEN: returns None when nmap is missing, the scan errors/times out, OR it finds zero
    open hosts across the whole cohort (more likely a blocked scan than a truly all-dead cohort).
    The caller then probes everything, so the pre-filter can NEVER cause a false-negative."""
    binary = shutil.which("nmap")
    ips = [ip for ip in dict.fromkeys(ips) if ip and _SAFE_HOST_RE.match(ip)]
    if not binary or not ips:
        return None
    import os
    import tempfile
    ports = ports or _WEB_ALIVE_PORTS
    timing = _NMAP_TIMING.get(getattr(profile, "name", ""), "-T4")
    portspec = ",".join(str(int(p)) for p in ports)
    timeout = timeout or max(120.0, min(3600.0, len(ips) * 0.25 + 60.0))
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="hann-nmap-", suffix=".txt")
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(ips))
        cmd = [binary, "-sT", "-Pn", "-n", timing, "--open",
               "-p", portspec, "-oX", "-", "-iL", tmp]
        out = await audit_exec.run_with_timeout(
            *cmd, timeout=timeout,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except asyncio.TimeoutError:
        log.warning("nmap web pre-filter timed out after %.0fs over %d IP(s)", timeout, len(ips))
        return None                                    # fail-open
    except Exception as exc:
        log.info("nmap web pre-filter failed: %s", exc)
        return None                                    # fail-open
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    open_hosts = _parse_nmap_open_hosts(out.decode("utf-8", "replace"))
    return open_hosts or None                          # zero-open → fail-open (likely blocked)


# Shodan's keyless InternetDB is fast (~10k req/s) but a big cohort can still trip its 429 line,
# so bound the concurrent lookups. No target contact — this is entirely Shodan-facing.
_INTERNETDB_CONCURRENCY = 20


async def internetdb_web_alive(ips: list[str], *,
                               ports: Optional[list[int]] = None,
                               concurrency: Optional[int] = None) -> Optional[set[str]]:
    """PASSIVE liveness pre-filter — the stealth counterpart to `nmap_web_alive`. Ask Shodan's
    FREE, keyless InternetDB which of `ips` have a web port open, WITHOUT sending the target a
    single packet. On stealthy profiles a multi-port nmap fan-out is a classic IDS/port-scan
    signature, so we consult Shodan's passive scan data instead of scanning.

    Returns the set of IPs to KEEP (probe with httpx):
      • InternetDB shows an open WEB port                → keep (confident probe)
      • InternetDB has NO record (404) or the lookup errored → keep (UNKNOWN — *absence of data
        is not death*: scanner-blocking / brand-new hosts are exactly the ones InternetDB misses)
      • InternetDB KNOWS the host but shows no web port  → DROP (silent dead-skip)

    FAIL-OPEN: returns None (⇒ the caller probes everything) when no lookup gave a decisive
    answer, when nothing would be dropped, or when EVERY host would be dropped (more likely a
    rate-limited/blocked sweep than a truly all-dead cohort) — so the pre-filter can never cause
    a false-negative."""
    from src.osint.passive import internetdb_host
    ips = [ip for ip in dict.fromkeys(ips) if ip and _SAFE_HOST_RE.match(ip)]
    if not ips:
        return None
    web = {int(p) for p in (ports or _WEB_ALIVE_PORTS)}
    sem = asyncio.Semaphore(concurrency or _INTERNETDB_CONCURRENCY)

    async def _lookup(ip: str):
        async with sem:
            try:
                return ip, await internetdb_host(ip)
            except Exception as exc:
                return ip, {"error": str(exc)[:120]}

    results = await asyncio.gather(*[_lookup(ip) for ip in ips])
    keep: set[str] = set()
    decisive = False                                   # got ≥1 real 200/404 answer from InternetDB
    for ip, rec in results:
        if not isinstance(rec, dict) or rec.get("error"):
            keep.add(ip)                               # our lookup failed → unknown → probe
            continue
        decisive = True
        if rec.get("note"):                            # 404 / no record → unknown → probe
            keep.add(ip)
        elif set(rec.get("ports") or []) & web:        # a web port is open → probe
            keep.add(ip)
        # else: Shodan knows this host and it has no web port → drop (omit from keep)
    if not decisive or not keep or keep == set(ips):
        return None                                    # no signal / nothing (or all) dropped → fail-open
    return keep
