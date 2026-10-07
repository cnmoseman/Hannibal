"""Two-phase privileged deep port scan (the loud PORTS stage, per selected host):
cheap discovery, then `-sV -O` + NSE on only the ports found open."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import shutil
from typing import Optional
from xml.etree import ElementTree as ET

from src.osint import audit_exec

from ._common import _SAFE_HOST_RE, _safe_fromstring
from .nmap_scan import parse_nmap_xml

log = logging.getLogger(__name__)

# ── two-phase deep port scan (the loud PORTS stage, per selected host) ──────────────────────

# Curated TCP discovery ports: Lee Baird's discover CUSTOM profile + modern infra/container/MQ/AD
# additions (Docker-TLS, etcd, kubelet, k8s-api, ActiveMQ, RabbitMQ, Kafka, Consul, AD-GC, WinRM-
# HTTPS, Kibana, Elasticsearch, Mongo-shard, alt-web/HTTPS). Explicit list (not --top-ports) so the
# niche high-value ports are guaranteed covered.
_DEEP_TCP_PORTS = (
    "1-1040,1050,1080,1099,1158,1344,1352,1414,1433,1521,1720,1723,1883,1911,1962,2049,2202,2375,"
    "2628,2947,3000,3031,3050,3260,3306,3310,3389,3500,3632,4242,4369,4786,5000,5019,5060,5094,"
    "5432,5560,5631,5632,5666,5672,5850,5900,5920,5984,5985,6000,6001,6002,6003,6004,6005,6633,"
    "6653,6379,6666,7210,7634,7777,8000,8009,8080,8081,8091,8140,8222,8332,8333,8400,8443,8834,"
    "9000,9084,9100,9160,9600,9998,9999,10000,10443,10809,11211,12000,12345,13364,19150,20256,"
    "27017,28784,30718,35871,37777,46824,49152,50000,50030,50060,50070,50075,50090,60010,60030,"
    "2376,2379,2380,3268,3269,5601,5986,6443,7001,7002,8090,8161,8500,8888,9092,9200,9300,9443,"
    "10250,15672,27018,61616"
)

# Curated UDP discovery ports: discover's UDP profile + rpcbind / IPsec-NAT-T / SIP / L2TP. Kept
# SMALL on purpose — UDP scanning is slow (per-port timeouts + ICMP rate-limiting), so a top-1000
# UDP sweep is infeasible at the stealth pacing.
_DEEP_UDP_PORTS = (
    "53,67,69,111,123,137,161,407,500,523,623,1434,1604,1701,1900,2302,2362,3478,3671,4500,4800,"
    "5060,5353,5683,6481,17185,31337,34964,44818,47808"
)

# Per-profile nmap pacing for the loud PORTS stage. --max-parallelism is pinned to 1 (fully serial)
# on EVERY profile — the profile scales only the timing template + the packet-rate cap (0 = uncapped).
_PORTS_PACE = {
    "paranoid":   ("-T1", 1),
    "sneaky":     ("-T2", 5),
    "polite":     ("-T2", 20),
    "normal":     ("-T4", 0),
    "aggressive": ("-T5", 0),
}

# NSE selection for phase 2: enumeration (default) + non-intrusive vuln detection (safe∩vuln).
_DEEP_NSE = "default or (safe and vuln)"

# Ceilings per invocation (a safety cap, not the expected runtime). UDP + the deep pass are slow.
_DEEP_TIMEOUTS = {"tcp": 1200.0, "udp": 2400.0, "deep": 3600.0}

_SUDO_FAIL_SIGNS = ("incorrect password", "sorry, try again", "a password is required",
                    "no password was provided", "authentication failure")


def ports_pace_flags(profile) -> list[str]:
    """nmap pacing flags for `profile`: profile-scaled timing + rate, parallelism pinned to 1."""
    timing, rate = _PORTS_PACE.get(getattr(profile, "name", ""), ("-T2", 20))
    flags = [timing, "--max-parallelism", "1"]
    if rate > 0:
        flags += ["--max-rate", str(rate)]
    return flags


async def _run_nmap_xml(argv: list[str], *, sudo_password: Optional[str],
                        timeout: float) -> Optional[str]:
    """Run one nmap invocation and return its XML stdout, or None on error/timeout.

    When `sudo_password` is supplied the command runs privileged via `sudo -S -p ''` with the
    password fed over STDIN — never on the command line. On a sudo auth failure the cached
    credential is cleared so the caller re-prompts."""
    binary = shutil.which("nmap")
    if not binary:
        return None
    cmd = [binary] + argv[1:]
    stdin_data = None
    if sudo_password:
        cmd = ["sudo", "-S", "-p", ""] + cmd
        stdin_data = (sudo_password + "\n").encode()
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE if stdin_data else None,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(input=stdin_data), timeout=timeout)
    except asyncio.TimeoutError:
        log.warning("nmap deep scan timed out after %.0fs", timeout)
        return None
    except Exception as exc:
        log.info("nmap deep scan failed: %s", exc)
        return None
    finally:
        # Never orphan nmap (it may run privileged via sudo) on ANY exit path — the
        # timeout above, an operator Halt / client disconnect (CancelledError, a
        # BaseException the excepts don't catch), or any other error. Kill synchronously
        # then reap so no zombie / leaked scan is left behind.
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
            with contextlib.suppress(Exception):
                await proc.wait()
    if sudo_password and err:
        low = err.decode("utf-8", "replace").lower()
        if any(sig in low for sig in _SUDO_FAIL_SIGNS):
            from src.safeguards import sudo_session
            sudo_session.clear()                       # bad password → drop the cache, re-prompt
            return None
    return out.decode("utf-8", "replace")


def _parse_open_by_proto(xml_str: str) -> dict[str, list[int]]:
    """{'tcp': [...], 'udp': [...]} — open ports per protocol from a single-host nmap XML."""
    out: dict[str, list[int]] = {"tcp": [], "udp": []}
    for p in parse_nmap_xml(xml_str):
        if p.get("state") == "open" and p.get("protocol") in out and p.get("port"):
            out[p["protocol"]].append(p["port"])
    return {k: sorted(set(v)) for k, v in out.items()}


def parse_nmap_deep(xml_str: str) -> dict:
    """Parse a phase-2 nmap XML: open services (with per-port NSE script output), host-level
    scripts, and the OS guess. Returns {open_ports:[...], os:str, host_scripts:[...]}."""
    out: dict = {"open_ports": [], "os": "", "host_scripts": []}
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    host = root.find("host")
    if host is None:
        return out
    osmatch = host.find("os/osmatch")
    if osmatch is not None and osmatch.get("name"):
        out["os"] = osmatch.get("name", "")
    for port in host.findall("ports/port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = port.find("service")
        cpes = [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text]
        scripts = [{"id": s.get("id", ""), "output": (s.get("output", "") or "").strip()[:2000]}
                   for s in port.findall("script") if s.get("id")]
        out["open_ports"].append({
            "port": int(port.get("portid", 0) or 0),
            "proto": port.get("protocol", "tcp"),
            "service": svc.get("name", "") if svc is not None else "",
            "product": svc.get("product", "") if svc is not None else "",
            "version": svc.get("version", "") if svc is not None else "",
            "cpe": cpes,
            "scripts": scripts,
        })
    out["open_ports"].sort(key=lambda p: (p["proto"], p["port"]))
    out["host_scripts"] = [{"id": s.get("id", ""), "output": (s.get("output", "") or "").strip()[:2000]}
                           for s in host.findall("hostscript/script") if s.get("id")]
    return out


async def nmap_deep_scan(host: str, *, profile=None, tcp: bool = True, udp: bool = False,
                         sudo_password: Optional[str] = None, ua: str = "",
                         tcp_ports: Optional[str] = None,
                         udp_ports: Optional[str] = None) -> dict:
    """Two-phase privileged deep scan of ONE selected host — the loud PORTS stage.

    Phase 1 discovers open ports cheaply (SYN for TCP over the curated list, `-sU` for the curated
    UDP set); phase 2 runs `-sV -O` + the `default or (safe and vuln)` NSE scripts ONLY on the ports
    found open. Every invocation is `--max-parallelism 1` (serial), profile-paced, and privileged via
    `sudo -S` (password over stdin). `ua` sets the HTTP scripts' User-Agent (rotated by the caller).
    Returns {open_ports, os, host_scripts, method, scanned}. method='sudo_failed' when the sudo
    credential was rejected (cache cleared) so the caller can re-prompt."""
    from src.safeguards import sudo_session
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return {"open_ports": [], "method": "skipped", "error": "invalid host"}
    if not shutil.which("nmap"):
        return {"open_ports": [], "method": "unavailable", "error": "nmap not installed"}
    pace = ports_pace_flags(profile)
    tcp_ports = tcp_ports or _DEEP_TCP_PORTS
    udp_ports = udp_ports or _DEEP_UDP_PORTS
    open_by_proto: dict[str, list[int]] = {"tcp": [], "udp": []}

    # ── phase 1: discovery (SYN for TCP, -sU for UDP) ─────────────────────────────────────────
    if tcp:
        xml = await _run_nmap_xml(
            ["nmap", "-sS", "-n", "-Pn", *pace, "--max-retries", "1", "--open",
             "--stats-every", "15s", "-p", tcp_ports, host, "-oX", "-"],
            sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["tcp"])
        if xml is None and not sudo_session.is_active():
            return {"open_ports": [], "method": "sudo_failed"}
        if xml:
            open_by_proto["tcp"] = _parse_open_by_proto(xml)["tcp"]
    if udp:
        xml = await _run_nmap_xml(
            ["nmap", "-sU", "-n", "-Pn", *pace, "--max-retries", "1", "--open",
             "--stats-every", "15s", "-p", udp_ports, host, "-oX", "-"],
            sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["udp"])
        if xml is None and not sudo_session.is_active():
            return {"open_ports": [], "method": "sudo_failed"}
        if xml:
            open_by_proto["udp"] = _parse_open_by_proto(xml)["udp"]

    if not (open_by_proto["tcp"] or open_by_proto["udp"]):
        return {"open_ports": [], "os": "", "host_scripts": [], "method": "nmap",
                "scanned": {"tcp": tcp, "udp": udp}}

    # ── phase 2: deep scan (-sV -O + NSE) on ONLY the open ports ──────────────────────────────
    scan_types: list[str] = []
    portspec_parts: list[str] = []
    if open_by_proto["tcp"]:
        scan_types.append("-sT")
        portspec_parts.append("T:" + ",".join(str(p) for p in open_by_proto["tcp"]))
    if open_by_proto["udp"]:
        scan_types.append("-sU")
        portspec_parts.append("U:" + ",".join(str(p) for p in open_by_proto["udp"]))
    argv = ["nmap", *scan_types, "-n", "-Pn", *pace, "--max-retries", "1", "--stats-every", "15s",
            "-p", ",".join(portspec_parts), "-sV", "-O", "--script", _DEEP_NSE]
    if ua:
        argv += ["--script-args", f"http.useragent={ua}"]
    argv += [host, "-oX", "-"]
    xml = await _run_nmap_xml(argv, sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["deep"])
    if xml is None and not sudo_session.is_active():
        return {"open_ports": [], "method": "sudo_failed"}
    result = parse_nmap_deep(xml) if xml else {"open_ports": [], "os": "", "host_scripts": []}
    if not result["open_ports"]:                       # phase 2 failed → report the bare open ports
        result["open_ports"] = [{"port": p, "proto": proto, "service": "", "scripts": []}
                                for proto in ("tcp", "udp") for p in open_by_proto[proto]]
    result["method"] = "nmap"
    result["scanned"] = {"tcp": tcp, "udp": udp}
    return result
