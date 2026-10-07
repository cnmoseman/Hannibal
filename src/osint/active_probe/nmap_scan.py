"""nmap service/version scan (`-sV`) and its XML parser."""
from __future__ import annotations

import asyncio
import logging
import shutil
from typing import Optional
from xml.etree import ElementTree as ET

from src.osint import audit_exec

from ._common import _SAFE_HOST_RE, _safe_fromstring

log = logging.getLogger(__name__)

# ── nmap service/version detection ──────────────────────────────────────────

def parse_nmap_xml(xml_str: str) -> list[dict]:
    """Parse `nmap -oX -` output into [{port, protocol, state, service, product,
    version, extrainfo, cpe}]. Tolerant of missing fields."""
    out: list[dict] = []
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    for host in root.iter("host"):
        for port in host.iter("port"):
            state_el = port.find("state")
            svc = port.find("service")
            cpes = [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text]
            out.append({
                "port": int(port.get("portid", 0) or 0),
                "protocol": port.get("protocol", "tcp"),
                "state": state_el.get("state", "") if state_el is not None else "",
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                "cpe": cpes,
            })
    return out


async def nmap_service_scan(host: str, ports: list[int],
                            timeout: float = 120.0) -> Optional[list[dict]]:
    """Run `nmap -sV` over `ports` and return parsed open services, or None if nmap
    is unavailable / the host is unsafe / the scan errors — so callers fall back to
    the pure-Python connect scan. Deliberately NOT aggressive: -sV only, no -A, no
    NSE scripts, version-light, capped timing."""
    binary = shutil.which("nmap")
    if not binary:
        return None
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return None
    portspec = ",".join(str(int(p)) for p in ports)
    cmd = [binary, "-sT", "-sV", "-Pn", "-T4", "--version-light",
           "-p", portspec, "-oX", "-", host]
    try:
        out = await audit_exec.run_with_timeout(
            *cmd, timeout=timeout,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except asyncio.TimeoutError:
        log.info("nmap -sV timed out for %s", host)
        return None
    except Exception as exc:
        log.info("nmap -sV failed for %s: %s", host, exc)
        return None
    return parse_nmap_xml(out.decode("utf-8", "replace"))
