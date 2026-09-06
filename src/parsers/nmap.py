"""Nmap XML output parser — host + open-port triage.

Reads the standard `nmap -oX` XML dump. Every `<host state="up">` becomes one
Target of type `host`; each open port and each NSE script hit that carries a
CVE, "VULNERABLE", or "State: VULNERABLE" verdict adds a weighted reason. High-
value services (SMB/RDP/Kerberos/LDAPS/WinRM/RPC/SQL) score higher than a bare
HTTP because they're the ones a pentester actually pivots through. Zero-open
hosts drop out (rank() ignores targets with no reasons).

Detection is by root element name (`nmaprun`), never by filename. Broken/partial
XML is treated as "not Nmap" — the caller records a warning.
"""
from __future__ import annotations

import re
from typing import Iterable
from xml.etree import ElementTree as ET

from src.parsers.common import Target


# Ports whose exposure alone is significant on any pentest. Weight → severity band.
_HIGH_VALUE_PORTS: dict[int, tuple[str, int, str]] = {
    # port : (service label, weight, severity)
    445:  ("SMB",         6, "medium"),
    139:  ("NetBIOS-SSN", 4, "low"),
    3389: ("RDP",         6, "medium"),
    88:   ("Kerberos",    5, "medium"),
    389:  ("LDAP",        4, "low"),
    636:  ("LDAPS",       4, "low"),
    5985: ("WinRM-HTTP",  6, "medium"),
    5986: ("WinRM-HTTPS", 6, "medium"),
    135:  ("RPC-Endpoint",4, "low"),
    1433: ("MSSQL",       6, "medium"),
    3306: ("MySQL",       5, "medium"),
    5432: ("PostgreSQL",  5, "medium"),
    27017:("MongoDB",     6, "medium"),
    6379: ("Redis",       6, "medium"),
    2049: ("NFS",         5, "medium"),
    23:   ("Telnet",      7, "high"),
    21:   ("FTP",         4, "low"),
    22:   ("SSH",         3, "low"),
    25:   ("SMTP",        2, "low"),
    53:   ("DNS",         2, "low"),
    80:   ("HTTP",        2, "low"),
    443:  ("HTTPS",       2, "low"),
    8080: ("HTTP-Alt",    3, "low"),
    8443: ("HTTPS-Alt",   3, "low"),
}

# NSE script IDs whose match strongly implies an exploitable finding, and their weight.
_VULN_SCRIPTS: dict[str, tuple[int, str, str]] = {
    # script-id : (weight, severity, hint)
    "smb-vuln-ms17-010":     (40, "critical", "EternalBlue"),
    "smb-vuln-ms08-067":     (40, "critical", "MS08-067 RCE"),
    "smb-vuln-cve-2017-7494":(40, "critical", "SambaCry"),
    "smb-vuln-cve-2020-0796":(40, "critical", "SMBGhost"),
    "smb2-security-mode":    ( 4, "medium",   "SMB signing not required"),
    "smb-security-mode":     ( 4, "medium",   "SMB signing not required"),
    "ftp-anon":              ( 6, "medium",   "Anonymous FTP allowed"),
    "http-shellshock":       (40, "critical", "Shellshock"),
    "http-vuln-cve2017-5638":(40, "critical", "Struts2 RCE"),
    "ssl-heartbleed":        (40, "critical", "Heartbleed"),
    "ssl-poodle":            ( 6, "medium",   "POODLE"),
    "ssl-ccs-injection":     (15, "high",     "CCS Injection"),
    "vulners":               ( 0, "info",     ""),   # weight comes from parsed CVEs
    "http-title":            ( 0, "info",     ""),
    "banner":                ( 0, "info",     ""),
}

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_VULNERABLE_RE = re.compile(r"\bVULNERABLE\b", re.IGNORECASE)


def is_nmap(root: ET.Element) -> bool:
    """True when the XML root element is <nmaprun>."""
    return root.tag == "nmaprun"


def _host_address(host: ET.Element) -> tuple[str, str]:
    """Return (address, kind) picking IPv4 → IPv6 → MAC in that order."""
    for kind in ("ipv4", "ipv6", "mac"):
        for a in host.findall("address"):
            if a.get("addrtype") == kind:
                return a.get("addr", ""), kind
    return "", ""


def _hostname(host: ET.Element) -> str:
    """Preferred hostname (user first, then PTR), else empty."""
    hns = host.findall("./hostnames/hostname")
    for kind in ("user", "PTR"):
        for h in hns:
            if h.get("type") == kind and h.get("name"):
                return h.get("name", "")
    return hns[0].get("name", "") if hns else ""


def _score_scripts(scripts: Iterable[ET.Element]) -> list[tuple[str, int, str]]:
    """Turn NSE `<script>` outputs into (reason_text, weight, severity) tuples.

    - Recognized vuln scripts get their preset weight IF the output mentions
      "VULNERABLE" (Nmap prints `State: VULNERABLE` for confirmed hits and
      `LIKELY VULNERABLE` / `NOT VULNERABLE` otherwise — we only score confirmed).
    - `vulners` output is scanned for CVE IDs; each unique CVE adds weight,
      capped so a single host can't dominate the whole ranking.
    - Unknown scripts contribute nothing (they surface as info-only banners).
    """
    out: list[tuple[str, int, str]] = []
    for s in scripts:
        sid = (s.get("id") or "").lower()
        output = (s.get("output") or "").strip()
        if not output:
            continue
        if sid == "vulners":
            cves = sorted({m.upper() for m in _CVE_RE.findall(output)})[:10]
            if cves:
                head = ", ".join(cves[:3]) + ("…" if len(cves) > 3 else "")
                # Ramp from 20 (1 CVE) → 40 (multi-CVE crown); tips into the critical band
                # at 2+ CVEs so a "vulners: 3 CVEs" host doesn't sit in medium.
                weight = min(20 + 10 * (len(cves) - 1), 40)
                sev = "critical" if len(cves) >= 2 else "high"
                out.append((f"vulners: {len(cves)} CVE(s) — {head}", weight, sev))
            continue
        preset = _VULN_SCRIPTS.get(sid)
        if not preset:
            continue
        weight, sev, hint = preset
        if weight == 0:
            continue
        if _VULNERABLE_RE.search(output) or sid in {"smb2-security-mode", "smb-security-mode", "ftp-anon"}:
            label = hint or sid
            out.append((f"NSE {sid}: {label}", weight, sev))
    return out


def parse_nmap(root: ET.Element, targets: list[Target], stats: dict) -> None:
    """Fold one Nmap XML tree's up-hosts into `targets` (in-place)."""
    total_hosts = total_ports = vuln_hits = 0

    for host in root.findall("host"):
        state = host.find("status")
        if state is None or state.get("state") != "up":
            continue
        addr, _ = _host_address(host)
        if not addr:
            continue
        total_hosts += 1
        hn = _hostname(host)
        display = f"{hn} ({addr})" if hn and hn != addr else addr

        t = Target(name=display, ttype="host", node_id=addr)
        t.source = "nmap"

        open_ports: list[str] = []
        for port in host.findall("./ports/port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            try:
                portnum = int(port.get("portid") or 0)
            except ValueError:
                continue
            proto = port.get("protocol") or "tcp"
            svc = port.find("service")
            svc_name = (svc.get("name") if svc is not None else "") or "?"
            product = (svc.get("product") if svc is not None else "") or ""
            version = (svc.get("version") if svc is not None else "") or ""
            product_str = f" {product} {version}".strip()

            total_ports += 1
            open_ports.append(f"{portnum}/{proto}")
            # Structured port for the Active-funnel import path (reason text still drives ranking).
            t.add_port(portnum, proto, "" if svc_name == "?" else svc_name, product, version)

            hv = _HIGH_VALUE_PORTS.get(portnum)
            if hv:
                label, weight, sev = hv
                t.add(f"{portnum}/{proto} open — {label}{(' — ' + product_str) if product_str else ''}",
                      weight, sev)
                t.tag(f"port-{label.lower()}-exposed")
            else:
                t.add(f"{portnum}/{proto} open — {svc_name}{(' — ' + product_str) if product_str else ''}",
                      1, "low")

            # NSE hits attached to the port
            for reason_text, w, sev in _score_scripts(port.findall("script")):
                t.add(reason_text, w, sev)
                vuln_hits += 1
                if "MS17-010" in reason_text or "EternalBlue" in reason_text:
                    t.tag("eternalblue")
                elif "SMB signing" in reason_text:
                    t.tag("smb-signing-off")

        # Host-level scripts (e.g. smb-os-discovery)
        for reason_text, w, sev in _score_scripts(host.findall("./hostscript/script")):
            t.add(reason_text, w, sev)
            vuln_hits += 1

        if len(open_ports) >= 20:
            t.add(f"Wide attack surface — {len(open_ports)} open port(s)", 5, "medium")
            t.tag("wide-surface")

        if t.reasons:
            targets.append(t)

    stats["nmap_hosts_up"] = stats.get("nmap_hosts_up", 0) + total_hosts
    stats["nmap_ports_open"] = stats.get("nmap_ports_open", 0) + total_ports
    stats["nmap_vuln_hits"] = stats.get("nmap_vuln_hits", 0) + vuln_hits
