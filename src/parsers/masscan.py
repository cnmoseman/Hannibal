"""Masscan JSON parser — big-network open-port triage.

Reads `masscan -oJ` output: a JSON array of small port records, one per open
port per host. Groups by IP into `host` Targets that reuse the SAME port
scoring the Nmap parser uses — so a masscan sweep feeding the funnel gets the
same "SMB/RDP/WinRM = medium exposure" treatment nmap would give.

Detection: JSON array whose first element is a dict with `ip` and `ports`
keys (masscan) — never Nmap XML (different shape) or Nuclei (has `template-id`).
"""
from __future__ import annotations

from typing import Any

from src.parsers.common import Target
from src.parsers.nmap import _HIGH_VALUE_PORTS


def is_masscan(parsed: Any) -> bool:
    if not isinstance(parsed, list) or not parsed:
        return False
    first = parsed[0]
    if not isinstance(first, dict):
        return False
    return "ip" in first and "ports" in first and isinstance(first.get("ports"), list)


def parse_masscan(parsed: list, targets: list[Target], stats: dict) -> None:
    by_ip: dict[str, Target] = {}
    total_ports = 0

    for row in parsed:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or "").strip()
        if not ip:
            continue
        ports = row.get("ports") or []
        if not isinstance(ports, list):
            continue
        t = by_ip.get(ip)
        if t is None:
            t = Target(name=ip, ttype="host", node_id=ip)
            t.source = "masscan"
            by_ip[ip] = t
        for p in ports:
            if not isinstance(p, dict):
                continue
            try:
                portnum = int(p.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if portnum <= 0:
                continue
            proto = str(p.get("proto") or "tcp")
            status = str(p.get("status") or "open").lower()
            if status != "open":
                continue
            t.add_port(portnum, proto)          # masscan carries no service/version — blanks
            hv = _HIGH_VALUE_PORTS.get(portnum)
            if hv:
                label, weight, sev = hv
                t.add(f"{portnum}/{proto} open — {label}", weight, sev)
                t.tag(f"port-{label.lower()}-exposed")
            else:
                t.add(f"{portnum}/{proto} open", 1, "low")
            total_ports += 1

    for t in by_ip.values():
        if t.reasons:
            targets.append(t)

    stats["masscan_hosts"] = stats.get("masscan_hosts", 0) + len(by_ip)
    stats["masscan_ports"] = stats.get("masscan_ports", 0) + total_ports
