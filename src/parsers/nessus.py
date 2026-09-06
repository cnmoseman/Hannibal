"""Nessus (.nessus / NessusClientData_v2 XML) parser — host + CVE triage.

Reads the standard Nessus XML export. Each `<ReportHost>` becomes one Target of
type `host`; each `<ReportItem>` with severity ≥ 1 (Low+) contributes a weighted
reason. Weight follows CVSS3 base score when present, else severity band. Items
marked `exploit_available` or `exploited_by_malware` get a bump — those are the
ones a pentester leans on first.

Detection: root element is `<NessusClientData_v2>`. Nessus emits under `.nessus`
but the file is XML — no schema surprise.
"""
from __future__ import annotations

from xml.etree import ElementTree as ET

from src.parsers.common import Target

# Nessus severity → (band, base weight when CVSS is absent)
# Base weights tuned so a SINGLE severity-4 CVE lands in the shared model's "critical"
# band (≥40, matching bloodhound.py's tier-0 findings) and a single sev-3 in "high" (≥25).
_SEV_MAP: dict[int, tuple[str, float]] = {
    4: ("critical", 40.0),
    3: ("high",     25.0),
    2: ("medium",   15.0),
    1: ("low",       2.0),
    0: ("info",      0.0),
}


def is_nessus(root: ET.Element) -> bool:
    return root.tag == "NessusClientData_v2"


def _child_text(el: ET.Element, tag: str) -> str:
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def _host_name(host: ET.Element) -> tuple[str, str]:
    """Return (display_name, node_id). Prefers host-fqdn → host-ip → name attr."""
    fqdn = ip = ""
    for tag in host.findall("./HostProperties/tag"):
        n = tag.get("name") or ""
        val = (tag.text or "").strip()
        if n == "host-fqdn":
            fqdn = val
        elif n == "host-ip":
            ip = val
    attr_name = host.get("name") or ""
    display = fqdn or ip or attr_name
    node = ip or attr_name or fqdn
    return display, node


def _cvss(item: ET.Element) -> float | None:
    """Best-available CVSS base score — CVSS3 preferred over v2. None if absent."""
    for tag in ("cvss3_base_score", "cvss_base_score"):
        raw = _child_text(item, tag)
        if raw:
            try:
                return float(raw)
            except ValueError:
                continue
    return None


def parse_nessus(root: ET.Element, targets: list[Target], stats: dict) -> None:
    total_hosts = total_items = critical_items = exploit_items = 0

    report = root.find("Report")
    if report is None:
        return

    for host in report.findall("ReportHost"):
        display, node = _host_name(host)
        if not display:
            continue
        total_hosts += 1
        t = Target(name=display, ttype="host", node_id=node)
        t.source = "nessus"

        for item in host.findall("ReportItem"):
            try:
                sev = int(item.get("severity") or 0)
            except ValueError:
                sev = 0
            if sev == 0:
                continue
            band, base_w = _SEV_MAP.get(sev, ("info", 0.0))
            cvss = _cvss(item)
            weight = max(cvss or 0.0, base_w) or base_w

            plugin_name = item.get("pluginName") or ""
            port = item.get("port") or "0"
            proto = item.get("protocol") or "tcp"
            # Structured port for the Active-funnel import; (proto,port) de-dupe collapses the
            # many ReportItems that share one port into a single row. Port "0" = host-level item.
            if port != "0":
                try:
                    t.add_port(int(port), proto, item.get("svc_name") or "")
                except (TypeError, ValueError):
                    pass
            cve = _child_text(item, "cve")
            exploit_available = _child_text(item, "exploit_available").lower() == "true"
            exploited_malware = _child_text(item, "exploited_by_malware").lower() == "true"

            # Bump when there's a real-world exploit — those move first in engagements.
            if exploited_malware:
                weight += 6.0
                band = "critical"
            elif exploit_available:
                weight += 3.0
                if band in ("low", "medium"):
                    band = "high"

            head = f"{plugin_name}" if plugin_name else f"pluginID {item.get('pluginID', '?')}"
            parts = [head]
            if cve:
                parts.append(cve.split(",")[0].strip())
            if port and port != "0":
                parts.append(f"{port}/{proto}")
            if cvss is not None:
                parts.append(f"CVSS {cvss:.1f}")
            if exploited_malware:
                parts.append("in-the-wild")
            elif exploit_available:
                parts.append("public exploit")

            t.add(" · ".join(parts), round(weight, 1), band)
            total_items += 1
            if band == "critical":
                critical_items += 1
                t.tag("known-cve-critical")
            if exploit_available or exploited_malware:
                exploit_items += 1
                t.tag("known-exploit")

        if t.reasons:
            targets.append(t)

    stats["nessus_hosts"] = stats.get("nessus_hosts", 0) + total_hosts
    stats["nessus_items"] = stats.get("nessus_items", 0) + total_items
    stats["nessus_critical"] = stats.get("nessus_critical", 0) + critical_items
    stats["nessus_exploit_available"] = stats.get("nessus_exploit_available", 0) + exploit_items
