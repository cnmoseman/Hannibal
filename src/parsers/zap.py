"""OWASP ZAP JSON/XML report parser — open-source web-app scanner findings.

ZAP can emit its scan report in JSON (`-J`), XML (`-x`), or Markdown (`-w`).
We handle both structured shapes. Each `alerts[*].instances[*]` becomes a
reason on the host that owns the URL; targets are `web-endpoint`. Severity
comes from ZAP's `risk` field (High/Medium/Low/Informational).

Detection:
- JSON: top-level has `"@programName": "ZAP"` (older) or `"site"` array whose
  elements carry `alerts` (newer default).
- XML: root `<OWASPZAPReport>`.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from src.parsers.common import Target


_SEV_ZAP: dict[str, tuple[float, str]] = {
    "high":            (25.0, "high"),
    "medium":          (12.0, "medium"),
    "low":             ( 3.0, "low"),
    "informational":   ( 0.5, "info"),
    "info":            ( 0.5, "info"),
}


def is_zap_json(parsed: Any) -> bool:
    if not isinstance(parsed, dict):
        return False
    if parsed.get("@programName") == "ZAP":
        return True
    site = parsed.get("site")
    if isinstance(site, list) and site:
        first = site[0]
        if isinstance(first, dict) and "alerts" in first:
            return True
    return False


def is_zap_xml(root: ET.Element) -> bool:
    return root.tag == "OWASPZAPReport"


def _host_of(url: str) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme:
        return f"{parts.scheme}://{parts.netloc}"
    return url


def _add_alert(t: Target, name: str, risk: str, uri: str, confidence: str = ""):
    weight, band = _SEV_ZAP.get((risk or "").lower(), (0.5, "info"))
    if confidence.lower() in ("low",):
        weight *= 0.5
        if band == "high":
            band = "medium"
        elif band == "medium":
            band = "low"
    head = name or "(unnamed alert)"
    if uri and uri not in head:
        head += f" · {uri}"
    t.add(f"ZAP · {head} · {risk or 'info'}", weight, band)

    # Tag by name for downstream ATT&CK routing.
    lname = (name or "").lower()
    if "sql injection" in lname:
        t.tag("web-sqli")
    elif "cross site scripting" in lname or "xss" in lname:
        t.tag("web-xss")
    elif "ssrf" in lname or "server side request forgery" in lname:
        t.tag("web-ssrf")
    elif "xxe" in lname or "external entity" in lname:
        t.tag("web-xxe")
    elif "path traversal" in lname or "lfi" in lname:
        t.tag("web-lfi")
    elif "remote code" in lname or "command injection" in lname:
        t.tag("web-rce")
    elif "authentication" in lname or "auth bypass" in lname:
        t.tag("web-auth-bypass")


def parse_zap_json(parsed: dict, targets: list[Target], stats: dict) -> None:
    by_host: dict[str, Target] = {}
    total = high = 0
    sites = parsed.get("site") or []
    if not isinstance(sites, list):
        return
    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or site.get("name") or "").strip()
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("alert") or alert.get("name") or "").strip()
            risk = str(alert.get("riskdesc") or alert.get("risk") or "").split(" ")[0].strip()
            confidence = str(alert.get("confidence") or "")
            instances = alert.get("instances") or [{"uri": site_name}]
            for inst in instances:
                if not isinstance(inst, dict):
                    continue
                uri = str(inst.get("uri") or site_name).strip()
                host = _host_of(uri) or site_name
                if not host:
                    continue
                t = by_host.setdefault(host, Target(name=host, ttype="web-endpoint", node_id=host))
                _add_alert(t, name, risk, uri, confidence)
                total += 1
                if risk.lower() == "high":
                    high += 1
    for t in by_host.values():
        if t.reasons:
            targets.append(t)
    stats["zap_alerts"] = stats.get("zap_alerts", 0) + total
    stats["zap_high"] = stats.get("zap_high", 0) + high


def parse_zap_xml(root: ET.Element, targets: list[Target], stats: dict) -> None:
    by_host: dict[str, Target] = {}
    total = high = 0
    for site in root.findall("site"):
        site_name = site.get("name") or ""
        for alert in site.findall(".//alertitem"):
            name = (alert.findtext("alert") or "").strip()
            risk = ((alert.findtext("riskdesc") or "").split(" ")[0]).strip()
            confidence = (alert.findtext("confidence") or "").strip()
            uris = [u.text.strip() for u in alert.findall("./instances/instance/uri") if u.text] \
                   or [(u.text or "").strip() for u in alert.findall("uri")] \
                   or [site_name]
            for uri in uris:
                host = _host_of(uri) or site_name
                if not host:
                    continue
                t = by_host.setdefault(host, Target(name=host, ttype="web-endpoint", node_id=host))
                _add_alert(t, name, risk, uri, confidence)
                total += 1
                if risk.lower() == "high":
                    high += 1
    for t in by_host.values():
        if t.reasons:
            targets.append(t)
    stats["zap_alerts"] = stats.get("zap_alerts", 0) + total
    stats["zap_high"] = stats.get("zap_high", 0) + high
