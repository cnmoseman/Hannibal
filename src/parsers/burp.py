"""Burp Suite XML issue export parser — web-app engagement findings.

Reads Burp's `Report → XML` export. One Target per host (`web-endpoint`); each
`<issue>` becomes a reason with band from Burp's `<severity>` (High/Medium/Low/
Information) and weight tuned to land a single High in the shared "high" band.

NULL-byte quirk: Burp preserves NULLs in the XML even though it strictly breaks
the spec (documented — the DefectDojo importer strips them). We pre-strip on
parse so Python's ElementTree accepts the file.
"""
from __future__ import annotations

from xml.etree import ElementTree as ET

from src.parsers.common import Target


_SEV_BURP: dict[str, tuple[float, str]] = {
    "high":         (25.0, "high"),
    "medium":       (12.0, "medium"),
    "low":          ( 3.0, "low"),
    "information":  ( 0.5, "info"),
    "info":         ( 0.5, "info"),
}


def is_burp(root: ET.Element) -> bool:
    return root.tag == "issues"


def strip_nulls(raw: bytes) -> bytes:
    """Burp keeps NULL bytes in HTTP request/response fields — strict XML parsers reject."""
    return raw.replace(b"\x00", b"")


def _text(el: ET.Element | None, tag: str) -> str:
    if el is None:
        return ""
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def parse_burp(root: ET.Element, targets: list[Target], stats: dict) -> None:
    by_host: dict[str, Target] = {}
    total = high_ct = 0

    for issue in root.findall("issue"):
        name = _text(issue, "name") or _text(issue, "type") or "(unnamed)"
        host = _text(issue, "host")           # e.g. https://target.com
        path = _text(issue, "path")           # e.g. /login
        severity = _text(issue, "severity").lower()
        conf = _text(issue, "confidence").lower()
        sn = _text(issue, "serialNumber")
        if not host:
            continue
        weight, band = _SEV_BURP.get(severity, (0.5, "info"))
        # Burp confidence lowers the effective severity when Tentative — mirrors the
        # scoring convention DefectDojo uses on import.
        if conf == "tentative":
            weight *= 0.5
            if band in ("high",):
                band = "medium"
            elif band in ("medium",):
                band = "low"

        t = by_host.get(host)
        if t is None:
            t = Target(name=host, ttype="web-endpoint", node_id=host)
            by_host[host] = t

        head = name
        if path:
            head += f" · {path}"
        if sn:
            head += f" · #{sn}"
        t.add(f"Burp · {head} · {severity or 'info'}", weight, band)
        total += 1
        if band == "high":
            high_ct += 1

        # Tag by finding-name so ATT&CK routing picks them up.
        lname = name.lower()
        if "sql" in lname:
            t.tag("web-sqli")
        elif "xss" in lname or "cross-site scripting" in lname:
            t.tag("web-xss")
        elif "ssrf" in lname or "server-side request" in lname:
            t.tag("web-ssrf")
        elif "xxe" in lname or "xml external entity" in lname:
            t.tag("web-xxe")
        elif "path traversal" in lname or "lfi" in lname:
            t.tag("web-lfi")
        elif "authentication" in lname or "auth bypass" in lname or "insecure direct" in lname:
            t.tag("web-auth-bypass")
        elif "remote code execution" in lname or "code injection" in lname:
            t.tag("web-rce")

    for t in by_host.values():
        if t.reasons:
            targets.append(t)

    stats["burp_issues"] = stats.get("burp_issues", 0) + total
    stats["burp_high"] = stats.get("burp_high", 0) + high_ct
    stats["burp_hosts"] = stats.get("burp_hosts", 0) + len(by_host)
