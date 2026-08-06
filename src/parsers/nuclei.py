"""Nuclei JSONL output parser — web finding → target-ranked issues.

Reads the output of `nuclei -jsonl`. One line per finding. Group by host URL:
each host becomes one Target of type `web-endpoint`; each finding a reason.
Severity flows directly from `info.severity` (critical/high/medium/low/info).
Weight uses a fixed band since Nuclei's classifier is already CVSS-informed —
avoids double-counting when the same tool ships severity + tag noise.

Detection: JSONL peek; first non-blank line decodes to a dict with either
`template-id` (Nuclei ≤2.x) or `template_id` (Nuclei ≥3.x) or `info.severity`.
"""
from __future__ import annotations

import json

from src.parsers.common import Target


# Weights tuned so a single Nuclei critical/high hits the shared model's matching band
# (critical ≥40, high ≥25) — a real critical finding shouldn't sit at "medium" alongside
# stale-password rows just because the tag counts are different.
_SEV_WEIGHT: dict[str, tuple[float, str]] = {
    "critical": (40.0, "critical"),
    "high":     (25.0, "high"),
    "medium":   (15.0, "medium"),
    "low":      ( 3.0, "low"),
    "info":     ( 0.0, "info"),
    "unknown":  ( 1.0, "low"),
}


def _iter_jsonl(raw: bytes):
    """Yield decoded objects from JSONL bytes; malformed lines are skipped."""
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            yield json.loads(s)
        except json.JSONDecodeError:
            continue


def is_nuclei(raw: bytes) -> bool:
    """True if the first decodable JSONL row looks like a Nuclei finding."""
    for obj in _iter_jsonl(raw):
        if not isinstance(obj, dict):
            return False
        if "template-id" in obj or "template_id" in obj:
            return True
        info = obj.get("info")
        if isinstance(info, dict) and "severity" in info:
            return True
        return False
    return False


def parse_nuclei(raw: bytes, targets: list[Target], stats: dict) -> None:
    """Fold Nuclei JSONL findings into `targets`, one Target per host URL."""
    by_host: dict[str, Target] = {}
    total = crit = high = 0

    for obj in _iter_jsonl(raw):
        if not isinstance(obj, dict):
            continue
        host = obj.get("host") or obj.get("matched-at") or obj.get("matched_at") or ""
        if isinstance(host, list) and host:
            host = host[0]
        if not isinstance(host, str) or not host:
            continue
        info = obj.get("info") or {}
        if not isinstance(info, dict):
            info = {}
        sev = str(info.get("severity") or "unknown").lower()
        weight, band = _SEV_WEIGHT.get(sev, _SEV_WEIGHT["unknown"])
        name = str(info.get("name") or "").strip()
        template = str(obj.get("template-id") or obj.get("template_id") or "").strip()
        cve = ""
        cids = info.get("classification") or {}
        if isinstance(cids, dict):
            cve_ids = cids.get("cve-id") or cids.get("cve_id") or []
            if isinstance(cve_ids, list) and cve_ids:
                cve = str(cve_ids[0])
            elif isinstance(cve_ids, str):
                cve = cve_ids
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]

        t = by_host.get(host)
        if t is None:
            t = Target(name=host, ttype="web-endpoint", node_id=host)
            by_host[host] = t

        parts = []
        if name:
            parts.append(name)
        elif template:
            parts.append(template)
        else:
            parts.append("(unnamed finding)")
        if cve:
            parts.append(cve.upper())
        parts.append(f"nuclei/{sev}")
        t.add(" · ".join(parts), weight, band)

        # Tagging — feeds ATT&CK mapping in __init__._attack_for.
        for tag in ("cve", "rce", "sqli", "xss", "ssrf", "xxe", "lfi", "auth-bypass",
                    "exposed", "misconfig", "takeover"):
            if isinstance(tags, list) and tag in tags:
                t.tag(f"web-{tag}")
        if cve:
            t.tag("known-cve")
        if sev in ("critical", "high"):
            t.tag("nuclei-serious")

        total += 1
        if band == "critical":
            crit += 1
        elif band == "high":
            high += 1

    for h, t in by_host.items():
        if t.reasons:
            targets.append(t)

    stats["nuclei_findings"] = stats.get("nuclei_findings", 0) + total
    stats["nuclei_critical"] = stats.get("nuclei_critical", 0) + crit
    stats["nuclei_high"] = stats.get("nuclei_high", 0) + high
    stats["nuclei_hosts"] = stats.get("nuclei_hosts", 0) + len(by_host)
