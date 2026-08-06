"""PingCastle XML (HealthCheck) parser — AD domain-config risk triage.

Reads PingCastle's `ad_hc_<domain>.xml` (HealthcheckData root). One Target per
domain, of type `ad-domain`; each RiskRule becomes one reason with weight from
PingCastle's own `Points` and its rule category (Anomalies/Trusts/PrivilegedAccounts/
StaleObjects) — complementing BloodHound's per-object view with a tenant-wide
health baseline.

Detection: XML root `<HealthcheckData>`. Not filename-based; PingCastle names
its output by domain so no stable extension pattern exists.
"""
from __future__ import annotations

from xml.etree import ElementTree as ET

from src.parsers.common import Target


# PingCastle rule categories → (band when Points is high, tag for ATT&CK routing).
_CATEGORY_TAG: dict[str, str] = {
    "Anomalies": "ad-anomaly",
    "Trusts": "ad-trust",
    "PrivilegedAccounts": "ad-privileged",
    "StaleObjects": "ad-stale",
}


def is_pingcastle(root: ET.Element) -> bool:
    return root.tag == "HealthcheckData"


def _text(el: ET.Element | None, tag: str) -> str:
    if el is None:
        return ""
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def _to_band(points: float) -> str:
    if points >= 40:
        return "critical"
    if points >= 25:
        return "high"
    if points >= 10:
        return "medium"
    return "low"


def parse_pingcastle(root: ET.Element, targets: list[Target], stats: dict) -> None:
    domain = _text(root, "DomainFQDN") or _text(root, "DomainNetBIOSName") or "AD Domain"
    global_score = _text(root, "GlobalScore")
    functional = _text(root, "DomainFunctionalLevel")

    t = Target(name=domain, ttype="ad-domain", node_id=domain)
    if global_score:
        try:
            gs = int(global_score)
            band = _to_band(float(gs))
            t.add(f"PingCastle Global Score: {gs} / 100", float(gs), band)
        except ValueError:
            pass
    if functional:
        t.add(f"Domain functional level: {functional}", 1, "low")

    total_rules = crit_rules = 0
    rules_container = root.find("RiskRules")
    if rules_container is not None:
        rules = rules_container.findall("HealthcheckRiskRule")
    else:
        rules = root.findall(".//HealthcheckRiskRule")
    for rule in rules:
        try:
            points = float(_text(rule, "Points") or 0)
        except ValueError:
            points = 0.0
        rationale = _text(rule, "Rationale") or _text(rule, "Model") or _text(rule, "RiskId")
        rid = _text(rule, "RiskId")
        category = _text(rule, "Category")
        if not rationale and not rid:
            continue
        head = rid or "rule"
        parts = [f"PingCastle {head}"]
        if category:
            parts.append(category)
        if rationale:
            parts.append(rationale if len(rationale) < 140 else rationale[:140] + "…")
        band = _to_band(points)
        # PingCastle points can be 0 (informational): keep the row but drop into low.
        weight = max(points, 1.0 if band == "low" else points)
        t.add(" · ".join(parts), weight, band)
        total_rules += 1
        if band == "critical":
            crit_rules += 1
        tag = _CATEGORY_TAG.get(category)
        if tag:
            t.tag(tag)

    if t.reasons:
        targets.append(t)

    stats["pingcastle_rules"] = stats.get("pingcastle_rules", 0) + total_rules
    stats["pingcastle_critical_rules"] = stats.get("pingcastle_critical_rules", 0) + crit_rules
