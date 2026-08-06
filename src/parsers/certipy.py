"""Certipy JSON parser — AD-CS certificate-template misconfigurations.

Reads `certipy find -json` output. Certipy's JSON isn't formally schematized;
the tool has emitted a few subtly different shapes across versions (top-level
`Certificate Templates` map, or nested inside a `find` object, with or without
the `[!] ` prefix on the Vulnerabilities key). This parser walks the tree
tolerantly: it looks for any dict whose key ends in `Certificate Templates`
and whose values carry a `Vulnerabilities` dict of `ESC1..ESC15` keys.

Each vulnerable template becomes one Target of type `cert-template` — ESC
findings are pre-auth → domain-admin territory, so every hit is `critical` and
tagged `ADCS-ESC*` so the shared ATT&CK mapper labels it T1649 (Steal or Forge
Authentication Certificates).
"""
from __future__ import annotations

import re
from typing import Any

from src.parsers.common import Target


_ESC_RE = re.compile(r"^ESC\d+$", re.IGNORECASE)
_TEMPLATE_KEY_RE = re.compile(r"Certificate Templates?$", re.IGNORECASE)


def is_certipy(parsed: Any) -> bool:
    """Match Certipy find/parse JSON by structure — a `Certificate Templates`
    (with or without a `[!] ` bracket prefix) map anywhere in the top two levels."""
    if not isinstance(parsed, dict):
        return False
    if _has_templates(parsed):
        return True
    for v in parsed.values():
        if isinstance(v, dict) and _has_templates(v):
            return True
    return False


def _has_templates(d: dict) -> bool:
    for k in d.keys():
        if _TEMPLATE_KEY_RE.search(_strip_prefix(k)):
            return True
    return False


def _strip_prefix(key: str) -> str:
    """Certipy prepends `[!] ` (alert) or `[+] ` (ok) to some section keys."""
    return re.sub(r"^\s*\[[!+*\-\.]\]\s*", "", key or "")


def _find_templates(parsed: dict) -> dict:
    """Return the map of {template-name: template-dict}."""
    for k, v in parsed.items():
        if _TEMPLATE_KEY_RE.search(_strip_prefix(k)) and isinstance(v, dict):
            return v
    for v in parsed.values():
        if isinstance(v, dict):
            for k2, v2 in v.items():
                if _TEMPLATE_KEY_RE.search(_strip_prefix(k2)) and isinstance(v2, dict):
                    return v2
    return {}


def _get_ci(d: dict, *keys: str) -> Any:
    """Case-insensitive dict lookup that also tolerates the `[!] ` prefix."""
    if not isinstance(d, dict):
        return None
    lowered = {_strip_prefix(k).lower(): v for k, v in d.items()}
    for key in keys:
        val = lowered.get(key.lower())
        if val is not None:
            return val
    return None


def _iter_esc(v_dict: dict):
    """Yield (esc_code, description) from a Vulnerabilities dict."""
    if not isinstance(v_dict, dict):
        return
    for k, v in v_dict.items():
        k2 = _strip_prefix(k)
        if _ESC_RE.match(k2):
            yield k2.upper(), (str(v) if v is not None else "")


def parse_certipy(parsed: Any, targets: list[Target], stats: dict) -> None:
    """Fold Certipy find JSON into `targets`. Each vulnerable template → 1 Target."""
    if not isinstance(parsed, dict):
        return
    tmpl_map = _find_templates(parsed)
    if not tmpl_map:
        return

    total_templates = 0
    total_esc = 0
    tmpl_with_vuln = 0

    for tmpl_name, tmpl in tmpl_map.items():
        # Certipy sometimes indexes templates by "0", "1"... with the real name inside.
        if not isinstance(tmpl, dict):
            continue
        display = str(_get_ci(tmpl, "Template Name", "TemplateName", "Name") or tmpl_name)
        total_templates += 1

        vulns = _get_ci(tmpl, "Vulnerabilities", "[!] Vulnerabilities") or {}
        esc_hits = list(_iter_esc(vulns))
        if not esc_hits:
            # Also try walking one level down (some versions nest under a Properties dict).
            for v in tmpl.values():
                if isinstance(v, dict):
                    esc_hits.extend(_iter_esc(_get_ci(v, "Vulnerabilities") or {}))
        if not esc_hits:
            continue

        tmpl_with_vuln += 1
        enabled = bool(_get_ci(tmpl, "Enabled"))
        cas = _get_ci(tmpl, "Certificate Authorities", "CAs") or []
        if isinstance(cas, str):
            cas = [cas]
        ca_str = ", ".join(str(c) for c in cas if c) if isinstance(cas, list) else str(cas)

        t = Target(name=display, ttype="cert-template", node_id=display)
        if ca_str:
            t.add(f"Published on CA: {ca_str}", 1, "low")
        if not enabled:
            t.add("Template is DISABLED — noted for lateral-movement mapping only",
                  0.5, "info")

        for code, desc in esc_hits:
            t.tag(f"ADCS-{code}")
            desc_short = (desc[:120] + "…") if len(desc) > 120 else desc
            label = desc_short or "no description provided by Certipy"
            # Weight 40 = shared "critical" band. ESC1..11 are pre-auth → domain admin
            # paths; ESC12+ typically domain admin from a lower-priv angle. All warrant
            # the critical band on their own — a scan-tool "medium" here would understate
            # the impact next to bloodhound's tier-0 findings.
            t.add(f"AD-CS {code} — {label}", 40, "critical")
            total_esc += 1

        # Enrollment principals: who can request this cert? A wildcard means any user.
        enroll = _get_ci(tmpl, "Enrollment Rights", "EnrollmentRights") or []
        if isinstance(enroll, str):
            enroll = [enroll]
        if isinstance(enroll, list) and enroll:
            head = ", ".join(str(x) for x in enroll[:3])
            more = "…" if len(enroll) > 3 else ""
            t.add(f"Enrollable by: {head}{more}", 2, "low")

        if t.reasons:
            targets.append(t)

    stats["certipy_templates"] = stats.get("certipy_templates", 0) + total_templates
    stats["certipy_vulnerable_templates"] = stats.get("certipy_vulnerable_templates", 0) + tmpl_with_vuln
    stats["certipy_esc_findings"] = stats.get("certipy_esc_findings", 0) + total_esc
