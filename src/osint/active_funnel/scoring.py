"""Map a funnel node's fingerprint into the EASM scorer's signal dict, so the Select
stage prioritizes with the same explainable 0–100 model the report uses (Frogy/Orbis).

Pure: fingerprint data in → (score, breakdown) out. No I/O.
"""
from __future__ import annotations

from typing import Any

from src.osint.subdomain_cat import infer_role
from src.scoring.asset_score import score_asset

# Curated site types the operator can hand-assign when the AI can't see the
# screenshot or mislabels it. Order = dropdown order; "Other" (free text) is a
# UI affordance, not listed here. Each maps to the same EASM signal keys the
# auto-scorer uses, so a manual correction nudges Priority through the explainable
# model (unknown/free-text labels carry no signals — label only).
SITE_TYPES: tuple[str, ...] = (
    "Login Portal",
    "Admin Panel",
    "API / Service",
    "Dashboard (Kibana/Grafana)",
    "Marketing / Info",
    "File / Storage",
    "Dev / Staging",
    "Parked / Empty",
)

_OPERATOR_TYPE_SIGNALS: dict[str, tuple[str, ...]] = {
    "login portal": ("auth_identity", "high_value_login"),
    "admin panel": ("admin_tools", "high_value_login"),
    "api / service": ("api",),
    "dashboard (kibana/grafana)": ("admin_tools", "infra_interfaces"),
    "file / storage": ("infra_interfaces",),
    "dev / staging": ("staging",),
    "marketing / info": (),
    "parked / empty": (),
}

# subcat role → EASM sensitivity/exposure signal keys that role implies.
_ROLE_SIGNALS: dict[str, tuple[str, ...]] = {
    "non-prod environment": ("staging",),
    "admin interface": ("admin_tools", "admin_titles"),
    "authentication": ("auth_identity",),
    "dev/ops infrastructure": ("admin_tools", "infra_interfaces"),
    "api surface": ("api",),
    "database": ("infra_interfaces",),          # exposed DB / data-store interface
    "cloud storage": ("infra_interfaces",),   # exposed bucket / backup store
    "remote access": ("high_value_login",),
    "file services": ("infra_interfaces",),     # exposed FTP/SFTP/file server
    "mail": ("high_risk_vendor",),
    "content delivery": ("saas",),
    # "legacy" is a role/priority label only — no dedicated EASM signal (nothing to fake).
}


def signals_from_fingerprint(value: str, data: dict[str, Any]) -> dict[str, bool]:
    """Assemble the {signal_key: truthy} dict score_asset() wants from a node's
    liveness + fingerprint enrichment."""
    sig: dict[str, bool] = {}
    role, _prio = infer_role(value)
    for key in _ROLE_SIGNALS.get(role, ()):  # role-implied sensitivity/exposure
        sig[key] = True

    # Product fingerprints (Server banner / favicon / header / cookie) can imply roles the
    # hostname doesn't — e.g. a Vault favicon or an SVPNCOOKIE on an unnamed host. Additive
    # across all matches; a label-only fingerprint (role None) contributes nothing.
    for fp in (data.get("fingerprints") or []):
        for key in _ROLE_SIGNALS.get(fp.get("role"), ()):
            sig[key] = True

    # Site-type signal, additive on top of the auto-detected role. The operator's manual
    # override always wins; absent that, a CONFIDENT (applied) AI auto-type contributes.
    # A low-confidence AI guess is shown in the UI but carries no score signal.
    op_type = (data.get("operator_type") or "").strip().lower()
    ai = data.get("ai_type") or {}
    ai_type = (ai.get("type") or "").strip().lower() if (isinstance(ai, dict) and ai.get("applied")) else ""
    for key in _OPERATOR_TYPE_SIGNALS.get(op_type or ai_type, ()):
        sig[key] = True

    scheme = data.get("scheme") or "https"
    status = data.get("http_status")
    if data.get("login_panel"):
        sig["http_login" if scheme == "http" else "https_auth"] = True
    if status == 403:
        sig["http_403"] = True
    elif isinstance(status, int) and 500 <= status < 600:
        sig["http_5xx"] = True

    if data.get("server"):                     # a version-bearing banner discloses software
        sig["version_disclosure"] = True
    if not data.get("waf"):                     # nothing shielding the origin
        sig["unshielded_cdn"] = True

    tls = data.get("tls") or {}
    if tls.get("expired"):
        sig["expired_tls"] = True
    if tls.get("self_signed"):
        sig["self_signed"] = True
    if tls.get("protocol") in ("TLSv1", "TLSv1.1"):
        sig["tls10_11"] = True

    sec = data.get("security") or {}
    if sec.get("missing"):                      # analyze_security_headers → {"missing": [...]}
        sig["missing_sec_headers"] = True

    # Dangling-CNAME subdomain takeover (the takeover sweep writes node.data['takeover']).
    # A confirmed takeover is the single biggest Exposure signal; a 'potential' one (dangling
    # CNAME with no body fingerprint) weighs less and is never promoted to critical.
    tko = data.get("takeover") or {}
    conf = tko.get("confidence")
    if conf == "confirmed":
        sig["confirmed_takeover"] = True
    elif conf == "potential":
        sig["potential_takeover"] = True
    return sig


def score_node(value: str, data: dict[str, Any]) -> tuple[int, list[dict]]:
    """Score one funnel node 0–100 with the EASM model. Returns (total, breakdown)."""
    result = score_asset(signals_from_fingerprint(value, data))
    return result.total, result.breakdown
