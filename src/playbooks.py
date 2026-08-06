"""Render engagement playbooks.

Loads the methodology template for an auto-engagement type (Web App / Pen Test /
Vuln Scan) and fills its {{placeholders}} with the config the user entered in the
Hannibal tab, producing the engagement-specific guide Hannibal follows.
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

_DIR = Path(__file__).resolve().parent.parent / "playbooks"
_FILES = {"webapp": "webapp.md", "pentest": "pentest.md", "vulnscan": "vulnscan.md"}
_LABELS = {"webapp": "Web App Test", "pentest": "Pen Test", "vulnscan": "Vuln Scan"}


def available_types() -> list[str]:
    return list(_FILES.keys())


def _bullets(items, empty: str = "(none)") -> str:
    rows = [str(i).strip() for i in (items or []) if str(i).strip()]
    return "\n".join(f"- {r}" for r in rows) if rows else empty


def _creds(creds) -> str:
    rows = []
    for c in creds or []:
        if not isinstance(c, dict):
            continue
        u = (c.get("username") or "").strip()
        p = (c.get("password") or "").strip()
        if u or p:
            rows.append(f"- {u or '(any)'} : {p or '(any)'}")
    return "\n".join(rows) if rows else "(none provided)"


def render_playbook(etype: str, config: dict) -> str:
    """Return the filled methodology template for `etype` using `config`."""
    etype = (etype or "").lower().strip()
    fname = _FILES.get(etype)
    if not fname:
        raise ValueError(f"unknown engagement type: {etype!r}")
    template = (_DIR / fname).read_text(encoding="utf-8")

    in_scope = config.get("in_scope") or []
    primary = (str(in_scope[0]).strip() if in_scope and str(in_scope[0]).strip()
               else "(no target set)")

    login_url = (config.get("login_url") or "").strip()
    parsed = urlparse(login_url) if login_url else None
    login_host = parsed.netloc if (parsed and parsed.netloc) else "<login-host>"
    login_path = (parsed.path or "/login") if (parsed and parsed.netloc) else "/login"

    bounds = config.get("bounds") or {}
    values = {
        "engagement_name": config.get("name") or "(unnamed)",
        "type_label": _LABELS.get(etype, etype),
        "objectives": (config.get("objectives") or "").strip() or "(none specified)",
        "intensity": str(bounds.get("intensity", "safe")),
        "max_minutes": str(bounds.get("max_minutes", 60)),
        "stop_on_critical": "yes" if bounds.get("stop_on_critical") else "no",
        "in_scope": _bullets(in_scope),
        "out_of_scope": _bullets(config.get("out_of_scope"), empty="(none specified)"),
        "primary_target": primary,
        "credentials": _creds(config.get("credentials")),
        "username_wordlist": config.get("username_wordlist") or "(none uploaded)",
        "password_wordlist": config.get("password_wordlist") or "(none uploaded)",
        "login_url": login_url or "(none)",
        "login_host": login_host,
        "login_path": login_path,
        "ad_domain": (config.get("ad_domain") or "").strip() or "(none specified)",
        "ports": (config.get("ports") or "").strip() or "top 1000 (default)",
        "authenticated": "yes" if config.get("authenticated") else "no",
    }
    out = template
    for k, v in values.items():
        out = out.replace("{{" + k + "}}", str(v))
    return out
