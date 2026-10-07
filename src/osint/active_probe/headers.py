"""Security-header + cookie-flag analysis from an already-fetched response (pure, no requests)."""
from __future__ import annotations

import re
from typing import Mapping, Optional

# ── security headers (from an already-fetched response) ─────────────────────

# name → (human label, optional required-value substring)
_SEC_HEADERS: list[tuple[str, str, str]] = [
    ("strict-transport-security", "HSTS", ""),
    ("content-security-policy", "Content-Security-Policy", ""),
    ("x-frame-options", "X-Frame-Options", ""),
    ("x-content-type-options", "X-Content-Type-Options", "nosniff"),
    ("referrer-policy", "Referrer-Policy", ""),
    ("permissions-policy", "Permissions-Policy", ""),
]


def analyze_security_headers(headers: Mapping[str, str],
                             cookies: Optional[list[str]] = None) -> dict:
    """Grade the response's security headers and cookie flags. Pure — no requests.

    Returns {present:{label:value}, missing:[label], weak:[note], cookie_issues:[note],
             cors:str|None, grade:'A'..'F'}."""
    low = {str(k).lower(): str(v) for k, v in dict(headers).items()}
    present: dict[str, str] = {}
    missing: list[str] = []
    weak: list[str] = []

    for name, label, required in _SEC_HEADERS:
        if name in low:
            val = low[name]
            present[label] = val[:200]
            if required and required.lower() not in val.lower():
                weak.append(f"{label} is '{val[:60]}' (expected '{required}')")
        else:
            missing.append(label)

    # A permissive HSTS with a tiny/zero max-age is effectively absent.
    hsts = low.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts)
    if hsts and m and int(m.group(1)) < 86400:
        weak.append(f"HSTS max-age is low ({m.group(1)}s)")

    cors = low.get("access-control-allow-origin")
    if cors == "*":
        weak.append("CORS Access-Control-Allow-Origin is '*' (any origin)")

    cookie_issues: list[str] = []
    for raw in (cookies or []):
        name = raw.split("=", 1)[0].strip()
        flags = raw.lower()
        missing_flags = [f for f in ("secure", "httponly") if f not in flags]
        if "samesite" not in flags:
            missing_flags.append("samesite")
        if missing_flags:
            cookie_issues.append(f"cookie '{name}' missing: {', '.join(missing_flags)}")

    # Simple grade: start at A, drop a step per missing core header (capped at F).
    core_missing = sum(1 for lbl in ("HSTS", "Content-Security-Policy",
                                     "X-Frame-Options", "X-Content-Type-Options")
                       if lbl in missing)
    grade = "ABCDF"[min(core_missing, 4)]
    return {"present": present, "missing": missing, "weak": weak,
            "cookie_issues": cookie_issues, "cors": cors, "grade": grade}
