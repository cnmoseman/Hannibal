"""JWT / OAuth auditor — reimplemented from leebaird/discover's dev-oauth-jwt-scanner
(MIT) as a native, testable module.

JWT analysis is purely local (no signature verification): decode the header/payload,
audit for weak algorithms / key handling / claim hygiene / sensitive or privilege data,
and forge ready-to-try attack variants (alg=none). OAuth checks discover the provider's
.well-known metadata and authorization/token endpoints.

All checks are read-only (decode locally; GET .well-known) — Tier 1 / vuln_scan stage.
Invoked by the autopilot as ``hannibal-jwtscan <jwt-or-url>``.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import json
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional
from urllib.parse import urlsplit

from src.osint import http_client

_SENSITIVE_KEYS = ("password", "passwd", "pwd", "secret", "api_key", "apikey",
                   "private_key", "ssn", "credit_card", "creditcard", "card_number")
_PRIVILEGE_KEYS = ("role", "roles", "admin", "isadmin", "is_admin", "scope",
                   "scopes", "groups", "privilege", "privileges", "permissions")
_REGISTERED_CLAIMS = ("exp", "nbf", "iat", "aud")
_DAY = 86400
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d[ -]?){13,16}\b")

OAUTH_WELLKNOWN_PATHS = [
    ".well-known/openid-configuration",
    ".well-known/oauth-authorization-server",
    "oauth/.well-known/openid-configuration",
    "oauth2/.well-known/openid-configuration",
]
_OAUTH_ENDPOINT_KEYS = ("issuer", "authorization_endpoint", "token_endpoint",
                        "userinfo_endpoint", "jwks_uri", "registration_endpoint")

# get(url) -> (status, headers_lowercased, text). Injected for tests.
Fetch = Callable[[str], Awaitable[tuple[int, dict, str]]]


# ---- base64url ----------------------------------------------------------------
def b64url_encode(data: str) -> str:
    return base64.urlsafe_b64encode(data.encode()).decode().rstrip("=")


def b64url_decode(segment: str) -> str:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad).decode("utf-8", errors="replace")


# ---- JWT ----------------------------------------------------------------------
def decode_jwt(token: str) -> Optional[tuple[dict, dict]]:
    """Decode a JWT's header + payload (no signature verification). None if malformed."""
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except (ValueError, binascii.Error):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def audit_header(header: dict) -> list[str]:
    issues: list[str] = []
    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or alg == "":
        issues.append("header alg=none / missing — signature can be stripped (critical)")
    elif alg.lower() in ("hs1", "rs1"):
        issues.append(f"weak signing algorithm: {alg}")
    if "kid" in header:
        issues.append(f"kid present ({header['kid']!r}) — test for path-traversal / SQLi key injection")
    if alg.lower().startswith("rs"):
        issues.append(f"asymmetric alg {alg} — test RS→HS algorithm-confusion (sign with the public key as HMAC secret)")
    return issues


def audit_claims(payload: dict) -> list[str]:
    issues: list[str] = []
    for claim in _REGISTERED_CLAIMS:
        if claim not in payload:
            issues.append(f"missing registered claim: {claim}")
    exp, iat = payload.get("exp"), payload.get("iat")
    if isinstance(exp, (int, float)):
        base = iat if isinstance(iat, (int, float)) else time.time()
        if exp - base > _DAY:
            hrs = int((exp - base) / 3600)
            issues.append(f"long token expiry (~{hrs}h) — large replay window")
    # Sensitive data in the (base64, not encrypted) payload.
    for key, val in payload.items():
        if str(key).lower() in _SENSITIVE_KEYS:
            issues.append(f"sensitive data in payload: claim '{key}'")
        elif isinstance(val, str) and (_SSN_RE.search(val) or _CC_RE.search(val)):
            issues.append(f"sensitive data pattern (SSN/PAN) in claim '{key}'")
    # Privilege claims — tamper candidates.
    priv = [k for k in payload if str(k).lower() in _PRIVILEGE_KEYS]
    if priv:
        issues.append("privilege claim(s) present (tamper candidate): " + ", ".join(priv))
    return issues


def forge_tokens(header: dict, payload: dict) -> dict[str, str]:
    """Build ready-to-try alg=none forgeries (unsigned) preserving the payload."""
    forged: dict[str, str] = {}
    for alg in ("none", "None", "NONE", "nOnE"):
        h = {**header, "alg": alg}
        forged[f"alg-{alg}"] = b64url_encode(json.dumps(h)) + "." + b64url_encode(json.dumps(payload)) + "."
    return forged


@dataclass
class JwtAudit:
    valid: bool
    header: dict = field(default_factory=dict)
    payload: dict = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)
    forged: dict[str, str] = field(default_factory=dict)

    def summary(self) -> str:
        if not self.valid:
            return "[JWT] not a decodable JWT"
        if not self.issues:
            return f"[JWT] alg={self.header.get('alg')} — no issues found"
        lines = [f"[JWT] alg={self.header.get('alg')} — {len(self.issues)} issue(s):"]
        lines += [f"  - {i}" for i in self.issues]
        if self.forged:
            lines.append("  forged alg=none token to try:")
            lines.append("    " + next(iter(self.forged.values())))
        return "\n".join(lines)


def audit_token(token: str) -> JwtAudit:
    dec = decode_jwt(token)
    if dec is None:
        return JwtAudit(valid=False)
    header, payload = dec
    issues = audit_header(header) + audit_claims(payload)
    return JwtAudit(valid=True, header=header, payload=payload,
                    issues=issues, forged=forge_tokens(header, payload))


def looks_like_jwt(s: str) -> bool:
    return decode_jwt(s) is not None


# ---- OAuth --------------------------------------------------------------------
def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def parse_oauth_metadata(text: str) -> dict:
    """Extract known OAuth/OIDC endpoint URLs from a .well-known metadata document."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in _OAUTH_ENDPOINT_KEYS if isinstance(data.get(k), str)}


async def _default_get(url: str) -> tuple[int, dict, str]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        low = {k.lower(): v for k, v in r.headers.items()}
        return r.status_code, low, r.text[:20000]


async def discover_oauth(base_url: str, *, get: Optional[Fetch] = None) -> list[tuple[str, dict]]:
    """Probe well-known OAuth/OIDC metadata paths; return (url, parsed endpoints) for hits."""
    fetch = get or _default_get
    found: list[tuple[str, dict]] = []
    for path in OAUTH_WELLKNOWN_PATHS:
        url = _join(base_url, path)
        try:
            status, _headers, text = await fetch(url)
        except Exception:
            continue
        if status == 200 and ("openid" in text.lower() or "endpoint" in text.lower() or "issuer" in text.lower()):
            found.append((url, parse_oauth_metadata(text)))
    return found


def oauth_summary(base_url: str, found: list[tuple[str, dict]]) -> str:
    host = urlsplit(base_url).netloc or base_url
    if not found:
        return f"[OAUTH] {host} — no OAuth/OIDC metadata found"
    lines = [f"[OAUTH] {host} — {len(found)} metadata endpoint(s):"]
    for url, eps in found:
        lines.append(f"  {url}")
        for k, v in eps.items():
            lines.append(f"    {k}: {v}")
    return "\n".join(lines)


# ---- CLI ----------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-jwtscan",
        description="Audit a JWT (local) or discover a target's OAuth/OIDC metadata.")
    ap.add_argument("target", help="a JWT string, or a URL/host to probe for OAuth metadata")
    args = ap.parse_args(argv)

    if looks_like_jwt(args.target):
        print(audit_token(args.target).summary())
        return 0

    url = args.target if "://" in args.target else "http://" + args.target
    try:
        found = asyncio.run(discover_oauth(url))
    except Exception as exc:  # noqa: BLE001 — CLI fails soft
        print(f"[OAUTH] error probing {url}: {exc}", file=sys.stderr)
        return 1
    print(oauth_summary(url, found))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
