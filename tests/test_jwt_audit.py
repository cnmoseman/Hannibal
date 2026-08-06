"""JWT / OAuth auditor (Discover dev-oauth-jwt-scanner, reimplemented native).

JWT analysis is pure/local (no signature verification — decode + audit + forge attack
variants). OAuth discovery uses an injected fetch so no network is touched.
"""
from __future__ import annotations

import json
import time

from src.webscan import jwt_audit as J


def _tok(header: dict, payload: dict, sig: str = "sig") -> str:
    return (J.b64url_encode(json.dumps(header)) + "."
            + J.b64url_encode(json.dumps(payload)) + "." + sig)


# ---- decode -------------------------------------------------------------------
def test_decode_valid_token():
    t = _tok({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "user"})
    dec = J.decode_jwt(t)
    assert dec is not None
    header, payload = dec
    assert header["alg"] == "HS256" and payload["role"] == "user"


def test_decode_rejects_non_jwt():
    assert J.decode_jwt("not.a.jwt!!!") is None
    assert J.decode_jwt("only.twoparts") is None


# ---- header audit -------------------------------------------------------------
def test_audit_header_flags_alg_none():
    issues = J.audit_header({"alg": "none"})
    assert any("none" in i.lower() for i in issues)


def test_audit_header_flags_kid_injection_candidate():
    issues = J.audit_header({"alg": "HS256", "kid": "key1"})
    assert any("kid" in i.lower() for i in issues)


def test_audit_header_clean_hs256():
    assert J.audit_header({"alg": "HS256"}) == []


# ---- claims audit -------------------------------------------------------------
def test_audit_claims_flags_missing_exp():
    issues = J.audit_claims({"sub": "1", "iat": int(time.time())})
    assert any("exp" in i.lower() for i in issues)


def test_audit_claims_flags_long_expiry():
    now = int(time.time())
    issues = J.audit_claims({"iat": now, "exp": now + 7 * 86400})
    assert any("expir" in i.lower() for i in issues)


def test_audit_claims_flags_sensitive_data():
    issues = J.audit_claims({"exp": int(time.time()) + 60, "password": "hunter2"})
    assert any("sensitive" in i.lower() for i in issues)


def test_audit_claims_flags_privilege_claim():
    issues = J.audit_claims({"exp": int(time.time()) + 60, "role": "user", "isAdmin": False})
    assert any("privilege" in i.lower() for i in issues)


# ---- forge attack variants ----------------------------------------------------
def test_forge_produces_alg_none_token_decoding_to_same_payload():
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"sub": "1", "role": "admin"}
    forged = J.forge_tokens(header, payload)
    assert forged, "expected at least one forged variant"
    sample = next(iter(forged.values()))
    dec = J.decode_jwt(sample)
    assert dec is not None
    fheader, fpayload = dec
    assert fheader["alg"].lower() == "none"
    assert fpayload == payload  # payload preserved for the forgery


def test_audit_token_combines_and_summarizes():
    t = _tok({"alg": "none"}, {"sub": "1", "role": "admin", "password": "x"})
    res = J.audit_token(t)
    assert res.valid is True
    assert len(res.issues) >= 2
    assert "issue" in res.summary().lower()


# ---- OAuth discovery (injected fetch) -----------------------------------------
async def test_discover_oauth_parses_metadata():
    meta = json.dumps({
        "authorization_endpoint": "https://target.local/oauth/authorize",
        "token_endpoint": "https://target.local/oauth/token",
    })

    async def fake_get(url):
        if url.endswith(".well-known/openid-configuration"):
            return 200, {"content-type": "application/json"}, meta
        return 404, {}, ""

    found = await J.discover_oauth("https://target.local", get=fake_get)
    assert found
    url, endpoints = found[0]
    assert endpoints.get("token_endpoint", "").endswith("/oauth/token")


async def test_discover_oauth_clean_when_nothing():
    async def fake_get(url):
        return 404, {}, ""

    assert await J.discover_oauth("https://target.local", get=fake_get) == []
