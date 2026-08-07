"""GoPhish integration — launch authorized phishing-simulation campaigns and pull
their results back into the engagement record.

This module is the integration boundary for phishing, and it re-enforces the
engagement authorization gate ([[phishing_gate]]): `launch_campaign` validates the
engagement's scope BEFORE any network call, so a campaign cannot run on an
unauthorized or wrong-type engagement even if this function is called directly.
It wires GoPhish; it never authors lure content — the approved pretext is supplied
by the operator under the engagement.

The HTTP client is key-gated (GoPhish base URL + API key from config/env). Without
configuration it is inert; tests inject a stand-in client.
"""
from __future__ import annotations

import logging
import os
from typing import Optional, Protocol

from src.safeguards import phishing_gate

log = logging.getLogger(__name__)


class PhishingNotAuthorized(Exception):
    """Raised when a campaign launch is attempted on an engagement that fails the
    phishing authorization gate (wrong engagement type or missing artifacts)."""


class _CampaignClient(Protocol):
    def create_campaign(self, spec: dict) -> dict: ...


def launch_campaign(scope_json: dict, campaign_spec: dict, *, client: _CampaignClient) -> dict:
    """Launch a phishing-simulation campaign for an authorized engagement.

    Re-validates the engagement's phishing authorization first; on any violation it
    raises PhishingNotAuthorized and performs NO network call. Otherwise it delegates
    to the GoPhish client and returns the created campaign (incl. its GoPhish id).
    """
    errors = phishing_gate.require_authorized(scope_json)
    if errors:
        raise PhishingNotAuthorized("; ".join(errors))
    return client.create_campaign(campaign_spec)


def parse_results(raw: dict) -> dict:
    """Normalize a GoPhish campaign-summary payload into engagement metrics.

    GoPhish nests counters under `stats`; we surface a stable, tolerant shape and
    rename `email_reported` → `reported`. Missing fields default to 0.
    """
    stats = (raw or {}).get("stats") or {}

    def n(key: str) -> int:
        try:
            return int(stats.get(key) or 0)
        except (TypeError, ValueError):
            return 0

    return {
        "total": n("total"),
        "sent": n("sent"),
        "opened": n("opened"),
        "clicked": n("clicked"),
        "submitted_data": n("submitted_data"),
        "reported": n("email_reported"),
        "error": n("error"),
    }


# ── GoPhish HTTP client (key-gated; inert without config) ─────────────────────
# Best-effort against the documented GoPhish REST API; verify against your server
# before relying on it. Tests inject a stand-in, so this is not unit-tested live.

class GophishClient:
    """Thin GoPhish REST client. TLS verification is ON by default (audit H4); set
    verify_tls=False (config `gophish.verify_tls`) only for a trusted self-signed lab.
    The admin API key travels in the Authorization header, never the URL (audit H3)."""

    def __init__(self, base_url: str, api_key: str, *, verify_tls: bool = True):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.verify_tls = verify_tls

    def _url(self, path: str) -> str:
        return f"{self.base_url}/api/{path.lstrip('/')}"

    def _headers(self) -> dict:
        # In the Authorization header, NOT a query param — a key in the URL leaks into
        # server/proxy access logs and referer chains (audit H3, CWE-598).
        return {"Authorization": f"Bearer {self.api_key}"}

    def create_campaign(self, spec: dict) -> dict:
        import httpx
        r = httpx.post(self._url("campaigns/"), json=spec,
                       headers=self._headers(),
                       verify=self.verify_tls, timeout=30.0)
        r.raise_for_status()
        return r.json()

    def campaign_summary(self, campaign_id: int) -> dict:
        import httpx
        r = httpx.get(self._url(f"campaigns/{campaign_id}/summary"),
                      headers=self._headers(),
                      verify=self.verify_tls, timeout=30.0)
        r.raise_for_status()
        return r.json()


def client_from_config() -> Optional[GophishClient]:
    """Build a GophishClient from config/env, or None if unconfigured (inert)."""
    verify_tls = True
    try:
        from src.config import get_config
        cfg = getattr(get_config(), "gophish", None)
        base_url = getattr(cfg, "base_url", None) or os.environ.get("GOPHISH_BASE_URL", "")
        key_env = getattr(cfg, "api_key_env", "GOPHISH_API_KEY")
        verify_tls = bool(getattr(cfg, "verify_tls", True))
    except Exception:
        base_url, key_env = os.environ.get("GOPHISH_BASE_URL", ""), "GOPHISH_API_KEY"
    api_key = os.environ.get(key_env, "")
    if not (base_url and api_key):
        return None
    return GophishClient(base_url, api_key, verify_tls=verify_tls)
