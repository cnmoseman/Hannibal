"""Recon coverage gaps ported from reconftw: GitHub OSINT, M365 tenant map, OTX URLs."""
from __future__ import annotations

import asyncio

import pytest

from src.osint import passive


class _Resp:
    def __init__(self, status=200, text="", json_data=None):
        self.status_code = status
        self._text = text
        self._json = json_data if json_data is not None else {}

    @property
    def text(self):
        return self._text

    def json(self):
        return self._json


def _fake_client(handler):
    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, **kw):
            return handler(url, kw)
    return lambda *a, **k: _Client()


def _run(coro):
    return asyncio.run(coro)


def test_github_osint_needs_token():
    # No token configured → inert (no network).
    assert _run(passive.github_osint("example.com")) == {"configured": False}


def test_trufflehog_skips_when_binary_absent(monkeypatch):
    # No trufflehog on PATH → best-effort no-op, never raises.
    monkeypatch.setattr(passive.web_intel.shutil, "which", lambda name: None)
    assert _run(passive._trufflehog_repos(["org/a", "org/b"], "tok")) == []


def test_trufflehog_caps_repo_count(monkeypatch):
    # More candidate repos than the cap → only _TRUFFLEHOG_MAX_REPOS are scanned.
    monkeypatch.setattr(passive.web_intel.shutil, "which", lambda name: "/usr/bin/trufflehog")
    scanned: list[str] = []

    class _Proc:
        async def communicate(self):
            return (b"", b"")

    async def _fake_exec(binary, *args, **kw):
        repo = next((a.split("=", 1)[1] for a in args if a.startswith("--repo=")), "")
        scanned.append(repo)
        return _Proc()

    monkeypatch.setattr(passive.web_intel.audit_exec, "create_subprocess_exec", _fake_exec)
    repos = [f"org/repo{i}" for i in range(10)]
    _run(passive._trufflehog_repos(repos, "tok"))
    assert len(scanned) == passive._TRUFFLEHOG_MAX_REPOS
    assert scanned == [f"https://github.com/{r}" for r in repos[:passive._TRUFFLEHOG_MAX_REPOS]]


def test_msftrecon_managed_tenant(monkeypatch):
    xml = ("<RealmInfo><NameSpaceType>Managed</NameSpaceType>"
           "<FederationBrandName>Contoso</FederationBrandName>"
           "<CloudInstanceName>microsoftonline.com</CloudInstanceName></RealmInfo>")
    oidc = {"issuer": "https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/v2.0"}

    def handler(url, kw):
        if "getuserrealm" in url:
            return _Resp(200, text=xml)
        return _Resp(200, json_data=oidc)
    monkeypatch.setattr(passive.web_intel.httpx, "AsyncClient", _fake_client(handler))

    out = _run(passive.msftrecon("contoso.com"))
    assert out["uses_m365"] is True
    assert out["namespace_type"] == "Managed"
    assert out["federation"] == "managed (cloud auth)"
    assert out["tenant_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert out["federation_brand"] == "Contoso"


def test_msftrecon_not_m365(monkeypatch):
    xml = "<RealmInfo><NameSpaceType>Unknown</NameSpaceType></RealmInfo>"
    monkeypatch.setattr(passive.web_intel.httpx, "AsyncClient", _fake_client(lambda u, k: _Resp(200, text=xml)))
    out = _run(passive.msftrecon("example.com"))
    assert out["uses_m365"] is False


def test_otx_urls(monkeypatch):
    payload = {"url_list": [{"url": "https://example.com/a"}, {"url": "https://example.com/b"},
                            {"url": "https://example.com/a"}]}  # dup collapses
    monkeypatch.setattr(passive.web_intel.httpx, "AsyncClient", _fake_client(lambda u, k: _Resp(200, json_data=payload)))
    out = _run(passive.otx_urls("example.com"))
    assert out["count"] == 2
    assert "https://example.com/a" in out["urls"]


def test_otx_urls_rejects_ip():
    assert _run(passive.otx_urls("1.2.3.4")) == {"skipped": "needs a domain"}


def test_report_aggregates_github_msft_otx():
    import json
    from src.api.routes.report_full import _aggregate_findings
    events = [
        {"check": "github", "data": {"configured": True, "subdomains": ["dev.acme.com"],
                                     "endpoints": ["https://acme.com/api"],
                                     "secrets": [{"detector": "AWS", "repo": "acme/app",
                                                  "file": "cfg.py", "link": "https://x"}]}},
        {"check": "msft", "data": {"uses_m365": True, "tenant_id": "t-123",
                                   "federation": "managed (cloud auth)"}},
        {"check": "otx_urls", "data": {"urls": ["https://acme.com/old"], "count": 1}},
    ]
    a = _aggregate_findings([{"target": "acme.com", "findings_json": json.dumps(events)}])
    assert len(a["github_secrets"]) == 1 and a["github_secrets"][0]["detector"] == "AWS"
    assert "dev.acme.com" in a["subs"]                      # GitHub sub folded into subdomains
    assert a["msft"]["tenant_id"] == "t-123"
    assert "https://acme.com/old" in a["wayback"]["urls"]   # OTX folded into historical URLs
