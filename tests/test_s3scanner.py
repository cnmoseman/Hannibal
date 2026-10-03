"""S3Scanner open-cloud-bucket discovery (passive OSINT enrichment).

Behavior-level tests: binary gating, candidate-name generation, structured parse
of S3Scanner's JSONL (`.bucket.{name,region,exists,perm_*}`), graceful errors,
and registry presence. The real Go binary and network are never touched — the
asyncio subprocess is mocked.
"""
import asyncio
import json

import pytest

from src.osint import passive


class _FakeProc:
    """Stand-in for an asyncio subprocess whose stdout is canned JSONL."""
    def __init__(self, stdout: bytes):
        self._stdout = stdout
        self.returncode = 0

    async def communicate(self):
        return self._stdout, b""

    def kill(self):
        pass


def _bucket_line(name, region="us-east-1", exists=1, **perms):
    b = {"name": name, "region": region, "exists": exists,
         "perm_all_users_read": 0, "perm_all_users_write": 0,
         "perm_all_users_read_acl": 0, "perm_all_users_write_acl": 0,
         "perm_all_users_full_control": 0, "perm_auth_users_read": 0,
         "perm_auth_users_write": 0, "perm_auth_users_full_control": 0}
    b.update(perms)
    return json.dumps({"bucket": b})


# --- candidate generation -------------------------------------------------

def test_candidates_derive_from_domain():
    cands = passive._s3_candidates("https://www.acme.com/path")
    # bare label, dotless host, and a few common affixes are present
    assert "acme" in cands
    assert "acmecom" in cands
    assert "acme-backup" in cands or "acme-backups" in cands
    assert "acme-assets" in cands
    # all candidates are valid-ish S3 names (lowercase, >=3 chars, no spaces)
    assert all(c == c.lower() and len(c) >= 3 and " " not in c for c in cands)
    # www. prefix is stripped from the base label
    assert "www" not in cands


# --- binary gating --------------------------------------------------------

@pytest.mark.asyncio
async def test_s3scanner_not_installed_is_noop(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: None)

    result = await passive.s3scanner_scan("acme.com")

    assert result == {"installed": False, "buckets": [], "candidates_scanned": 0,
                      "open_count": 0}


# --- structured parse -----------------------------------------------------

@pytest.mark.asyncio
async def test_s3scanner_parses_open_buckets(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: "/usr/bin/s3scanner")
    out = "\n".join([
        _bucket_line("acme", exists=0),                       # does not exist → dropped
        _bucket_line("acme-assets", perm_all_users_read=1),   # public read
        _bucket_line("acme-backup", perm_all_users_write=1,
                     perm_all_users_full_control=1),          # public write + full control
        _bucket_line("acme-logs", perm_auth_users_read=1),    # any-AWS-account read
        _bucket_line("acme-prod"),                            # exists, fully locked down
        "not json garbage",                                   # ignored
    ]).encode()
    # s3scanner is run once per provider; only the AWS pass returns these buckets.
    def _exec(*a, **k):
        provider = a[a.index("-provider") + 1] if "-provider" in a else "aws"
        return _async_return(_FakeProc(out if provider == "aws" else b""))
    monkeypatch.setattr(passive.asyncio, "create_subprocess_exec", _exec)

    result = await passive.s3scanner_scan("acme.com")

    assert result["installed"] is True
    names = {b["name"]: b for b in result["buckets"]}
    assert "acme" not in names                      # non-existent dropped
    assert set(names) == {"acme-assets", "acme-backup", "acme-logs", "acme-prod"}
    assert names["acme-assets"]["provider"] == "aws"
    assert "public-read" in names["acme-assets"]["permissions"]
    assert names["acme-assets"]["open"] is True
    assert "public-write" in names["acme-backup"]["permissions"]
    assert "full-control" in names["acme-backup"]["permissions"]
    assert names["acme-backup"]["open"] is True
    # AuthenticatedUsers read is a finding but not "public" → not open
    assert names["acme-logs"]["permissions"] == ["auth-read"]
    assert names["acme-logs"]["open"] is False
    assert names["acme-prod"]["permissions"] == []     # exists, fully locked down
    assert names["acme-prod"]["open"] is False
    # open_count counts only publicly-exposed buckets (assets + backup)
    assert result["open_count"] == 2
    assert result["candidates_scanned"] > 0


@pytest.mark.asyncio
async def test_s3scanner_merges_multiple_providers(monkeypatch):
    """Each provider is swept in its own pass; results merge and are tagged with
    the provider they came from (AWS bucket + GCP bucket both surface)."""
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: "/usr/bin/s3scanner")
    per_provider = {
        "aws": _bucket_line("acme-assets", perm_all_users_read=1).encode(),
        "gcp": _bucket_line("acme-data", region="", perm_all_users_read=1).encode(),
    }

    def _exec(*a, **k):
        provider = a[a.index("-provider") + 1] if "-provider" in a else ""
        return _async_return(_FakeProc(per_provider.get(provider, b"")))
    monkeypatch.setattr(passive.asyncio, "create_subprocess_exec", _exec)

    result = await passive.s3scanner_scan("acme.com")

    tagged = {(b["provider"], b["name"]) for b in result["buckets"]}
    assert ("aws", "acme-assets") in tagged
    assert ("gcp", "acme-data") in tagged
    assert result["open_count"] == 2


@pytest.mark.asyncio
async def test_s3scanner_timeout_is_graceful(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: "/usr/bin/s3scanner")

    async def _boom(coro=None, *a, **k):
        if hasattr(coro, "close"):      # tidy up the un-awaited communicate() coroutine
            coro.close()
        raise asyncio.TimeoutError()

    monkeypatch.setattr(passive.asyncio, "wait_for", _boom)
    monkeypatch.setattr(passive.asyncio, "create_subprocess_exec",
                        lambda *a, **k: _async_return(_FakeProc(b"")))

    result = await passive.s3scanner_scan("acme.com")

    assert result["installed"] is True
    assert "error" in result
    assert result["buckets"] == []


# --- registry presence ----------------------------------------------------

def test_s3scanner_registered_in_tool_registry():
    from src.tools import registry

    registry.load_all("tools")
    tool = registry.get_tool("s3scanner")
    assert tool is not None
    assert tool.binary == "s3scanner"
    assert tool.stage == "recon"
    assert tool.tier == 1


def test_s3scanner_categorized_as_active_cloud_tool():
    from src.api.routes import tools as tools_route

    assert tools_route._CATEGORY.get("s3scanner") == "Cloud Penetration Testing"
    # Active recon: it actively probes AWS for candidate buckets (name-guessing),
    # so it is NOT tagged passive (unlike pure-OSINT pulls like shodan/subfinder).
    assert "s3scanner" not in tools_route._PASSIVE_TOOLS


# --- helper ---------------------------------------------------------------

def _async_return(value):
    async def _coro():
        return value
    return _coro()
