"""cloud-enum multi-cloud (AWS/Azure/GCP) asset-exposure discovery.

Behavior-level tests: binary gating, keyword derivation, JSON-logfile parsing,
graceful timeout, and registry presence. The real binary and network are never
touched — the asyncio subprocess is mocked and writes a canned JSON logfile.
"""
import asyncio
import json

import pytest

from src.osint import passive


class _FakeProc:
    def __init__(self):
        self.returncode = 0

    async def communicate(self):
        return b"", b""

    def kill(self):
        pass


# --- keyword derivation ---------------------------------------------------

def test_cloud_enum_keyword_strips_www_and_tld():
    assert passive._cloud_enum_keyword("https://www.acme.com/x") == "acme"
    assert passive._cloud_enum_keyword("acme-corp.co.uk") == "acme-corp"
    assert passive._cloud_enum_keyword("") == ""               # nothing to key off → empty


# --- JSON logfile parsing -------------------------------------------------

def test_cloud_enum_parse_maps_public_and_protected():
    text = "\n".join([
        "#### CLOUD_ENUM header ####",
        json.dumps({"platform": "aws", "msg": "Protected S3 Bucket",
                    "target": "http://acme.s3.amazonaws.com/", "access": "protected"}),
        json.dumps({"platform": "azure", "msg": "OPEN Azure Container",
                    "target": "https://acme.blob.core.windows.net/data", "access": "public"}),
        json.dumps({"platform": "gcp", "msg": "Open GCP Bucket",
                    "target": "https://storage.googleapis.com/acme-data", "access": "public"}),
        json.dumps({"platform": "aws", "msg": "dup",
                    "target": "http://acme.s3.amazonaws.com/", "access": "protected"}),  # deduped
        "garbage not json",
    ])
    finds, open_count = passive._cloud_enum_parse(text)

    urls = {f["url"] for f in finds}
    assert len(finds) == 3                       # dup dropped, header/garbage skipped
    assert "https://acme.blob.core.windows.net/data" in urls
    assert open_count == 2                        # the two public ones
    az = next(f for f in finds if f["platform"] == "azure")
    assert az["access"] == "public"
    aws = next(f for f in finds if f["platform"] == "aws")
    assert aws["access"] == "protected"


# --- binary gating --------------------------------------------------------

@pytest.mark.asyncio
async def test_cloud_enum_not_installed_is_noop(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: None)

    result = await passive.cloud_enum_scan("acme.com")

    assert result == {"installed": False, "findings": [], "open_count": 0, "keyword": ""}


# --- integration: subprocess writes the JSON logfile ----------------------

@pytest.mark.asyncio
async def test_cloud_enum_scan_reads_logfile(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: "/usr/bin/cloud_enum")
    canned = "\n".join([
        "#### header ####",
        json.dumps({"platform": "azure", "msg": "OPEN Azure Blob",
                    "target": "https://acme.blob.core.windows.net/x", "access": "public"}),
        json.dumps({"platform": "aws", "msg": "Protected S3 Bucket",
                    "target": "http://acme.s3.amazonaws.com/", "access": "protected"}),
    ])

    def _exec(*a, **k):
        # cloud-enum writes JSON to the path after '-l'
        log_path = a[a.index("-l") + 1]
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(canned)
        return _async_return(_FakeProc())
    monkeypatch.setattr(passive.asyncio, "create_subprocess_exec", _exec)

    result = await passive.cloud_enum_scan("acme.com")

    assert result["installed"] is True
    assert result["keyword"] == "acme"
    assert len(result["findings"]) == 2
    assert result["open_count"] == 1
    platforms = {f["platform"] for f in result["findings"]}
    assert platforms == {"azure", "aws"}


@pytest.mark.asyncio
async def test_cloud_enum_timeout_is_graceful(monkeypatch):
    monkeypatch.setattr(passive.cloud_enum.shutil, "which", lambda _b: "/usr/bin/cloud_enum")

    async def _boom(coro=None, *a, **k):
        if hasattr(coro, "close"):
            coro.close()
        raise asyncio.TimeoutError()

    monkeypatch.setattr(passive.asyncio, "wait_for", _boom)
    monkeypatch.setattr(passive.asyncio, "create_subprocess_exec",
                        lambda *a, **k: _async_return(_FakeProc()))

    result = await passive.cloud_enum_scan("acme.com")

    # A timeout is non-fatal: cloud-enum's partial logfile (empty here) is parsed.
    assert result["installed"] is True
    assert result["findings"] == []
    assert "error" not in result


# --- registry presence ----------------------------------------------------

def test_cloud_enum_registered_and_passive():
    from src.tools import registry
    from src.api.routes import tools as tools_route

    registry.load_all("tools")
    tool = registry.get_tool("cloud-enum")
    assert tool is not None
    assert tool.binary == "cloud_enum"
    assert tools_route._CATEGORY.get("cloud-enum") == "Cloud Penetration Testing"
    assert "cloud-enum" in tools_route._PASSIVE_TOOLS


# --- helper ---------------------------------------------------------------

def _async_return(value):
    async def _coro():
        return value
    return _coro()
