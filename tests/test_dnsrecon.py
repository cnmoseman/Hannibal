"""dnsrecon_scan — standard DNS enumeration via dnsrecon -t std."""
import asyncio
import json
from unittest.mock import AsyncMock, patch

from src.osint.passive import dnsrecon_scan


def _mock_proc(stdout: bytes, returncode: int = 0):
    proc = AsyncMock()
    proc.communicate = AsyncMock(return_value=(stdout, b""))
    proc.kill = AsyncMock()
    proc.returncode = returncode
    return proc


def test_not_installed():
    with patch("shutil.which", return_value=None):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["installed"] is False
    assert r["subdomains"] == []


def test_parses_json_records():
    records = [
        {"name": "www.example.com", "address": "203.0.113.1", "type": "A"},
        {"name": "mail.example.com", "address": "203.0.113.2", "type": "A"},
        {"exchange": "mx.example.com", "type": "MX"},
        {"name": "_sip._tcp.example.com", "target": "sip.example.com", "type": "SRV"},
    ]
    proc = _mock_proc(json.dumps(records).encode())
    with patch("shutil.which", return_value="/usr/bin/dnsrecon"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["installed"] is True
    hosts = {s["host"] for s in r["subdomains"]}
    assert "www.example.com" in hosts
    assert "mail.example.com" in hosts
    assert "mx.example.com" in hosts
    assert "sip.example.com" in hosts
    www = next(s for s in r["subdomains"] if s["host"] == "www.example.com")
    assert www["ip"] == "203.0.113.1"


def test_filters_out_of_scope():
    records = [
        {"name": "www.example.com", "address": "203.0.113.1", "type": "A"},
        {"name": "ns1.cloudflare.com", "address": "1.1.1.1", "type": "NS"},
    ]
    proc = _mock_proc(json.dumps(records).encode())
    with patch("shutil.which", return_value="/usr/bin/dnsrecon"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["count"] == 1
    assert r["subdomains"][0]["host"] == "www.example.com"


def test_strips_trailing_dot():
    records = [{"name": "www.example.com.", "address": "203.0.113.1", "type": "A"}]
    proc = _mock_proc(json.dumps(records).encode())
    with patch("shutil.which", return_value="/usr/bin/dnsrecon"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["count"] == 1
    assert r["subdomains"][0]["host"] == "www.example.com"


def test_timeout():
    async def _timeout(*a, **kw):
        raise asyncio.TimeoutError()
    with patch("shutil.which", return_value="/usr/bin/dnsrecon"), \
         patch("asyncio.create_subprocess_exec", side_effect=_timeout):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["installed"] is True
    assert "timed out" in r.get("error", "")


def test_bad_json():
    proc = _mock_proc(b"not json at all")
    with patch("shutil.which", return_value="/usr/bin/dnsrecon"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(dnsrecon_scan("example.com"))
    assert r["installed"] is True
    assert r["count"] == 0
