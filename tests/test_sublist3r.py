"""sublist3r_scan — passive subdomain enumeration via sublist3r."""
import asyncio
from unittest.mock import AsyncMock, patch

from src.osint.passive import sublist3r_scan


def _mock_proc(stdout: bytes, returncode: int = 0):
    proc = AsyncMock()
    proc.communicate = AsyncMock(return_value=(stdout, b""))
    proc.kill = AsyncMock()
    proc.returncode = returncode
    return proc


def test_not_installed():
    with patch("shutil.which", return_value=None):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["installed"] is False
    assert r["subdomains"] == []


def test_parses_output():
    out = b"www.example.com\nmail.example.com\ndb.example.com\n"
    proc = _mock_proc(out)
    with patch("shutil.which", return_value="/usr/bin/sublist3r"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["installed"] is True
    assert r["count"] == 3
    hosts = {s["host"] for s in r["subdomains"]}
    assert hosts == {"www.example.com", "mail.example.com", "db.example.com"}


def test_filters_out_of_scope():
    out = b"www.example.com\nevil.other.com\n"
    proc = _mock_proc(out)
    with patch("shutil.which", return_value="/usr/bin/sublist3r"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["count"] == 1
    assert r["subdomains"][0]["host"] == "www.example.com"


def test_dedupes():
    out = b"www.example.com\nwww.example.com\nWWW.EXAMPLE.COM\n"
    proc = _mock_proc(out)
    with patch("shutil.which", return_value="/usr/bin/sublist3r"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["count"] == 1


def test_timeout():
    async def _timeout(*a, **kw):
        raise asyncio.TimeoutError()
    with patch("shutil.which", return_value="/usr/bin/sublist3r"), \
         patch("asyncio.create_subprocess_exec", side_effect=_timeout):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["installed"] is True
    assert "timed out" in r.get("error", "")


def test_skips_banner_lines():
    out = (b"\n                 ____        _     _ _     _   _____\n"
           b"Enumerating subdomains now for example.com\n"
           b"www.example.com\napi.example.com\n")
    proc = _mock_proc(out)
    with patch("shutil.which", return_value="/usr/bin/sublist3r"), \
         patch("asyncio.create_subprocess_exec", return_value=proc):
        r = asyncio.run(sublist3r_scan("example.com"))
    assert r["count"] == 2
    hosts = {s["host"] for s in r["subdomains"]}
    assert hosts == {"www.example.com", "api.example.com"}
