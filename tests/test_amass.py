"""amass_scan — passive subdomain enumeration via amass v5 (DB-backed)."""
import asyncio
import os
import os.path
import sqlite3
from unittest.mock import AsyncMock, patch

from src.osint.passive import amass_scan, _read_amass_db

_REAL = os.path.isfile


def _no_amass_lib(p):
    """Block /usr/lib/amass/amass so detection falls through to shutil.which, and
    treat the which-resolved binary (/usr/bin/amass) as present. This keeps the test
    hermetic: it must not depend on amass actually being installed on the host, which
    it is on Kali but not on CI runners."""
    if p == "/usr/lib/amass/amass":
        return False
    if p == "/usr/bin/amass":
        return True
    return _REAL(p)


def _mock_proc(returncode: int = 0):
    proc = AsyncMock()
    proc.wait = AsyncMock(return_value=returncode)
    proc.kill = AsyncMock()
    proc.returncode = returncode
    return proc


def _setup_db(tmp_path, fqdns: list[str]) -> str:
    """Create a minimal amass v5 asset.db with the given FQDNs."""
    db_path = str(tmp_path / "asset.db")
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE fqdn (id INTEGER PRIMARY KEY, fqdn TEXT)")
    for f in fqdns:
        conn.execute("INSERT INTO fqdn (fqdn) VALUES (?)", (f,))
    conn.commit()
    conn.close()
    return db_path


def test_amass_not_installed():
    with patch("shutil.which", return_value=None), \
         patch("os.path.isfile", side_effect=_no_amass_lib):
        r = asyncio.run(amass_scan("example.com"))
    assert r["installed"] is False
    assert r["subdomains"] == []


def test_amass_reads_db_after_enum(tmp_path):
    db_path = _setup_db(tmp_path, [
        "www.example.com", "mail.example.com", "db.example.com",
        "unrelated.other.com", "ns1.cloudflare.com",
    ])
    proc = _mock_proc()
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", return_value=proc), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        r = asyncio.run(amass_scan("example.com"))
    assert r["installed"] is True
    assert r["count"] == 3
    hosts = {s["host"] for s in r["subdomains"]}
    assert hosts == {"www.example.com", "mail.example.com", "db.example.com"}


def test_amass_filters_out_of_scope(tmp_path):
    db_path = _setup_db(tmp_path, [
        "www.example.com", "evil.other.com", "*.example.com",
    ])
    proc = _mock_proc()
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", return_value=proc), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        r = asyncio.run(amass_scan("example.com"))
    assert r["count"] == 1
    assert r["subdomains"][0]["host"] == "www.example.com"


def test_amass_dedupes(tmp_path):
    db_path = _setup_db(tmp_path, [
        "www.example.com", "www.example.com", "WWW.EXAMPLE.COM",
    ])
    proc = _mock_proc()
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", return_value=proc), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        r = asyncio.run(amass_scan("example.com"))
    assert r["count"] == 1


def test_amass_nonzero_exit_still_reads_db(tmp_path):
    """Even if amass exits non-zero, we still read whatever it stored in the DB."""
    db_path = _setup_db(tmp_path, ["partial.example.com"])
    proc = _mock_proc(returncode=1)
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", return_value=proc), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        r = asyncio.run(amass_scan("example.com"))
    assert r["installed"] is True
    assert r["count"] == 1
    assert r["subdomains"][0]["host"] == "partial.example.com"


def test_amass_times_out_kills_group_and_reads_partial(tmp_path, monkeypatch):
    """A hanging amass is bounded by the timeout: its process group is killed (no orphaned
    daemon) and the partial results already in the asset DB are still returned — never a
    forever-hang."""
    db_path = _setup_db(tmp_path, ["partial.example.com"])
    n = {"wait": 0}

    async def _wait():
        n["wait"] += 1
        if n["wait"] == 1:
            await asyncio.sleep(30)      # the enum hangs; the timeout must fire
        return -9                        # the post-kill reap returns at once

    proc = AsyncMock()
    proc.wait = _wait
    proc.returncode = None
    proc.pid = 4242
    killed = {}
    monkeypatch.setattr("src.osint.passive.subdomain_tools._AMASS_TIMEOUT", 0.05)
    monkeypatch.setattr("src.osint.passive.subdomain_tools._kill_process_group",
                        lambda p: killed.setdefault("hit", True))
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", return_value=proc), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        r = asyncio.run(amass_scan("example.com"))
    assert r["timed_out"] is True
    assert killed.get("hit") is True                       # process group was killed
    assert r["count"] == 1                                 # partial DB results still read
    assert r["subdomains"][0]["host"] == "partial.example.com"


def test_amass_total_failure():
    async def _fail(*a, **kw):
        raise OSError("no such file")
    with patch("shutil.which", return_value="/usr/bin/amass"), \
         patch("os.path.isfile", side_effect=_no_amass_lib), \
         patch("asyncio.create_subprocess_exec", side_effect=_fail):
        r = asyncio.run(amass_scan("example.com"))
    assert r["installed"] is True
    assert "error" in r
    assert r["count"] == 0


def test_amass_uses_real_binary_path(tmp_path):
    """When /usr/lib/amass/amass exists, it's used instead of the wrapper."""
    db_path = _setup_db(tmp_path, ["sub.example.com"])
    proc = _mock_proc()
    calls = []
    async def _capture(*args, **kw):
        calls.append(args)
        return proc
    with patch("os.path.isfile", return_value=True), \
         patch("asyncio.create_subprocess_exec", side_effect=_capture), \
         patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        asyncio.run(amass_scan("example.com"))
    assert calls[0][0] == "/usr/lib/amass/amass"


def test_read_amass_db_missing_file():
    """Returns empty list when the DB doesn't exist."""
    with patch("src.osint.passive.subdomain_tools._AMASS_DB", "/nonexistent/asset.db"):
        assert _read_amass_db("example.com") == []


def test_read_amass_db_direct(tmp_path):
    """The DB reader function works standalone."""
    db_path = _setup_db(tmp_path, [
        "a.example.com", "b.example.com", "example.com",
        "other.net", "sub.other.net",
    ])
    with patch("src.osint.passive.subdomain_tools._AMASS_DB", db_path):
        subs = _read_amass_db("example.com")
    hosts = {s["host"] for s in subs}
    assert hosts == {"a.example.com", "b.example.com", "example.com"}
