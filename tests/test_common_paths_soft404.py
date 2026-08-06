"""common_paths soft-404 handling: on a catch-all site (returns success for any path) it
filters against a bogus-path baseline instead of reporting every path as a false positive."""
from __future__ import annotations

import asyncio

from src.osint import active


def _patch(monkeypatch, fetch):
    async def _warm(_client, _base):
        return ""
    monkeypatch.setattr("src.osint.active.http_client.warm_up", _warm)
    monkeypatch.setattr("src.osint.active._fetch_path", fetch)


def test_catch_all_site_is_suppressed_to_distinct_pages(monkeypatch):
    same = "X" * 800   # the uniform catch-all body every unknown path returns

    async def fetch(_client, _base, path, throttle=None, referer=""):
        if path == "/admin":       # a genuinely distinct page
            return {"path": path, "status": 200, "content": "ADMIN LOGIN " * 200}
        return {"path": path, "status": 200, "content": same}   # bogus + all others = catch-all

    _patch(monkeypatch, fetch)
    r = asyncio.run(active.common_paths("http://catchall.example.com"))
    assert r["catch_all"] is True
    assert [f["path"] for f in r["found"]] == ["/admin"]        # 28-of-28 noise suppressed


def test_normal_site_reports_only_real_hits(monkeypatch):
    async def fetch(_client, _base, path, throttle=None, referer=""):
        if path == "/robots.txt":
            return {"path": path, "status": 200, "content": "User-agent: *"}
        return {"path": path, "status": 404, "content": ""}     # bogus + others 404 (no catch-all)

    _patch(monkeypatch, fetch)
    r = asyncio.run(active.common_paths("http://normal.example.com"))
    assert r.get("catch_all") is not True
    assert [f["path"] for f in r["found"]] == ["/robots.txt"]
