"""Deep httpx tech-detect: JSONL parsing, tech merge/dedup, and best-effort subprocess."""
from __future__ import annotations

import asyncio

from src.osint.active_funnel import tech_detect


# ── JSONL parsing ──────────────────────────────────────────────────────────────

def test_parse_httpx_tech_pulls_tech_array_across_lines():
    text = (
        '{"url":"https://a.com","status_code":200,"tech":["nginx","PHP:8.1"]}\n'
        '{"url":"https://b.com","status_code":200,"tech":["WordPress"]}\n'
    )
    assert tech_detect._parse_httpx_tech(text) == ["nginx", "PHP:8.1", "WordPress"]


def test_parse_httpx_tech_tolerates_junk_and_missing_field():
    text = 'not json\n{"url":"https://a.com"}\n{"tech":"Apache"}\n\n'
    # bad line skipped, missing tech skipped, string tech coerced to a single-item list.
    assert tech_detect._parse_httpx_tech(text) == ["Apache"]


# ── merge/dedup ────────────────────────────────────────────────────────────────

def test_merge_tech_unions_case_insensitively_preserving_order():
    existing = ["nginx", "React"]
    extra = ["NGINX", "PHP", "react", "WordPress"]
    assert tech_detect.merge_tech(existing, extra) == ["nginx", "React", "PHP", "WordPress"]


def test_merge_tech_handles_none_and_blanks():
    assert tech_detect.merge_tech(None, None) == []
    assert tech_detect.merge_tech(["", "  "], ["nginx", ""]) == ["nginx"]


# ── best-effort subprocess ─────────────────────────────────────────────────────

def test_httpx_technologies_returns_empty_when_binary_missing(monkeypatch):
    monkeypatch.setattr(tech_detect, "_resolve_binary", lambda: None)
    assert asyncio.run(tech_detect.httpx_technologies("https://x.com")) == []


def test_httpx_technologies_returns_empty_for_blank_url(monkeypatch):
    monkeypatch.setattr(tech_detect, "_resolve_binary", lambda: "/usr/bin/httpx-toolkit")
    assert asyncio.run(tech_detect.httpx_technologies("")) == []


def test_httpx_technologies_parses_subprocess_output(monkeypatch):
    monkeypatch.setattr(tech_detect, "_resolve_binary", lambda: "/usr/bin/httpx-toolkit")

    class _FakeProc:
        returncode = 0

        async def communicate(self):
            return (b'{"url":"https://x.com","tech":["nginx","Cloudflare"]}\n', b"")

    async def _fake_exec(*cmd, **kw):
        return _FakeProc()

    monkeypatch.setattr(tech_detect.asyncio, "create_subprocess_exec", _fake_exec)
    got = asyncio.run(tech_detect.httpx_technologies("https://x.com"))
    assert got == ["nginx", "Cloudflare"]
