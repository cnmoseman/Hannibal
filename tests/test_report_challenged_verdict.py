"""The anti-bot `challenged` verdict from content_harvest must reach the operator:
the OSINT report's Commands table surfaces it as a non-OK result instead of
silently reporting '0 emails, 0 social links' for a host it never actually read."""
from __future__ import annotations

from src.api.routes.report_full import _scan_cmd_result


def test_challenged_content_harvest_surfaces_as_warning():
    result, ok = _scan_cmd_result("content_harvest", {"challenged": True}, "ok")
    assert ok is False
    assert "challenge" in result.lower()
    assert "gowitness" in result.lower()


def test_normal_content_harvest_reports_counts():
    result, ok = _scan_cmd_result(
        "content_harvest", {"emails": ["a@b.com"], "social": ["x", "y"]}, "ok")
    assert ok is True
    assert result == "1 emails, 2 social links"
