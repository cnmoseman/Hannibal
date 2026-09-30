"""Unit tests for src.safeguards.redact.redact_command — the inline-secret masking applied to
the command before it is written to the audit trail (mirrors console/shared/redact.ts)."""
from src.safeguards.redact import redact_command


def test_masks_authorization_header_keeps_scheme():
    out = redact_command("curl -H 'Authorization: Bearer SECRET123' https://x")  # gitleaks:allow
    assert "SECRET123" not in out
    assert "Bearer ***" in out


def test_masks_curl_user_pass_keeps_user():
    out = redact_command("curl -u admin:hunter2 https://x")  # gitleaks:allow
    assert "hunter2" not in out
    assert "admin:***" in out


def test_masks_password_and_apikey_flags():
    out = redact_command("tool --password=p@ss --api-key SECRETKEY target")
    assert "p@ss" not in out and "SECRETKEY" not in out
    assert out.count("***") == 2


def test_masks_url_credentials_and_query_token():
    out = redact_command("curl 'https://user:tok@host/api?token=abc'")
    assert ":tok@" not in out and "token=abc" not in out
    assert "user:***@" in out and "token=***" in out


def test_leaves_benign_command_untouched():
    cmd = "nmap -sV -p 1-1000 10.0.0.1"
    assert redact_command(cmd) == cmd


def test_empty_is_safe():
    assert redact_command("") == ""
