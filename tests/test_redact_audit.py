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


def test_masks_google_api_key_header():
    # Gemini echoes the key as an `x-goog-api-key:` header — mask it, not just the ?key=
    # URL form. (Bare `api-key:` is intentionally NOT a rule: it over-masks legit audit text.)
    g = redact_command("x-goog-api-key: AIzaSyFAKE123")  # gitleaks:allow
    assert "AIzaSyFAKE123" not in g and "***" in g


def test_curl_u_url_is_not_treated_as_credentials():
    # Regression: `-u "http://target"` must keep the URL (scheme:// is not user:pass).
    cmd = 'sqlmap -u "http://target.example.com/x?id=1"'
    out = redact_command(cmd)
    assert out == cmd
    assert "http:***" not in out


def test_curl_u_real_credentials_still_masked():
    out = redact_command("curl -u admin:hunter2 https://target")  # gitleaks:allow
    assert "hunter2" not in out and "admin:***" in out
    assert "https://target" in out  # trailing URL untouched


def test_unquoted_auth_header_does_not_swallow_following_url():
    # Regression: greedy value used to eat the trailing target URL.
    out = redact_command("curl -H Authorization: Bearer tok https://target")  # gitleaks:allow
    assert "tok" not in out.split("https://")[0]
    assert "Bearer ***" in out
    assert "https://target" in out


def test_cookie_header_masks_all_pairs():
    out = redact_command("curl -H 'Cookie: session=abc; csrf=xyz' https://target")
    assert "abc" not in out and "xyz" not in out
    assert "Cookie: ***" in out
    assert "https://target" in out


def test_unquoted_cookie_does_not_swallow_following_url():
    # Regression: a bare (unquoted) cookie must stop at whitespace, not eat the trailing URL.
    out = redact_command("curl -H Cookie:sid=1 https://target.example.com")
    assert "sid=1" not in out
    assert "Cookie:***" in out
    assert "https://target.example.com" in out


def test_leaves_benign_command_untouched():
    cmd = "nmap -sV -p 1-1000 10.0.0.1"
    assert redact_command(cmd) == cmd


def test_empty_is_safe():
    assert redact_command("") == ""
