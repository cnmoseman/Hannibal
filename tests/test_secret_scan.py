"""Sensitive-information scanner (Discover dev-sensitive-scanner.sh, reimplemented native).

Pure pattern/redaction helpers are unit-tested; URL mode uses an injected request fn,
directory mode runs against a tmp tree. Matched secrets are always redacted.
"""
from __future__ import annotations

from src.webscan import secret_scan as S


def _cats(findings):
    return {f.category for f in findings}


# ---- pattern coverage ---------------------------------------------------------
def test_detects_aws_and_google_and_jwt():
    text = (
        "aws_key = 'AKIAIOSFODNN7EXAMPLE'\n"
        "google = AIza" + "a" * 35 + "\n"
        "token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF_-1234\n"
    )
    cats = _cats(S.scan_text(text))
    assert {"aws_access_key", "google_api_key", "jwt"} <= cats


def test_detects_private_key_db_string_and_generic_secret():
    text = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "DATABASE_URL=postgres://user:p@db.host:5432/app\n"
        'api_key="0123456789abcdef"\n'
    )
    cats = _cats(S.scan_text(text))
    assert {"private_key", "db_connection_string", "generic_secret"} <= cats


def test_detects_pii_cc_and_ssn():
    cats = _cats(S.scan_text("card 4111 1111 1111 1111 ssn 123-45-6789"))
    assert {"credit_card", "ssn"} <= cats


def test_clean_text_no_findings():
    assert S.scan_text("just some ordinary prose with no secrets") == []


def test_findings_are_redacted():
    f = S.scan_text("AKIAIOSFODNN7EXAMPLE")[0]
    assert "AKIAIOSFODNN7EXAMPLE" not in f.sample and "…" in f.sample


# ---- robots sensitive paths ---------------------------------------------------
def test_robots_sensitive_paths():
    robots = "User-agent: *\nDisallow: /admin/\nDisallow: /images/\nDisallow: /\n"
    assert S.robots_sensitive_paths(robots) == ["/admin/"]


# ---- directory mode -----------------------------------------------------------
def test_scan_dir_finds_and_skips_noise(tmp_path):
    (tmp_path / "app.py").write_text('aws = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    noise = tmp_path / ".git"
    noise.mkdir()
    (noise / "config").write_text('AKIAIOSFODNN7EXAMPLE', encoding="utf-8")
    res = S.scan_dir(str(tmp_path))
    locs = {f.location for f in res.findings}
    assert any("app.py" in loc for loc in locs)
    assert not any(".git" in loc for loc in locs)  # noise dir skipped


# ---- URL mode with injected request ------------------------------------------
async def test_scan_url_page_and_robots():
    async def fake(url):
        if url.endswith("/robots.txt"):
            return 200, "User-agent: *\nDisallow: /admin/\n"
        return 200, 'const key = "AIza' + "a" * 35 + '";'

    res = await S.scan_url("http://target.local/", request=fake)
    assert "google_api_key" in _cats(res.findings)
    assert res.sensitive_paths == ["/admin/"]
    assert "finding" in res.summary().lower()
