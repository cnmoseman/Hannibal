"""Server hygiene — end-of-life software + HTTPS→HTTP downgrade redirects."""
import asyncio

from src.osint.server_hygiene import (
    ServerHygiene,
    check,
    classify_response,
    detect_downgrade,
    detect_eol,
)


# ── EOL software ──────────────────────────────────────────────────────────────
def test_apache_22_is_eol():
    assert detect_eol("Apache/2.2.15 (CentOS)") is not None


def test_apache_24_is_supported():
    assert detect_eol("Apache/2.4.52 (Ubuntu)") is None


def test_php7_powered_by_is_eol():
    assert detect_eol("", "PHP/7.4.3") is not None


def test_php8_is_supported():
    assert detect_eol("", "PHP/8.2.10") is None


def test_iis_75_is_eol():
    assert detect_eol("Microsoft-IIS/7.5") is not None


def test_openssl_1x_embedded_is_eol():
    # multiple product tokens in one Server header; the OpenSSL one is dead
    assert detect_eol("Apache/2.4.52 (Ubuntu) OpenSSL/1.0.2k") is not None


def test_nginx_not_in_table_no_false_positive():
    assert detect_eol("nginx/1.18.0") is None


def test_versionless_server_is_safe():
    assert detect_eol("Apache") is None


# ── downgrade redirect ────────────────────────────────────────────────────────
def test_https_to_http_same_host_is_downgrade():
    assert detect_downgrade("https://x.example.com/", 301, "http://x.example.com/home") is True


def test_https_to_https_is_not_downgrade():
    assert detect_downgrade("https://x.example.com/", 302, "https://x.example.com/home") is False


def test_http_origin_is_not_downgrade():
    assert detect_downgrade("http://x.example.com/", 301, "http://x.example.com/home") is False


def test_relative_redirect_is_not_downgrade():
    assert detect_downgrade("https://x.example.com/", 301, "/home") is False


def test_non_redirect_status_is_not_downgrade():
    assert detect_downgrade("https://x.example.com/", 200, "http://x.example.com/") is False


# ── combined classifier ───────────────────────────────────────────────────────
def test_classify_flags_both():
    r = classify_response(url="https://x.example.com/", status=301,
                          headers={"server": "Apache/2.2.15",
                                   "location": "http://x.example.com/home"})
    assert "eol_servers" in r.signals and "downgrade_redirect" in r.signals


def test_classify_clean():
    r = classify_response(url="https://x.example.com/", status=200,
                          headers={"server": "nginx"})
    assert r.signals == frozenset()


# ── async check ───────────────────────────────────────────────────────────────
def test_check_injected_fetch():
    async def _fetch(url):
        return 301, {"server": "Microsoft-IIS/7.5", "location": "http://x.example.com/"}

    r = asyncio.run(check("https://x.example.com/", fetch=_fetch))
    assert isinstance(r, ServerHygiene)
    assert "eol_servers" in r.signals and "downgrade_redirect" in r.signals


def test_check_survives_error():
    async def _boom(url):
        raise RuntimeError("nope")

    r = asyncio.run(check("https://dead.example.com/", fetch=_boom))
    assert r.signals == frozenset()
