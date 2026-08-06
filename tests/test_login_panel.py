"""Login-panel / admin-interface detection — pure classifier + injected-fetch check."""
import asyncio

from src.osint.login_panel import (
    Detection,
    check,
    classify,
    extract_title,
    render,
)

_PW_FORM = '<form><input type="password" name="pass"></form>'


# ── title extraction ──────────────────────────────────────────────────────────
def test_extract_title():
    assert extract_title("<html><head><TITLE>Sign in</TITLE></head>") == "Sign in"


def test_extract_title_missing():
    assert extract_title("<html>no title here</html>") == ""


# ── SPA console detection (Kibana etc. render login in JS, no password in raw body) ──
def test_kibana_spa_flagged_by_product_title():
    # Kibana's server-rendered title is "Elastic" and its raw body is an empty JS shell —
    # no password field, no /login path. It must still be caught as an admin auth surface.
    d = classify("https://logs.example.com/", title="Elastic", body='<div id="root"></div>')
    assert d.is_admin and d.is_login and d.high_value
    assert {"admin_titles", "https_auth", "high_value_login"} <= d.signals


def test_grafana_spa_flagged_by_product_title():
    d = classify("https://metrics.example.com/", title="Grafana", body="<app-root></app-root>")
    assert d.is_admin and d.is_login


# ── login form detection ──────────────────────────────────────────────────────
def test_http_login_form_flags_http_login():
    d = classify("http://app.example.com/login", title="Login", body=_PW_FORM)
    assert d.is_login and d.scheme == "http"
    assert "http_login" in d.signals and "https_auth" not in d.signals


def test_https_login_form_flags_https_auth():
    d = classify("https://app.example.com/signin", title="Sign in", body=_PW_FORM)
    assert d.is_login and "https_auth" in d.signals and "http_login" not in d.signals


def test_login_by_path_without_password_field():
    d = classify("https://x.example.com/wp-login.php", title="", body="")
    assert d.is_login


def test_plain_marketing_page_is_not_login():
    d = classify("https://www.example.com/", title="Acme — Home",
                 body="<a href='/login'>Login</a> welcome to acme")
    assert not d.is_login and d.signals == frozenset()


# ── admin / high-value interfaces ─────────────────────────────────────────────
def test_phpmyadmin_login_is_admin_and_high_value():
    d = classify("https://db.example.com/phpmyadmin/", title="phpMyAdmin", body=_PW_FORM)
    assert d.is_admin and d.high_value
    assert {"admin_titles", "https_auth", "high_value_login"} <= d.signals


def test_wp_admin_path_flags_admin_titles():
    d = classify("https://blog.example.com/wp-admin/", title="Log In ‹ Blog", body=_PW_FORM)
    assert d.is_admin and "admin_titles" in d.signals


def test_vpn_portal_is_high_value_not_admin_panel():
    d = classify("https://vpn.example.com/", title="GlobalProtect Portal", body=_PW_FORM)
    assert d.high_value and "high_value_login" in d.signals
    assert not d.is_admin and "admin_titles" not in d.signals


def test_webmail_login_is_high_value():
    d = classify("https://mail.example.com/owa/", title="Outlook Web App", body=_PW_FORM)
    assert d.high_value and "high_value_login" in d.signals


def test_generic_login_is_not_high_value():
    d = classify("https://app.example.com/login", title="Sign in", body=_PW_FORM)
    assert d.is_login and not d.high_value and "high_value_login" not in d.signals


# ── async check (injected fetch) ──────────────────────────────────────────────
def test_check_fetches_then_classifies():
    async def _fetch(url):
        return 200, "<title>Admin Login</title>" + _PW_FORM

    d = asyncio.run(check("https://x.example.com/admin", fetch=_fetch))
    assert isinstance(d, Detection) and d.is_login and "https_auth" in d.signals


def test_check_survives_fetch_error():
    async def _boom(url):
        raise RuntimeError("timeout")

    d = asyncio.run(check("https://dead.example.com/", fetch=_boom))
    assert d.signals == frozenset() and not d.is_login


# ── render ────────────────────────────────────────────────────────────────────
def test_render_lists_findings():
    dets = [
        classify("http://a.example.com/login", title="Login", body=_PW_FORM),
        classify("https://b.example.com/phpmyadmin/", title="phpMyAdmin", body=_PW_FORM),
        classify("https://c.example.com/", title="Home", body="hi"),
    ]
    out = render(dets)
    assert "[LOGINSCAN]" in out
    assert "a.example.com" in out and "b.example.com" in out
    assert "c.example.com" not in out  # no-signal hosts omitted
