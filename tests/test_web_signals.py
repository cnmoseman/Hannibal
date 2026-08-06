"""Web response signals — directory listings, debug pages, version disclosure."""
import asyncio

from src.osint.web_signals import (
    ResponseSignals,
    check,
    classify_response,
    render,
)


def _c(*, url="https://x.example.com/", status=200, headers=None, body=""):
    return classify_response(url=url, status=status, headers=headers or {}, body=body)


# ── directory listing ─────────────────────────────────────────────────────────
def test_apache_index_of_is_dir_listing():
    d = _c(body="<title>Index of /files</title><h1>Index of /files</h1>")
    assert "dir_listing" in d.signals


def test_nginx_autoindex_is_dir_listing():
    d = _c(body="<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre>")
    assert "dir_listing" in d.signals


def test_normal_page_is_not_dir_listing():
    d = _c(body="<html><title>Welcome</title><body>our index of products page</body></html>")
    assert "dir_listing" not in d.signals


# ── debug / error pages ───────────────────────────────────────────────────────
def test_laravel_whoops_is_debug():
    d = _c(body="Whoops, looks like something went wrong.")
    assert "debug_pages" in d.signals


def test_werkzeug_traceback_is_debug():
    d = _c(body="Traceback (most recent call last): Werkzeug Debugger")
    assert "debug_pages" in d.signals


def test_phpinfo_is_debug_and_version():
    d = _c(body="<title>phpinfo()</title> PHP Version 7.4.3")
    assert "debug_pages" in d.signals and "version_disclosure" in d.signals


# ── version disclosure ────────────────────────────────────────────────────────
def test_server_header_with_version():
    d = _c(headers={"server": "Apache/2.4.29 (Ubuntu)"})
    assert "version_disclosure" in d.signals


def test_powered_by_with_version():
    d = _c(headers={"x-powered-by": "PHP/7.4.3"})
    assert "version_disclosure" in d.signals


def test_server_header_without_version_is_clean():
    d = _c(headers={"server": "nginx"})
    assert "version_disclosure" not in d.signals


# ── status codes ──────────────────────────────────────────────────────────────
def test_403_flags_http_403():
    d = _c(status=403)
    assert "http_403" in d.signals


def test_503_flags_http_5xx():
    d = _c(status=503)
    assert "http_5xx" in d.signals


def test_clean_200_no_signals():
    d = _c(status=200, headers={"server": "cloudflare"}, body="<html>hello</html>")
    assert d.signals == frozenset()


# ── async check ───────────────────────────────────────────────────────────────
def test_check_injected_fetch():
    async def _fetch(url):
        return 200, {"server": "Apache/2.4.29"}, "<h1>Index of /</h1>"

    d = asyncio.run(check("https://x.example.com/", fetch=_fetch))
    assert isinstance(d, ResponseSignals)
    assert "dir_listing" in d.signals and "version_disclosure" in d.signals


def test_check_survives_fetch_error():
    async def _boom(url):
        raise RuntimeError("refused")

    d = asyncio.run(check("https://dead.example.com/", fetch=_boom))
    assert d.signals == frozenset()


# ── render ────────────────────────────────────────────────────────────────────
def test_render_omits_clean_hosts():
    dets = [
        _c(url="http://a.example.com/", body="<h1>Index of /</h1>"),
        _c(url="https://b.example.com/", status=200, headers={"server": "nginx"}),
    ]
    out = render(dets)
    assert "[WEBSIGNALS]" in out and "a.example.com" in out and "b.example.com" not in out
