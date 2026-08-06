"""Login-panel / admin-interface detection — is a fetched page an authentication
surface, and how high-value is it?

The classifier is pure and unit-tested over an already-fetched page (url + title +
body); ``check()`` takes an injected ``fetch`` fn so tests skip the network.

Feeds the attack-surface scorer's Exposure bucket (``src/scoring/asset_score.py``),
lighting keys that nothing else populates today:
  - http_login       login form served over plaintext HTTP (worst case, +20)
  - https_auth       authentication endpoint over HTTPS (+12)
  - high_value_login admin / VPN / webmail login (+10)
  - admin_titles     admin-panel page titles / paths (+10)

CLI: ``hannibal-loginscan [urls_file]`` (or pipe a list of URLs).
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

from src.osint import http_client

# A password input is the strongest single login signal.
_PASSWORD_RE = re.compile(r"type\s*=\s*['\"]?password", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Login intent in the title or URL path (NOT the body — a nav "Login" link on a
# marketing page is not a login panel).
_LOGIN_WORDS = ("sign in", "signin", "sign-in", "log in", "login", "logon", "log-in")
_LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/log-in", "/logon", "/auth", "/sso",
                "/account/login", "/user/login", "/users/sign_in", "/wp-login.php",
                "/admin/login", "/session/new")

# Admin-panel products / paths (→ admin_titles).
_ADMIN_PATHS = ("/admin", "/administrator", "/wp-admin", "/manager", "/cpanel",
                "/plesk", "/phpmyadmin", "/pma", "/adminer", "/webmin")
# Admin/observability product titles. Several ship as JS SPAs whose server-rendered
# <title> is the PRODUCT name, not the word "login" — e.g. Kibana's page title is
# literally "Elastic" and its body is an empty JS shell, so it evades the password/login
# heuristics. Match those product titles directly so an exposed console is still a find.
_ADMIN_TITLES = ("phpmyadmin", "adminer", "grafana", "kibana", "elastic", "opensearch",
                 "jenkins", "gitlab", "jira", "confluence", "cpanel", "plesk", "webmin",
                 "tomcat", "splunk", "prometheus", "argo cd", "argocd", "rabbitmq",
                 "kubernetes dashboard", "portainer", "harbor", "nexus repository",
                 "django administration", "administration", "admin panel", "wp-admin",
                 "dashboard login", "control panel")

# VPN / remote-access / webmail (→ high_value, but not an "admin panel" title).
_HIGH_VALUE_WORDS = ("vpn", "globalprotect", "anyconnect", "citrix", "pulse secure",
                     "fortinet", "fortigate", "sonicwall", "owa", "outlook web",
                     "webmail", "roundcube", "zimbra", "exchange")


Fetch = Callable[[str], Awaitable[tuple[Optional[int], str]]]


@dataclass(frozen=True)
class Detection:
    url: str
    scheme: str
    is_login: bool
    is_admin: bool
    high_value: bool
    signals: frozenset[str]


def extract_title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    return m.group(1).strip() if m else ""


def _has_any(hay: str, needles) -> bool:
    return any(n in hay for n in needles)


def classify(url: str, *, title: str = "", body: str = "") -> Detection:
    """Decide whether *url* is a login / admin interface from its title + body."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    scheme = parsed.scheme or "https"
    path = (parsed.path or "/").lower()
    title_l = (title or "").lower()
    body_l = (body or "").lower()

    admin_title = _has_any(title_l, _ADMIN_TITLES)
    has_password = bool(_PASSWORD_RE.search(body or ""))
    login_path = _has_any(path, _LOGIN_PATHS)
    login_title = _has_any(title_l, _LOGIN_WORDS)
    # A named admin/observability console (Kibana, Grafana, Jenkins…) is an auth-gated
    # surface even when its SPA body shows no password field to a raw fetch — count it.
    is_login = has_password or login_path or login_title or admin_title

    is_admin = _has_any(path, _ADMIN_PATHS) or admin_title
    is_high_value = is_admin or _has_any(title_l, _HIGH_VALUE_WORDS) \
        or _has_any(body_l, _HIGH_VALUE_WORDS)
    high_value = is_login and is_high_value

    signals: set[str] = set()
    if is_login:
        signals.add("http_login" if scheme == "http" else "https_auth")
    if is_admin:
        signals.add("admin_titles")
    if high_value:
        signals.add("high_value_login")

    return Detection(url=url, scheme=scheme, is_login=is_login, is_admin=is_admin,
                     high_value=high_value, signals=frozenset(signals))


async def _default_fetch(url: str) -> tuple[Optional[int], str]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, r.text[:40000]


async def check(url: str, *, fetch: Optional[Fetch] = None) -> Detection:
    """Fetch *url* and classify it. A fetch failure yields a no-signal Detection."""
    fetch = fetch or _default_fetch
    try:
        _status, html = await fetch(url)
    except Exception:
        return classify(url, title="", body="")
    return classify(url, title=extract_title(html), body=html)


async def scan(urls: list[str], *, fetch: Optional[Fetch] = None,
               concurrency: int = 20) -> list[Detection]:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(u: str) -> Detection:
        async with sem:
            return await check(u, fetch=fetch)

    return await asyncio.gather(*(run(u) for u in urls if u.strip()))


def render(detections: list[Detection]) -> str:
    """Group interesting hosts for the CLI; no-signal pages are omitted."""
    hits = [d for d in detections if d.signals]
    if not hits:
        return f"[LOGINSCAN] {len(detections)} URL(s) checked: no login/admin surfaces found"
    out = [f"[LOGINSCAN] {len(detections)} URL(s) checked: {len(hits)} login/admin surface(s)"]
    for d in hits:
        tags = []
        if d.high_value:
            tags.append("HIGH-VALUE")
        if d.is_admin:
            tags.append("admin")
        if "http_login" in d.signals:
            tags.append("PLAINTEXT-HTTP")
        out.append(f"    {d.url}" + (f"  [{', '.join(tags)}]" if tags else ""))
    return "\n".join(out)


def _read_urls(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-loginscan",
        description="Detect login forms and admin/VPN/webmail interfaces on a URL list.")
    ap.add_argument("urls_file", nargs="?", default="-",
                    help="file of newline-separated URLs, or '-' / omitted to read stdin")
    args = ap.parse_args(argv)
    urls = [u for u in _read_urls(args.urls_file) if u.strip()]
    print(render(asyncio.run(scan(urls))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
