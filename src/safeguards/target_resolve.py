"""Resolve a command's target to a (host, ip, url) triple so the Command Post can attribute an
operator-run command to the right asset.

The operator command tab records a command's target as a bare host, an IP, or a full URL. For the
CP to line that command up with an asset keyed by IP (or vice-versa), the resolution has to be
captured HERE, at command time, on the operator's own box — DNS from the CP (a different network)
could resolve differently or not at all, and the target may stop resolving later. We keep the
website URL too, so a command run against `https://host/path` is still attributable by URL.

Pure and best-effort: `resolve` is injectable for tests, and nothing here ever raises."""
from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Optional
from urllib.parse import urlsplit


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_target(raw: str) -> tuple[str, str]:
    """(host, url) from one raw target token. Strips scheme / userinfo / port / path down to the
    bare host (lower-cased), and returns the original token as `url` ONLY when it carried a scheme
    (so the CP keeps the website URL). A bare host or IP returns (host, "")."""
    t = (raw or "").strip()
    if not t:
        return "", ""
    url = ""
    if "://" in t:
        url = t
        netloc = urlsplit(t).netloc
    else:
        netloc = t
    netloc = netloc.rsplit("@", 1)[-1]          # drop any userinfo@
    if netloc.startswith("["):                  # [ipv6]:port
        host = netloc[1:].split("]", 1)[0]
    elif _is_ip(netloc):                        # bare IPv4/IPv6 literal, no port to strip
        host = netloc
    else:                                        # hostname[:port] or ipv4:port
        host = netloc.split(":", 1)[0]
    return host.strip().lower(), url


def resolve_target(raw: str, *, resolve: Optional[Callable[[str], str]] = None) -> dict:
    """{host, ip, url} for one raw target. `ip` is the literal when the host is already an IP, else
    the first A/AAAA address (via `resolve`, default `socket.getaddrinfo`), or "" when resolution
    fails. Best-effort; never raises."""
    host, url = split_target(raw)
    if not host:
        return {"host": "", "ip": "", "url": url}
    if _is_ip(host):
        return {"host": host, "ip": host, "url": url}
    ip = ""
    try:
        if resolve is not None:
            ip = (resolve(host) or "").strip()
        else:
            infos = socket.getaddrinfo(host, None)
            if infos:
                ip = infos[0][4][0]
    except Exception:
        ip = ""
    return {"host": host, "ip": ip, "url": url}


def resolve_primary(targets, *, resolve: Optional[Callable[[str], str]] = None) -> dict:
    """A representative {host, ip, url} for a command's targets: the first target that resolves to
    an IP wins (so the asset-by-IP match lands), else the first with a host, else empty. Commands
    typically name a single target, so this scalar is enough for per-asset attribution."""
    first: Optional[dict] = None
    for t in targets or []:
        r = resolve_target(t, resolve=resolve)
        if not r["host"]:
            continue
        if first is None:
            first = r
        if r["ip"]:
            return r
    return first or {"host": "", "ip": "", "url": ""}
