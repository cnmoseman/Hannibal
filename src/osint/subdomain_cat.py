"""Subdomain categorizer — turn a flat list of discovered subdomains into a ranked,
bucketed target list.

Two dimensions:
  - role: the subdomain's likely purpose, inferred from hostname labels (dev/staging,
    admin, auth, api, dev-ops infra, remote access, mail, cdn, …), with a pentest priority.
  - liveness: does it resolve, is HTTP(S) up, and what stack does it advertise.

Pure role inference is unit-tested; the liveness probe takes injected resolve/fetch fns so
tests skip the network. Reuses src.osint.http_client. Feeds high-value hosts (api/auth/dev)
to the webscan scanners.

CLI: ``hannibal-subcat [hosts_file]`` (or pipe ``subfinder -d t.com | hannibal-subcat``).
"""
from __future__ import annotations

import argparse
import asyncio
import re
import socket
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from src.osint import http_client

# Ordered role rules — first match wins. (keywords, role label, priority).
# The vendor-product and category keywords below are enriched from leebaird/discover's
# subdomain-categories data (MIT): its Vendor / Service / Cloud / Infrastructure buckets,
# mapped onto our purpose-based roles rather than copied as a flat category list.
ROLE_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("dev", "develop", "development", "staging", "stage", "uat", "qa", "test",
      "testing", "sandbox", "preprod", "pre-prod", "demo", "int", "integration"),
     "non-prod environment", "high"),
    (("admin", "administrator", "portal", "manage", "manager", "console",
      "dashboard", "cpanel", "plesk", "backoffice"), "admin interface", "high"),
    # Identity/auth, including common IAM vendor products (an exposed SSO/IdP is high-value).
    # Vendor names are specific (pingfederate, not bare "ping") to avoid matching health-check
    # hosts like ping/pingdom.
    (("auth", "sso", "login", "signin", "idp", "oauth", "openid", "account",
      "accounts", "identity", "iam", "okta", "pingfederate", "adfs",
      "onelogin", "forgerock", "auth0", "keycloak", "sailpoint"),
     "authentication", "high"),
    # Dev/ops tooling + exposed admin surfaces of common vendor products.
    (("git", "gitlab", "github", "jenkins", "jira", "confluence", "bamboo",
      "bitbucket", "nexus", "artifactory", "sonar", "sonarqube", "grafana",
      "kibana", "prometheus", "vault", "harbor", "docker", "kafka", "splunk",
      "elastic", "elasticsearch", "mattermost", "nessus", "netsparker",
      "checkmarx", "atlassian", "teamcity", "rancher", "consul", "nagios",
      "zabbix", "sentry"), "dev/ops infrastructure", "high"),
    (("api", "apis", "graphql", "gateway", "developer", "developers"),
     "api surface", "high"),
    # Exposed database / data-store management interfaces — high-value.
    (("db", "database", "sql", "mysql", "postgres", "postgresql", "mssql",
      "mariadb", "mongo", "mongodb", "redis", "oracle", "cassandra", "couchdb",
      "phpmyadmin", "adminer"), "database", "high"),
    # Cloud/object storage — an exposed bucket or backup store is high-value (idea from
    # leebaird/discover's Cloud category, MIT). Kept above generic CDN/infra.
    # Storage-SPECIFIC keywords only — bare provider prefixes (aws/azure/gcp) front
    # compute/networking/anything, so they'd over-match non-storage hosts.
    (("s3", "blob", "bucket", "buckets", "objectstore", "storage", "cloud",
      "dropbox", "box", "minio", "gcs", "azurestorage", "backup", "backups"),
     "cloud storage", "high"),
    # Remote access + common VPN / remote-support appliances.
    (("vpn", "remote", "citrix", "owa", "autodiscover", "rdp", "anyconnect",
      "globalprotect", "sslvpn", "bomgar", "checkpoint", "barracuda", "pulse",
      "beyondtrust", "zscaler", "activesync"), "remote access", "medium"),
    # File-transfer / file services.
    (("ftp", "ftps", "sftp", "files", "fileserver", "filer", "nas", "transfer",
      "mft"), "file services", "medium"),
    (("mail", "smtp", "mx", "imap", "pop", "pop3", "webmail", "exchange",
      "email", "mailgw"), "mail", "medium"),
    # Legacy / retired hosts — often unmaintained and unpatched (discover's Legacy category).
    (("legacy", "old", "deprecated", "archive", "archived", "retired", "eol"),
     "legacy", "medium"),
    (("ns", "dns", "ntp", "ldap", "kerberos", "gw", "dmz", "proxy", "intranet"),
     "infrastructure", "low"),
    (("cdn", "static", "assets", "img", "images", "media", "cache",
      "cloudfront", "fastly"), "content delivery", "low"),
    (("www", "web", "web1", "web2"), "primary web", "medium"),
]
_PRIORITY_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass
class SubdomainInfo:
    host: str
    role: str
    priority: str
    resolves: Optional[bool] = None
    ip: Optional[str] = None
    http_status: Optional[int] = None
    scheme: Optional[str] = None
    server: Optional[str] = None


# resolve(host) -> ip or None ; fetch(url) -> (status, headers_lowercased)
Resolve = Callable[[str], Awaitable[Optional[str]]]
Fetch = Callable[[str], Awaitable[tuple[int, dict]]]
Probe = Callable[[str], Awaitable[dict]]


def infer_role(host: str) -> tuple[str, str]:
    """Infer (role, priority) from the SUBDOMAIN labels only — everything left of the
    registered domain (assuming a single-label TLD). Matches on label boundaries so 'api'
    hits 'api.x.com' but not 'apitools.x.com', and a keyword inside the registered domain
    (e.g. 'github' in github.com) is ignored."""
    h = (host or "").strip().lower().rstrip(".")
    labels = h.split(".")
    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""  # drop registered domain + TLD
    for keywords, role, priority in ROLE_RULES:
        for kw in keywords:
            if re.search(r"(^|[.\-])" + re.escape(kw) + r"([.\-]|$)", sub):
                return role, priority
    return "unknown", "medium"


def categorize(hosts: list[str]) -> list[SubdomainInfo]:
    """Role-only categorization (no network), deduped + lowercased, ranked high→low."""
    seen: dict[str, SubdomainInfo] = {}
    for raw in hosts:
        host = (raw or "").strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        role, prio = infer_role(host)
        seen[host] = SubdomainInfo(host=host, role=role, priority=prio)
    return sorted(seen.values(), key=lambda i: (_PRIORITY_RANK.get(i.priority, 1), i.host))


async def _default_resolve(host: str) -> Optional[str]:
    try:
        infos = await asyncio.get_event_loop().getaddrinfo(host, None)
        return infos[0][4][0] if infos else None
    except Exception:
        return None


async def _default_reverse(ip: str) -> Optional[str]:
    """Reverse-DNS (PTR) an address to a hostname; None when there is no PTR record.
    The mirror of `_default_resolve`: forward maps a name to an IP, this maps an IP
    back to a name. NI_NAMEREQD makes getnameinfo raise (rather than echo the IP) when
    no PTR exists, so a missing record cleanly returns None."""
    try:
        host, _ = await asyncio.get_event_loop().getnameinfo((ip, 0), socket.NI_NAMEREQD)
        return host.rstrip(".").lower() if host and host != ip else None
    except Exception:
        return None


async def _default_fetch(url: str) -> tuple[int, dict]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}


async def probe_liveness(host: str, *, resolve: Optional[Resolve] = None,
                         fetch: Optional[Fetch] = None) -> dict:
    """Resolve a host and, if it resolves, probe HTTPS then HTTP for status + server."""
    resolve = resolve or _default_resolve
    fetch = fetch or _default_fetch
    out = {"resolves": False, "ip": None, "http_status": None,
           "scheme": None, "server": None}

    ip = await resolve(host)
    if not ip:
        return out
    out["resolves"], out["ip"] = True, ip

    for scheme in ("https", "http"):
        try:
            status, headers = await fetch(f"{scheme}://{host}/")
        except Exception:
            continue
        out["http_status"] = status
        out["scheme"] = scheme
        out["server"] = headers.get("server") or headers.get("x-powered-by")
        break
    return out


async def enrich(hosts: list[str], *, probe: Optional[Probe] = None,
                 concurrency: int = 20) -> list[SubdomainInfo]:
    """Categorize by role then attach liveness, probing hosts concurrently (bounded)."""
    infos = categorize(hosts)
    probe = probe or probe_liveness
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(info: SubdomainInfo) -> None:
        async with sem:
            try:
                live = await probe(info.host)
            except Exception:
                return
        info.resolves = live.get("resolves")
        info.ip = live.get("ip")
        info.http_status = live.get("http_status")
        info.scheme = live.get("scheme")
        info.server = live.get("server")

    await asyncio.gather(*(run(i) for i in infos))
    return infos


def render(infos: list[SubdomainInfo]) -> str:
    """Human-readable grouping by priority for the CLI / finding distiller."""
    if not infos:
        return "[SUBCAT] no subdomains given"
    out: list[str] = [f"[SUBCAT] {len(infos)} subdomain(s) categorized:"]
    for prio in ("high", "medium", "low"):
        group = [i for i in infos if i.priority == prio]
        if not group:
            continue
        out.append(f"  {prio.upper()} ({len(group)}):")
        for i in group:
            live = ""
            if i.resolves is False:
                live = " [dead]"
            elif i.http_status is not None:
                live = f" [{i.scheme} {i.http_status}{' ' + i.server if i.server else ''}]"
            elif i.resolves:
                live = f" [resolves {i.ip}]"
            out.append(f"    {i.host} — {i.role}{live}")
    return "\n".join(out)


def _read_hosts(path: Optional[str]) -> list[str]:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    return sys.stdin.read().splitlines()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-subcat",
        description="Categorize subdomains by inferred role + pentest priority, with optional liveness.")
    ap.add_argument("hosts_file", nargs="?", default="-",
                    help="file of newline-separated hosts, or '-' / omitted to read stdin")
    ap.add_argument("--no-probe", action="store_true", help="role categorization only (no network)")
    args = ap.parse_args(argv)

    hosts = [h for h in _read_hosts(args.hosts_file) if h.strip()]
    if args.no_probe:
        infos = categorize(hosts)
    else:
        infos = asyncio.run(enrich(hosts))
    print(render(infos))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
