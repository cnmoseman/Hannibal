"""httpx (projectdiscovery) JSONL parser — web-endpoint attack-surface enrichment.

Reads `httpx -json` / `-jsonl` output. Each line describes one probed URL:
`url`, `status_code`, `title`, `webserver`, `tech`, `tls`, `cnames`, etc. Every
URL becomes one Target of type `web-endpoint`; the reasons capture the risk
signals a pentester looks for — auth/admin/api paths, dangling CNAMEs (subdomain
takeover), legacy servers, exposed dev/monitoring stacks — while `subfinder`
plain-text lists (one host per line, no JSON) are recognized and folded in as
low-signal reconnaissance rows so the operator can still see coverage.

Detection: JSONL peek — first row is a dict with a `url` key and typically
`status-code`/`status_code`. Bare host lists are detected only when explicitly
tagged in `_ingest` (extension `.txt` or `.list`) — otherwise they'd swallow
random uploads.
"""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from src.parsers.common import Target


def _url_port_scheme(url: str) -> tuple[int | None, str]:
    """Derive (L4 port, scheme) from a URL: an explicit :port wins, else the scheme default
    (443 for https, 80 for http). Returns (None, scheme) when neither is determinable."""
    try:
        parts = urlsplit(url if "://" in url else "//" + url, scheme="http")
        port = parts.port                     # raises ValueError on a malformed :port
    except ValueError:
        return None, ""
    scheme = (parts.scheme or "http").lower()
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return port, scheme


# Path fragments that raise the "worth probing" bar. Not exploitable on their own,
# but they're where the real findings live on a real engagement.
_RISKY_PATH = re.compile(
    r"/(admin|manager|management|dashboard|actuator|debug|swagger|graphql|api|"
    r"api-docs|phpinfo|wp-admin|jenkins|gitlab|kibana|grafana|prometheus|"
    r"console|solr|elastic|hadoop|jmx|jolokia|struts|oa|hmi|scada|kubernetes|k8s|"
    r"portainer|vsphere|vcenter|vmware|owa|autodiscover|adfs)($|/|\?)",
    re.IGNORECASE,
)

# Servers whose banner alone is a signal (EOL, notoriously vulnerable, or admin panels).
_LEGACY_SERVERS = re.compile(
    r"(iis[/\s]?[45678]\.|apache[/\s]?[12]\.2\.|tomcat[/\s]?[567]\.|nginx[/\s]?0\.|"
    r"jetty[/\s]?[6789]\.|weblogic|websphere|coldfusion|struts|zabbix|nagios)",
    re.IGNORECASE,
)

# Cloud CNAMEs that, when the site returns 404/NXDOMAIN, mean subdomain takeover.
_TAKEOVER_CNAMES = re.compile(
    r"(cloudfront\.net|azurewebsites\.net|elasticbeanstalk\.com|herokuapp\.com|"
    r"github\.io|readthedocs\.io|zendesk\.com|shopify\.com|s3\.amazonaws\.com|"
    r"trafficmanager\.net|azureedge\.net|blob\.core\.windows\.net)",
    re.IGNORECASE,
)


def _iter_jsonl(raw: bytes):
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            yield json.loads(s)
        except json.JSONDecodeError:
            continue


def is_httpx(raw: bytes) -> bool:
    for obj in _iter_jsonl(raw):
        if not isinstance(obj, dict):
            return False
        has_url = ("url" in obj) or ("input" in obj)
        has_status = any(k in obj for k in ("status_code", "status-code", "status"))
        # `url + status` disambiguates httpx from Nuclei (which has `template-id`).
        return has_url and has_status and "template-id" not in obj and "template_id" not in obj
    return False


def _extract_tech(obj: dict) -> list[str]:
    for key in ("tech", "technologies"):
        t = obj.get(key)
        if isinstance(t, list) and t:
            return [str(x) for x in t if x]
        if isinstance(t, str) and t:
            return [t]
    return []


def parse_httpx(raw: bytes, targets: list[Target], stats: dict) -> None:
    total = takeovers = admin = legacy = 0

    for obj in _iter_jsonl(raw):
        if not isinstance(obj, dict):
            continue
        url = str(obj.get("url") or obj.get("input") or "").strip()
        if not url:
            continue
        status_code = obj.get("status_code") or obj.get("status-code") or obj.get("status") or 0
        try:
            status_code = int(status_code)
        except (TypeError, ValueError):
            status_code = 0
        title = str(obj.get("title") or "").strip()
        server = str(obj.get("webserver") or obj.get("web_server") or obj.get("server") or "").strip()
        techs = _extract_tech(obj)
        cnames = obj.get("cnames") or obj.get("cname") or []
        if isinstance(cnames, str):
            cnames = [cnames]

        t = Target(name=url, ttype="web-endpoint", node_id=url)
        t.source = "httpx"

        # Structured L4 port for the Active-funnel import (service = scheme, product blank,
        # version = the server banner). Derived from the URL; skipped when indeterminable.
        _port, _scheme = _url_port_scheme(url)
        if _port is not None:
            t.add_port(_port, "tcp", _scheme, server, "")   # service=scheme, product=server banner

        # Base row so every probed URL surfaces even without a specific finding.
        base = f"{status_code or '?'} {title or server or '(no title)'}"
        t.add(f"httpx probe · {base}", 1, "low")

        # Subdomain takeover candidates: dangling CNAME to a takeover-prone service.
        for cn in (cnames or []):
            if isinstance(cn, str) and _TAKEOVER_CNAMES.search(cn) and status_code in (404, 0):
                t.add(f"Subdomain-takeover candidate — CNAME → {cn} + no-content", 40, "critical")
                t.tag("web-takeover")
                takeovers += 1
                break

        # Interesting path exposure — the URL itself is the tell.
        if _RISKY_PATH.search(url):
            t.add(f"Exposed sensitive path — {url}", 15, "medium")
            t.tag("web-exposed")
            admin += 1

        # Legacy / notoriously vulnerable server banner.
        if server and _LEGACY_SERVERS.search(server):
            t.add(f"Legacy/vulnerable server — {server}", 20, "high")
            t.tag("web-legacy")
            legacy += 1

        # Tech stack tagged for downstream ATT&CK mapping (feeds prior + fingerprint).
        for tech in techs[:8]:
            t.add(f"tech · {tech}", 0.5, "info")

        # Dev/staging leak — cheap but useful signal.
        if re.search(r"(dev|staging|test|preview|uat|internal|jenkins|git)\.", url, re.IGNORECASE):
            t.tag("web-dev-staging")

        if t.reasons:
            targets.append(t)
        total += 1

    stats["httpx_urls"] = stats.get("httpx_urls", 0) + total
    stats["httpx_takeover_candidates"] = stats.get("httpx_takeover_candidates", 0) + takeovers
    stats["httpx_admin_paths"] = stats.get("httpx_admin_paths", 0) + admin
    stats["httpx_legacy_servers"] = stats.get("httpx_legacy_servers", 0) + legacy


# ── subfinder / plain host list (also IP lists, e.g. Lee Baird's Discover) ─────
_HOST_RE = re.compile(
    r"^([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)


def _is_host_or_ip(s: str) -> bool:
    """A single FQDN (strict regex) or a valid IPv4/IPv6 address. The IP branch lets
    a plain IP-per-line list (Discover's ips.txt/hosts.txt) import the same way a
    subfinder subdomain list already does, without loosening the FQDN match."""
    if _HOST_RE.match(s):
        return True
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_hostlist(raw: bytes, min_lines: int = 3) -> bool:
    """True when the payload is a plain-text list of hostnames or IPs (one per line).

    Uses a strict FQDN regex / real IP validation to keep this from swallowing
    arbitrary text uploads; at least `min_lines` valid entries are required and every
    non-comment line must be a valid host or IP."""
    hits = 0
    total = 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        total += 1
        if _is_host_or_ip(s):
            hits += 1
        if total > 30:
            break
    return hits >= min_lines and hits == total


def parse_hostlist(raw: bytes, targets: list[Target], stats: dict) -> None:
    added = 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not _is_host_or_ip(s):
            continue
        t = Target(name=s, ttype="web-endpoint", node_id=s)
        t.add("Discovered via host/IP list (subfinder / Discover)", 1, "low")
        targets.append(t)
        added += 1
    stats["subfinder_hosts"] = stats.get("subfinder_hosts", 0) + added
