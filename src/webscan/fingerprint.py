"""Product / service fingerprinting from the free signals every host already yields.

Distinct from WAF detection (`waf.py`): this labels *what a host is* — a cloud bucket, a
CI server, a VPN gateway, an IdP — from two signals the batched httpx probe grabs for free
on every host, with no extra request:
  - the `Server:` banner (exact-ish product strings), and
  - the favicon mmh3 hash (a given app ships a fixed favicon).

A match yields a product name plus a coarse ROLE drawn from the same vocabulary the funnel's
role→EASM-signal map already knows (`scoring._ROLE_SIGNALS`), so recognizing e.g. a Vault
favicon promotes the host to "dev/ops infrastructure" — and its implied sensitivity — even
when the hostname is uninformative. A role of None means "label only, no score signal"
(used for lower-confidence / high-FP tells).

Phase 1 of the fingerprint build: banners + favicons only, both low-FP and free. Header /
cookie signatures (VPN/IdP session cookies, X-* devops headers) are Phase 2 and need the
per-host fingerprint GET to capture full headers first. Signatures are vetted from wafw00f,
nuclei-templates (technologies/, favicon-detect), Wappalyzer/WhatWeb and vendor docs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# ── favicon mmh3 hash → (product, role). Medium confidence: an app's favicon is stable but
#    can drift across major versions, so treat as a strong hint, not proof. Roles reuse the
#    subcat/scoring vocabulary so they feed the EASM score directly. ──
FAVICON_HASHES: dict[int, tuple[str, Optional[str]]] = {
    81586312:    ("Jenkins", "dev/ops infrastructure"),
    -1424036600: ("Portainer", "dev/ops infrastructure"),
    -919788577:  ("HashiCorp Vault", "dev/ops infrastructure"),
    -1399433489: ("Prometheus", "dev/ops infrastructure"),
    -1546574541: ("Sonatype Nexus", "dev/ops infrastructure"),
    892542951:   ("Zabbix", "dev/ops infrastructure"),
    -655683626:  ("PRTG Network Monitor", "dev/ops infrastructure"),
    -1944119648: ("TeamCity", "dev/ops infrastructure"),
    1064742722:  ("RabbitMQ", "dev/ops infrastructure"),
    1485257654:  ("SonarQube", "dev/ops infrastructure"),
    945408572:   ("Fortinet FortiGate", "remote access"),
    -631559155:  ("Palo Alto GlobalProtect", "remote access"),
    -1439222863: ("Ivanti Connect Secure", "remote access"),
    -1166125415: ("Citrix NetScaler", "remote access"),
    -335242539:  ("F5 BIG-IP", "remote access"),
    396533629:   ("OpenVPN Access Server", "remote access"),
    631108382:   ("SonicWall", "remote access"),
}

# ── Server-banner signatures → (product, role). Ordered; first match wins. Patterns are
#    matched case-insensitively against the banner only (not the whole response), so they
#    stay high-confidence. A role of None = label the product but add no score signal. ──
_BANNERS: list[tuple[str, str, Optional[str]]] = [
    (r"\bAmazonS3\b",              "Amazon S3", "cloud storage"),
    (r"\bMinIO\b",                 "MinIO", "cloud storage"),
    (r"AliyunOSS",                 "Alibaba Cloud OSS", "cloud storage"),
    (r"OpenVPN-AS",                "OpenVPN Access Server", "remote access"),
    (r"Check\s?Point\s?SVN",       "Check Point Security Gateway", "remote access"),
    (r"\bNexus/",                  "Sonatype Nexus", "dev/ops infrastructure"),
    (r"\bSplunkd\b",               "Splunk", "dev/ops infrastructure"),
    (r"\bGitHub\.com\b",           "GitHub", "dev/ops infrastructure"),
    (r"WSO2\s?Carbon",             "WSO2 Carbon", "admin interface"),
    (r"\bMiniServ\b",              "Webmin", "admin interface"),
    (r"HP-?iLO-?Server",           "HPE iLO", "admin interface"),
    (r"\bVercel\b",                "Vercel", "content delivery"),
    (r"\bNetlify\b",               "Netlify", "content delivery"),
    # Lower-confidence tell (Azure App Service / any .NET) — label only, no score signal.
    (r"\bKestrel\b",               "ASP.NET Kestrel", None),
]
BANNER_SIGNATURES: list[tuple[re.Pattern, str, Optional[str]]] = [
    (re.compile(p, re.IGNORECASE), product, role) for p, product, role in _BANNERS
]


@dataclass(frozen=True)
class Fingerprint:
    product: str
    role: Optional[str]          # a scoring role, or None for label-only
    source: str                  # "banner" | "favicon"

    def as_dict(self) -> dict:
        return {"product": self.product, "role": self.role, "source": self.source}


def _favicon_int(favicon_hash) -> Optional[int]:
    """The mmh3 favicon hash as a signed int, or None. httpx emits it as a string."""
    s = str(favicon_hash or "").strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return None


def identify(*, server: str = "", favicon_hash="") -> Optional[Fingerprint]:
    """Identify a host's product/service from its free signals. The banner is authoritative
    for cloud/gateway products, so it's checked first; the favicon hash is a strong backup
    for apps whose banner is generic (e.g. Jenkins behind Jetty). Returns None when nothing
    matches. Pure — no network, no side effects."""
    banner = (server or "").strip()
    if banner:
        for pat, product, role in BANNER_SIGNATURES:
            if pat.search(banner):
                return Fingerprint(product=product, role=role, source="banner")
    fav = _favicon_int(favicon_hash)
    if fav is not None and fav in FAVICON_HASHES:
        product, role = FAVICON_HASHES[fav]
        return Fingerprint(product=product, role=role, source="favicon")
    return None


# ── Phase 2: header + cookie signatures (need the response headers + Set-Cookie names). ──
# Cookie signatures match on the cookie NAME (case-insensitive exact), which is stable even
# when the value is a random token. Session-cookie names are distinctive enough to be low-FP.

# cookie-name (lower) → (product, role).
COOKIE_SIGNATURES: list[tuple[str, str, Optional[str]]] = [
    # VPN / ZTNA gateways → remote access (high_value_login)
    ("svpncookie", "Fortinet FortiGate SSL-VPN", "remote access"),
    ("dsid", "Ivanti / Pulse Connect Secure", "remote access"),
    ("webvpn", "Cisco ASA WebVPN", "remote access"),
    ("webvpnlogin", "Cisco ASA WebVPN", "remote access"),
    ("mrhsession", "F5 BIG-IP APM", "remote access"),
    ("f5_st", "F5 BIG-IP APM", "remote access"),
    ("nsc_aaac", "Citrix Gateway", "remote access"),
    ("sw_gvccookie", "SonicWall SSL-VPN", "remote access"),
    ("tswaauthcookie", "Microsoft RD Web Access", "remote access"),
    # IdP / SSO → authentication (auth_identity)
    ("cf_authorization", "Cloudflare Access", "authentication"),
    ("smsession", "CA SiteMinder", "authentication"),
    ("oam_id", "Oracle Access Manager", "authentication"),
    ("obssocookie", "Oracle Access Manager", "authentication"),
    ("pd-s-session-id", "IBM Security WebSEAL", "authentication"),
    ("kc_restart", "Keycloak", "authentication"),
    ("auth_session_id", "Keycloak", "authentication"),
    ("pf", "PingFederate", "authentication"),
    ("estsauth", "Microsoft Entra ID", "authentication"),
    ("estsauthpersistent", "Microsoft Entra ID", "authentication"),
    ("msisauth", "Microsoft AD FS", "authentication"),
    ("iplanetdirectorypro", "ForgeRock / OpenAM", "authentication"),
    ("simplesamlsessionid", "SimpleSAMLphp", "authentication"),
    ("authentik_session", "Authentik", "authentication"),
    ("authelia_session", "Authelia", "authentication"),
    # DevOps consoles → dev/ops infrastructure (admin_tools, infra_interfaces)
    ("grafana_session", "Grafana", "dev/ops infrastructure"),
    ("_gitlab_session", "GitLab", "dev/ops infrastructure"),
    ("i_like_gitea", "Gitea", "dev/ops infrastructure"),
    ("argocd.token", "Argo CD", "dev/ops infrastructure"),
    ("r_sess", "Rancher", "dev/ops infrastructure"),
    ("zbx_session", "Zabbix", "dev/ops infrastructure"),
    ("pveauthcookie", "Proxmox VE", "dev/ops infrastructure"),
]

# cookie-name PREFIX (lower) → (product, role). For cookies whose name carries a hash suffix.
COOKIE_PREFIXES: list[tuple[str, str, Optional[str]]] = [
    ("_shibsession_", "Shibboleth", "authentication"),
]

# header-key (lower) → (value-regex or None, product, role). None value = key-presence match.
_HEADERS: list[tuple[str, Optional[str], str, Optional[str]]] = [
    # DevOps X-* headers
    ("x-jenkins", None, "Jenkins", "dev/ops infrastructure"),
    ("kbn-version", None, "Kibana", "dev/ops infrastructure"),
    ("kbn-name", None, "Kibana", "dev/ops infrastructure"),
    ("x-elastic-product", None, "Elasticsearch", "dev/ops infrastructure"),
    ("x-jfrog-version", None, "JFrog Artifactory", "dev/ops infrastructure"),
    ("x-artifactory-id", None, "JFrog Artifactory", "dev/ops infrastructure"),
    ("x-confluence-request-time", None, "Atlassian Confluence", "dev/ops infrastructure"),
    ("x-ausername", None, "Atlassian Jira", "dev/ops infrastructure"),
    ("x-arequestid", None, "Atlassian Bitbucket", "dev/ops infrastructure"),
    ("x-teamcity-node", None, "TeamCity", "dev/ops infrastructure"),
    # CDN / edge → content delivery
    ("x-amz-cf-id", None, "Amazon CloudFront", "content delivery"),
    ("x-vercel-id", None, "Vercel", "content delivery"),
    ("x-nf-request-id", None, "Netlify", "content delivery"),
    ("x-fastly-request-id", None, "Fastly", "content delivery"),
    ("fly-request-id", None, "Fly.io", "content delivery"),
    ("x-kong-upstream-latency", None, "Kong Gateway", "content delivery"),
    ("x-kong-proxy-latency", None, "Kong Gateway", "content delivery"),
    ("x-envoy-upstream-service-time", None, "Envoy", "content delivery"),
    ("via", r"cloudfront", "Amazon CloudFront", "content delivery"),
    ("via", r"vegur", "Heroku", "content delivery"),
    ("x-served-by", r"cache-", "Fastly", "content delivery"),
    # Cloud object storage → cloud storage
    ("x-guploader-uploadid", None, "Google Cloud Storage", "cloud storage"),
    ("x-bz-file-id", None, "Backblaze B2", "cloud storage"),
    ("x-bz-upload-timestamp", None, "Backblaze B2", "cloud storage"),
    # Hosted IdP / mail edges
    ("x-ms-ests-server", None, "Microsoft Entra ID", "authentication"),
    ("x-okta-request-id", None, "Okta", "authentication"),
    ("x-owa-version", None, "Microsoft Exchange OWA", "remote access"),
]
HEADER_SIGNATURES: list[tuple[str, Optional[re.Pattern], str, Optional[str]]] = [
    (key, re.compile(v, re.IGNORECASE) if v else None, product, role)
    for key, v, product, role in _HEADERS
]


def identify_headers(headers: Optional[dict] = None,
                     cookie_names: Optional[list] = None) -> list[Fingerprint]:
    """All product/service fingerprints from response headers + Set-Cookie names. Returns a
    list (a host can be several things at once — a CDN edge fronting an IdP). De-duped by
    product, first source wins. Pure."""
    out: list[Fingerprint] = []
    seen: set[str] = set()

    def add(product: str, role: Optional[str], source: str) -> None:
        if product not in seen:
            seen.add(product)
            out.append(Fingerprint(product=product, role=role, source=source))

    h = {(k or "").lower(): str(v or "") for k, v in (headers or {}).items()}
    for key, val_re, product, role in HEADER_SIGNATURES:
        if key in h and (val_re is None or val_re.search(h[key])):
            add(product, role, "header")

    names = {(c or "").strip().lower() for c in (cookie_names or []) if c}
    for name, product, role in COOKIE_SIGNATURES:
        if name in names:
            add(product, role, "cookie")
    for prefix, product, role in COOKIE_PREFIXES:
        if any(n.startswith(prefix) for n in names):
            add(product, role, "cookie")
    return out


def identify_all(*, server: str = "", favicon_hash="", headers: Optional[dict] = None,
                 cookie_names: Optional[list] = None) -> list[Fingerprint]:
    """Every fingerprint for a host from all available signals — the Phase-1 product (banner /
    favicon) plus Phase-2 header/cookie matches. De-duped by product, product first. Pure."""
    out: list[Fingerprint] = []
    seen: set[str] = set()
    prod = identify(server=server, favicon_hash=favicon_hash)
    if prod is not None:
        out.append(prod)
        seen.add(prod.product)
    for f in identify_headers(headers, cookie_names):
        if f.product not in seen:
            seen.add(f.product)
            out.append(f)
    return out


def cookie_names_from_set_cookie(value: str) -> list[str]:
    """Best-effort cookie NAMES from a single (possibly comma-joined) Set-Cookie header value —
    the shape a batched probe yields when it collapses multiple Set-Cookie lines into one. Each
    cookie is `name=value; attrs`; splitting on commas is imperfect (expiry dates contain a
    comma) but we only need the leading `name=` tokens, which survive. Pure."""
    names: list[str] = []
    for part in re.split(r",(?=[^;]+?=)", value or ""):
        head = part.strip().split(";", 1)[0]
        if "=" in head:
            name = head.split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names
