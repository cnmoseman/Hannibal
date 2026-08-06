"""Map Hannibal's aggregated OSINT findings → per-asset attack-surface signals.

Consumes the `_aggregate_findings()` output (all of an engagement's scan runs
combined, passive + active) and emits, per host, the `{signal_key: True}` dict the
scorer consumes. Host-keyed findings (web/nuclei) attach to their host; org-level
findings (mail posture, open cloud storage, DNSSEC) attach to the apex domain row.

v1 wires only the signals Hannibal already emits with confidence; the rest of the
`SIGNALS` table stays dark until phases B/C/D add their sources. Pure — no I/O."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.scoring.asset_score import score_asset, report_score

# Ports that meaningfully raise exposure when internet-facing.
_MGMT_PORTS = {22, 23, 3389, 5900, 5985, 5986, 623, 161, 445, 135, 139}
_DB_PORTS = {3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211, 3050, 9042}

_ADMIN_TITLE = ("admin", "dashboard", "console", "manager", "portal", "phpmyadmin")
_LOGIN_TITLE = ("login", "sign in", "log in", "signin", "authentication")
_CMS_TECH = ("wordpress", "drupal", "joomla", "magento", "typo3")

# Named admin tooling (Sensitivity) — matched in the page title or tech string.
_ADMIN_TOOLS = ("kibana", "grafana", "jenkins", "gitlab", "jira", "confluence",
                "phpmyadmin", "rancher", "prometheus", "sonarqube", "nagios",
                "zabbix", "splunk", "airflow", "portainer", "kubernetes", "argocd")
# API surface (Sensitivity) — path markers in the URL, or a title that names an API.
_API_URL_MARKERS = ("/api/", "/api?", "/rest/", "/v1/", "/v2/", "/v3/",
                    "swagger", "graphql", "openapi", "/api-docs")
_API_TITLE_MARKERS = ("swagger", "graphql", "api documentation", "rest api", "openapi")
# Unambiguously end-of-life server/runtime versions (Hygiene) — substring on tech.
_EOL_MARKERS = ("apache/2.0", "apache/2.2", "nginx/1.0", "nginx/1.2", "nginx/1.4",
                "php/5.", "php/7.0", "php/7.1", "php/7.2", "php/7.3", "php/7.4",
                "iis/6.0", "iis/7.0", "iis/7.5", "microsoft-iis/6", "microsoft-iis/7",
                "openssl/0.", "openssl/1.0")
# Version disclosure (Hygiene): a "Name/1.2" or bare "1.2" version token in the tech.
_VERSION_RE = re.compile(r"/\d|\b\d+\.\d+")
# Environment markers, matched on exact dot/dash-delimited host labels (so
# "developer" ≠ "dev", "latest" ≠ "test"). Staging → Sensitivity; internal → Sensitivity.
_STAGING_LABELS = {"staging", "stage", "dev", "uat", "qa", "test", "preprod",
                   "sandbox", "demo", "sit", "nonprod"}
_INTERNAL_LABELS = {"intranet", "internal", "corp", "private", "vpn", "int"}


def _host_of(url: str) -> str:
    try:
        net = urlparse(url if "://" in url else f"http://{url}").netloc
    except Exception:
        return ""
    return net.split("@")[-1].split(":")[0].lower().strip()


def band(total: int) -> str:
    """0–100 → severity band (Crit ≥70 / High 45–69 / Med 20–44 / Low <20)."""
    if total >= 70:
        return "critical"
    if total >= 45:
        return "high"
    if total >= 20:
        return "medium"
    return "low"


def extract_signals(aggregate: dict, apex: str) -> dict[str, dict]:
    """Return {host: {signal_key: True}} from an aggregated-findings dict."""
    apex = (apex or "").lower().strip()
    signals: dict[str, dict] = {}
    seen: set[str] = set()   # every host that surfaced (for host-name signals)

    def add(host: str, key: str) -> None:
        host = (host or apex).lower().strip()
        if host:
            signals.setdefault(host, {})[key] = True

    # ── Ports (per-target; passive shodan/censys or active nmap) ────────────
    for p in aggregate.get("ports", []) or []:
        try:
            port = int(p.get("port"))
        except (TypeError, ValueError):
            continue
        host = (p.get("target") or apex or "").lower().strip()
        seen.add(host)
        if port in _MGMT_PORTS:
            add(host, "mgmt_ports")
        if port in _DB_PORTS:
            add(host, "db_ports")

    # ── Web services (per-URL host) ─────────────────────────────────────────
    for w in aggregate.get("web", []) or []:
        url = str(w.get("url") or "")
        low_url = url.lower()
        host = _host_of(url) or apex
        seen.add(host)
        title = str(w.get("title") or "").lower()
        status = str(w.get("status") or "")
        tech = str(w.get("tech") or "").lower()
        if any(t in title for t in _ADMIN_TITLE):
            add(host, "admin_titles")
        if any(t in title for t in _LOGIN_TITLE):
            add(host, "http_login" if low_url.startswith("http://") else "https_auth")
        if status == "403":
            add(host, "http_403")
        if status.startswith("5"):
            add(host, "http_5xx")
        if any(c in tech for c in _CMS_TECH):
            add(host, "cms")
        # Named admin tooling (title or tech).
        if any(t in title or t in tech for t in _ADMIN_TOOLS):
            add(host, "admin_tools")
        # API surface (URL path markers, or a title that names an API).
        if any(m in low_url for m in _API_URL_MARKERS) or any(m in title for m in _API_TITLE_MARKERS):
            add(host, "api")
        # Server/runtime hygiene from the tech banner.
        if any(m in tech for m in _EOL_MARKERS):
            add(host, "eol_servers")
        if _VERSION_RE.search(tech):
            add(host, "version_disclosure")

    # ── Nuclei (active): high/critical → exposure on its host ────────────────
    for n in aggregate.get("nuclei", []) or []:
        sev = str(n.get("severity") or "").lower()
        if sev in ("high", "critical"):
            host = _host_of(str(n.get("matched_at") or "")) or apex
            seen.add(host)
            add(host, "infra_interfaces")

    # ── Host-name signals: staging/internal environments (exact-label match) ─
    # Applied to any surfaced host so a clean-looking staging box still scores as
    # the attack surface it is; apex is the org row, never a staging/internal asset.
    for host in seen:
        if not host or host == apex:
            continue
        labels = set(re.split(r"[.\-]", host))
        if labels & _STAGING_LABELS:
            add(host, "staging")
        if labels & _INTERNAL_LABELS:
            add(host, "internal")

    # ── Pre-computed asset signals (from the surface probe: takeover, tls,
    #    security headers, login panels, dir-listing/version, EOL/downgrade). Each
    #    module already emits scorer keys, so we just union them onto their host. ─
    for entry in aggregate.get("asset_signals", []) or []:
        host = (entry.get("host") or apex).lower().strip()
        if not host:
            continue
        seen.add(host)
        for key in entry.get("signals", []) or []:
            add(host, key)

    # ── Mail posture (apex, org-level) ──────────────────────────────────────
    for m in aggregate.get("mail", []) or []:
        if not m.get("spf"):
            add(apex, "spf_absent")
        if (m.get("dmarc_policy") or "none") in ("none", "", None):
            add(apex, "dmarc_absent")
        if not m.get("dkim"):
            add(apex, "dkim_absent")
        if m.get("dnssec") is False:
            add(apex, "dnssec_off")

    # ── Open cloud storage (apex, org-level) ────────────────────────────────
    for key in ("s3scanner", "cloud_enum"):
        for bundle in aggregate.get(key, []) or []:
            if (bundle.get("open_count") or 0) > 0:
                add(apex, "open_cloud_storage")

    return signals


def score_surface(aggregate: dict, apex: str) -> dict:
    """Score every asset, sorted worst-first, plus the engagement report score.

    Returns {apex, report_score, assets:[{host, score, sensitivity, exposure,
    hygiene, band, is_apex, breakdown}]}. Only assets with ≥1 signal appear."""
    sigmap = extract_signals(aggregate, apex)
    scored = {host: score_asset(sigs) for host, sigs in sigmap.items()}
    assets = [{
        "host": host,
        "score": s.total,
        "sensitivity": s.sensitivity,
        "exposure": s.exposure,
        "hygiene": s.hygiene,
        "band": band(s.total),
        "is_apex": host == (apex or "").lower().strip(),
        "breakdown": s.breakdown,
    } for host, s in scored.items()]
    assets.sort(key=lambda a: (-a["score"], a["host"]))
    return {
        "apex": apex,
        "report_score": report_score(list(scored.values())),
        "assets": assets,
    }
