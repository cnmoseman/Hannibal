"""Attack-surface scorer (Frogy 2.0 / "Orbis" model, reimplemented native).

Each discovered asset (host/endpoint) is scored 0–100 from three capped buckets:
Sensitivity (what it is), Exposure (how reachable/attackable it is), and Hygiene
(TLS/mail/header weaknesses). The report score is the mean of the top-5 assets —
a small number of ugly assets should dominate, exactly as Frogy intends.

Design principles:
- **Data-driven:** every weight lives in the `SIGNALS` table, not in code. Weights
  are a tunable starting point (from Frogy), not gospel — adjust the table freely.
- **Explainable:** `score_asset` returns a `breakdown` listing every signal that
  fired with its bucket and points, so a score can always be justified (cite-or-omit).
- **Pure:** input is a plain `{signal_key: truthy}` dict the OSINT layer assembles
  from existing tool output; no I/O here, so it's trivially testable.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Per-bucket caps: a single bucket can't run away with the score.
BUCKET_CAPS: dict[str, int] = {"sensitivity": 40, "exposure": 35, "hygiene": 25}
MAX_SCORE = sum(BUCKET_CAPS.values())  # 100

# (key, bucket, points, description). A signal contributes `points` to its bucket
# when the asset's signal dict has that key set truthy. Buckets are capped after.
SIGNALS: list[tuple[str, str, int, str]] = [
    # ── Sensitivity — what the asset is (cap 40) ────────────────────────────
    ("internal",            "sensitivity", 12, "Internal-only / intranet asset exposed externally"),
    ("admin_tools",         "sensitivity", 12, "Admin tooling (Kibana/Grafana/Jenkins/…)"),
    ("crawl_complexity",    "sensitivity", 12, "High application/crawl complexity"),
    ("auth_identity",       "sensitivity",  8, "Authentication / identity provider"),
    ("exposed_storage",     "sensitivity",  8, "Exposed storage surface"),
    ("error_pages",         "sensitivity",  8, "Verbose error pages / stack traces"),
    ("staging",             "sensitivity",  6, "Staging / pre-prod environment"),
    ("api",                 "sensitivity",  6, "API surface"),
    ("cms",                 "sensitivity",  6, "Content-management system"),
    ("db_footprint",        "sensitivity",  7, "Database footprint / admin"),
    ("high_risk_vendor",    "sensitivity",  6, "High-risk third-party vendor"),
    ("serverless",          "sensitivity",  5, "Serverless / function endpoint"),
    ("saas",                "sensitivity",  3, "SaaS-hosted asset"),

    # ── Exposure — how reachable / attackable (cap 35) ──────────────────────
    ("open_cloud_storage",  "exposure",    20, "Open/public cloud storage bucket"),
    ("http_login",          "exposure",    20, "Login form served over plaintext HTTP"),
    ("confirmed_takeover",  "exposure",    20, "Confirmed subdomain takeover"),
    ("mgmt_ports",          "exposure",    15, "Exposed management ports (SSH/RDP/WinRM/…)"),
    ("internet_svc_count",  "exposure",    14, "Many internet-facing services"),
    ("https_auth",          "exposure",    12, "HTTPS authentication endpoint"),
    ("db_ports",            "exposure",    12, "Exposed database ports"),
    ("crawl_pages",         "exposure",    12, "Large crawlable page surface"),
    ("high_value_login",    "exposure",    10, "High-value login (admin/VPN/webmail)"),
    ("potential_takeover",  "exposure",    10, "Potential subdomain takeover (dangling CNAME)"),
    ("admin_titles",        "exposure",    10, "Admin-panel page titles"),
    ("dir_listing",         "exposure",    10, "Directory listing enabled"),
    ("unshielded_cdn",      "exposure",    10, "Origin reachable / not shielded by CDN/WAF"),
    ("infra_interfaces",    "exposure",     6, "Infrastructure management interfaces"),
    ("tls_handshake_fail",  "exposure",     6, "TLS handshake failures"),
    ("http_403",            "exposure",     4, "403-gated content present"),
    ("http_5xx",            "exposure",     4, "5xx server errors"),

    # ── Hygiene — TLS / mail / header weaknesses (cap 25) ────────────────────
    ("expired_tls",         "hygiene",     20, "Expired TLS certificate"),
    ("ssl3",                "hygiene",     18, "SSLv3 supported"),
    ("null_anon_ciphers",   "hygiene",     18, "NULL / anonymous ciphers"),
    ("missing_sec_headers", "hygiene",     12, "Missing security headers"),
    ("rc4_des_3des",        "hygiene",     12, "RC4 / DES / 3DES ciphers"),
    ("tls10_11",            "hygiene",     12, "TLS 1.0 / 1.1 supported"),
    ("cors_wildcard",       "hygiene",     12, "CORS wildcard origin"),
    ("cert_lt_7d",          "hygiene",     12, "Certificate expires in < 7 days"),
    ("cors_null",           "hygiene",     10, "CORS null origin reflected"),
    ("eol_servers",         "hygiene",     10, "End-of-life server software"),
    ("self_signed",         "hygiene",      8, "Self-signed certificate"),
    ("debug_pages",         "hygiene",      8, "Debug pages exposed"),
    ("weak_rsa",            "hygiene",      8, "Weak RSA key (< 2048-bit)"),
    ("cbc",                 "hygiene",      6, "CBC-mode ciphers"),
    ("dev_servers",         "hygiene",      6, "Dev-grade server software"),
    ("cert_lt_30d",         "hygiene",      6, "Certificate expires in < 30 days"),
    ("downgrade_redirect",  "hygiene",      6, "HTTPS→HTTP downgrade redirect"),
    ("dmarc_absent",        "hygiene",      6, "DMARC record absent"),
    ("version_disclosure",  "hygiene",      5, "Software version disclosure"),
    ("spf_absent",          "hygiene",      4, "SPF record absent"),
    ("unknown_cert",        "hygiene",      4, "Unknown / untrusted certificate issuer"),
    ("wildcard_cert",       "hygiene",      4, "Wildcard certificate"),
    ("dkim_absent",         "hygiene",      3, "DKIM record absent"),
    ("dnssec_off",          "hygiene",      2, "DNSSEC not enabled"),
]

# Fast lookup: key → (bucket, points, desc).
_SIGNAL_INDEX: dict[str, tuple[str, int, str]] = {k: (b, p, d) for k, b, p, d in SIGNALS}


@dataclass
class AssetScore:
    sensitivity: int
    exposure: int
    hygiene: int
    total: int
    breakdown: list[dict] = field(default_factory=list)  # [{key, bucket, points, desc}]


def score_asset(signals: dict) -> AssetScore:
    """Score one asset from its `{signal_key: truthy}` dict. Unknown keys are
    ignored; every recognised, truthy key adds its weight to its (capped) bucket."""
    raw: dict[str, int] = {"sensitivity": 0, "exposure": 0, "hygiene": 0}
    breakdown: list[dict] = []
    for key, value in (signals or {}).items():
        if not value:
            continue
        hit = _SIGNAL_INDEX.get(key)
        if not hit:
            continue
        bucket, points, desc = hit
        raw[bucket] += points
        breakdown.append({"key": key, "bucket": bucket, "points": points, "desc": desc})

    sens = min(raw["sensitivity"], BUCKET_CAPS["sensitivity"])
    exp = min(raw["exposure"], BUCKET_CAPS["exposure"])
    hyg = min(raw["hygiene"], BUCKET_CAPS["hygiene"])
    # Worst-first within the explanation so the report reads top-down by impact.
    breakdown.sort(key=lambda b: -b["points"])
    return AssetScore(sensitivity=sens, exposure=exp, hygiene=hyg,
                      total=sens + exp + hyg, breakdown=breakdown)


def report_score(assets: list[AssetScore], top_n: int = 5) -> float:
    """Engagement-level score = mean of the top-N asset totals (Frogy's method).
    A few high-risk assets dominate rather than being diluted by a long clean tail."""
    if not assets:
        return 0.0
    top = sorted((a.total for a in assets), reverse=True)[:top_n]
    return round(sum(top) / len(top), 1)
