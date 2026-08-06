"""Subdomain categorizer — inferred role (pure) + liveness probe (injected fetch).

Buckets discovered subdomains by likely purpose and pentest priority, and optionally
probes whether each is live and what stack it runs.
"""
from __future__ import annotations

from src.osint import subdomain_cat as S


# ---- role inference (pure) ----------------------------------------------------
def test_role_non_prod_is_high():
    role, prio = S.infer_role("dev.target.com")
    assert prio == "high" and "non-prod" in role


def test_role_api_is_high():
    role, prio = S.infer_role("api.target.com")
    assert prio == "high" and "api" in role.lower()


def test_role_auth_is_high():
    _, prio = S.infer_role("sso.target.com")
    assert prio == "high"


def test_role_devops_matches_inner_label():
    role, prio = S.infer_role("jenkins.ci.target.com")
    assert prio == "high" and "infra" in role.lower()


def test_role_cloud_storage_is_high():
    for h in ("s3.target.com", "backups.target.com", "objectstore.target.com"):
        role, prio = S.infer_role(h)
        assert role == "cloud storage" and prio == "high", h


def test_role_legacy():
    role, prio = S.infer_role("legacy.target.com")
    assert role == "legacy" and prio == "medium"


def test_role_cdn_is_low():
    _, prio = S.infer_role("cdn.target.com")
    assert prio == "low"


def test_role_mail_is_medium():
    _, prio = S.infer_role("mail.target.com")
    assert prio == "medium"


def test_role_unknown_defaults_medium():
    role, prio = S.infer_role("shop.target.com")
    assert role == "unknown" and prio == "medium"


def test_role_no_false_match_inside_registered_domain():
    # "api" must not match inside "apitools" — label-boundary only.
    role, _ = S.infer_role("apitools.target.com")
    assert role == "unknown"


def test_role_ignores_keyword_in_registered_domain():
    # 'dev' is in the registered domain 'devhub.com', not the subdomain — must be ignored.
    role, _ = S.infer_role("shop.devhub.com")
    assert role == "unknown"
    # apex / 2-label hosts have no subdomain to classify.
    assert S.infer_role("github.com") == ("unknown", "medium")


# ---- categorize (pure, no network) --------------------------------------------
def test_categorize_sorts_high_priority_first():
    infos = S.categorize(["cdn.target.com", "admin.target.com", "shop.target.com"])
    assert infos[0].host == "admin.target.com" and infos[0].priority == "high"
    assert infos[-1].priority == "low"


def test_categorize_dedupes_and_lowercases():
    infos = S.categorize(["API.target.com", "api.target.com"])
    assert len(infos) == 1 and infos[0].host == "api.target.com"


# ---- liveness probe (injected) ------------------------------------------------
async def test_probe_liveness_live_host():
    async def resolve(host):
        return "10.0.0.5"

    async def fetch(url):
        return 200, {"server": "nginx", "scheme-used": url.split("://")[0]}

    live = await S.probe_liveness("api.target.com", resolve=resolve, fetch=fetch)
    assert live["resolves"] is True and live["ip"] == "10.0.0.5"
    assert live["http_status"] == 200 and live["server"] == "nginx"


async def test_probe_liveness_dead_host():
    async def resolve(host):
        return None

    async def fetch(url):
        raise AssertionError("should not fetch an unresolvable host")

    live = await S.probe_liveness("gone.target.com", resolve=resolve, fetch=fetch)
    assert live["resolves"] is False and live["http_status"] is None


# ---- enrich (role + liveness) -------------------------------------------------
async def test_enrich_combines_role_and_liveness():
    async def fake_probe(host):
        return {"resolves": True, "ip": "1.2.3.4", "http_status": 200,
                "scheme": "https", "server": "nginx"}

    infos = await S.enrich(["api.target.com", "cdn.target.com"], probe=fake_probe)
    by_host = {i.host: i for i in infos}
    assert by_host["api.target.com"].priority == "high"
    assert by_host["api.target.com"].http_status == 200
    assert by_host["cdn.target.com"].server == "nginx"
    assert "HIGH" in S.render(infos)
