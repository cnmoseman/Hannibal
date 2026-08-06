"""Signal extractor: aggregated OSINT findings → per-asset signals + surface score."""
from src.scoring.extract import extract_signals, score_surface, band, _host_of


def test_band_thresholds():
    assert band(70) == "critical" and band(100) == "critical"
    assert band(45) == "high" and band(69) == "high"
    assert band(20) == "medium" and band(44) == "medium"
    assert band(19) == "low" and band(0) == "low"


def test_host_of_url():
    assert _host_of("https://admin.acme.com:8443/login") == "admin.acme.com"
    assert _host_of("acme.com") == "acme.com"


def test_ports_map_to_mgmt_and_db():
    agg = {"ports": [
        {"target": "acme.com", "port": 22}, {"target": "acme.com", "port": 3306},
        {"target": "acme.com", "port": 80},                 # not scored
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["acme.com"] == {"mgmt_ports": True, "db_ports": True}


def test_web_admin_login_and_status_signals():
    agg = {"web": [
        {"url": "http://vpn.acme.com/", "title": "Login", "status": "200", "tech": ""},
        {"url": "https://admin.acme.com/", "title": "Admin Dashboard", "status": "403", "tech": "WordPress"},
    ]}
    sig = extract_signals(agg, "acme.com")
    # plaintext login + "vpn" host label marks internal infra exposed externally
    assert sig["vpn.acme.com"] == {"http_login": True, "internal": True}
    assert sig["admin.acme.com"] == {"admin_titles": True, "http_403": True, "cms": True}


def test_org_level_signals_attach_to_apex():
    agg = {
        "mail": [{"spf": "", "dmarc_policy": "none", "dkim": [], "dnssec": False}],
        "s3scanner": [{"open_count": 1, "buckets": [{}]}],
        "cloud_enum": [{"open_count": 0}],                    # nothing public → no signal
    }
    sig = extract_signals(agg, "acme.com")
    assert sig["acme.com"] == {
        "spf_absent": True, "dmarc_absent": True, "dkim_absent": True,
        "dnssec_off": True, "open_cloud_storage": True,
    }


def test_nuclei_high_severity_only():
    agg = {"nuclei": [
        {"matched_at": "https://web.acme.com/x", "severity": "critical"},
        {"matched_at": "https://web.acme.com/y", "severity": "info"},   # ignored
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["web.acme.com"] == {"infra_interfaces": True}


def test_score_surface_ranks_and_bands():
    agg = {
        "ports": [{"target": "db.acme.com", "port": 3306}, {"target": "db.acme.com", "port": 22}],
        "web": [{"url": "http://login.acme.com/", "title": "Sign in", "status": "200"}],
        "mail": [{"spf": "", "dmarc_policy": "none", "dkim": []}],
        "s3scanner": [{"open_count": 2}],
    }
    out = score_surface(agg, "acme.com")
    hosts = [a["host"] for a in out["assets"]]
    # apex carries open cloud storage (+20) + mail (6+4+3) = 33 → highest
    assert out["assets"][0]["host"] == "acme.com"
    assert out["assets"][0]["is_apex"] is True
    assert all(a["score"] > 0 for a in out["assets"])         # only scored assets appear
    assert set(hosts) == {"acme.com", "db.acme.com", "login.acme.com"}
    assert out["report_score"] > 0
    # every asset has an explainable, non-empty breakdown
    assert all(a["breakdown"] for a in out["assets"])


def test_empty_aggregate_scores_nothing():
    out = score_surface({}, "acme.com")
    assert out["assets"] == [] and out["report_score"] == 0.0


# ── Phase A polish: signals derived from existing http_probe data ────────────

def test_admin_tools_and_version_from_tech_and_title():
    agg = {"web": [
        {"url": "https://mon.acme.com/", "title": "Grafana", "status": "200",
         "tech": "Web Server: nginx/1.18.0"},
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["mon.acme.com"]["admin_tools"] is True         # Grafana in title
    assert sig["mon.acme.com"]["version_disclosure"] is True  # nginx/1.18.0


def test_api_signal_from_url_path():
    agg = {"web": [
        {"url": "https://acme.com/api/v1/users", "title": "", "status": "200", "tech": ""},
        {"url": "https://acme.com/graphql", "title": "GraphQL", "status": "200", "tech": ""},
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["acme.com"]["api"] is True


def test_eol_server_signal():
    agg = {"web": [
        {"url": "https://old.acme.com/", "title": "", "status": "200",
         "tech": "Web Server: Apache/2.2.15, Runtime: PHP/5.4.16"},
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["old.acme.com"]["eol_servers"] is True
    assert sig["old.acme.com"]["version_disclosure"] is True


def test_staging_and_internal_from_host_labels():
    agg = {"web": [
        {"url": "https://staging.acme.com/", "title": "Home", "status": "200", "tech": ""},
        {"url": "https://intranet.acme.com/", "title": "Home", "status": "200", "tech": ""},
    ]}
    sig = extract_signals(agg, "acme.com")
    assert sig["staging.acme.com"].get("staging") is True
    assert sig["intranet.acme.com"].get("internal") is True


def test_host_label_signals_no_substring_false_positive():
    # "developer" contains "dev", "latest" contains "test" — exact-label match must
    # NOT flag either as staging. Neither has any other signal, so they don't score.
    agg = {"web": [
        {"url": "https://developer.acme.com/", "title": "Docs", "status": "200", "tech": ""},
        {"url": "https://latest.acme.com/", "title": "Docs", "status": "200", "tech": ""},
    ]}
    sig = extract_signals(agg, "acme.com")
    assert "staging" not in sig.get("developer.acme.com", {})
    assert "staging" not in sig.get("latest.acme.com", {})


def test_host_label_signals_skip_apex():
    # A staging/internal marker on the apex row itself is meaningless — never flag it.
    agg = {"web": [
        {"url": "https://internal.acme.com/", "title": "Login", "status": "200", "tech": ""}],
        "mail": [{"spf": "", "dmarc_policy": "none", "dkim": []}]}
    sig = extract_signals(agg, "internal.acme.com")   # apex itself looks "internal"
    assert "internal" not in sig.get("internal.acme.com", {})
