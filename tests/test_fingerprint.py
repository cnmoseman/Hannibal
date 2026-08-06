"""Product/service fingerprinting — pure recognizer + its scoring contribution."""
from __future__ import annotations

from src.webscan import fingerprint as fp
from src.osint.active_funnel.scoring import signals_from_fingerprint


def test_banner_match_cloud_storage():
    r = fp.identify(server="AmazonS3")
    assert r is not None and r.product == "Amazon S3"
    assert r.role == "cloud storage" and r.source == "banner"


def test_banner_match_is_case_insensitive_and_substring():
    r = fp.identify(server="nginx + OpenVPN-AS/2.11")
    assert r is not None and r.product == "OpenVPN Access Server" and r.role == "remote access"


def test_favicon_match_devops_role():
    # Jenkins favicon mmh3, as httpx emits it (a string).
    r = fp.identify(server="Jetty(9.4)", favicon_hash="81586312")
    assert r is not None and r.product == "Jenkins" and r.role == "dev/ops infrastructure"
    assert r.source == "favicon"


def test_favicon_match_negative_hash():
    r = fp.identify(favicon_hash="-919788577")   # HashiCorp Vault
    assert r is not None and r.product == "HashiCorp Vault"


def test_banner_wins_over_favicon():
    # A recognized banner is authoritative; favicon is only the fallback.
    r = fp.identify(server="AmazonS3", favicon_hash="81586312")
    assert r.source == "banner" and r.product == "Amazon S3"


def test_label_only_fingerprint_has_no_role():
    r = fp.identify(server="Kestrel")
    assert r is not None and r.product == "ASP.NET Kestrel" and r.role is None


def test_no_match_returns_none():
    assert fp.identify(server="nginx", favicon_hash="") is None
    assert fp.identify(server="", favicon_hash="not-an-int") is None
    assert fp.identify() is None


def test_fingerprint_role_feeds_score_signals():
    # A remote-access fingerprint on an unnamed host contributes high_value_login even though
    # the hostname implies nothing.
    data = {"fingerprints": [{"product": "Fortinet FortiGate", "role": "remote access"}]}
    sig = signals_from_fingerprint("host1.example.com", data)
    assert sig.get("high_value_login") is True


def test_label_only_fingerprint_adds_no_signal():
    data = {"fingerprints": [{"product": "ASP.NET Kestrel", "role": None}]}
    sig = signals_from_fingerprint("host2.example.com", data)
    # Only the incidental banner/unshielded signals — no role-derived sensitivity keys.
    assert "high_value_login" not in sig and "admin_tools" not in sig


# ── Phase 2: header + cookie signatures ──

def test_cookie_signature_vpn():
    fps = fp.identify_headers(cookie_names=["SVPNCOOKIE", "extra"])
    assert any(f.product == "Fortinet FortiGate SSL-VPN" and f.role == "remote access"
               and f.source == "cookie" for f in fps)


def test_cookie_prefix_shibboleth():
    fps = fp.identify_headers(cookie_names=["_shibsession_64656661756c74"])
    assert fps and fps[0].product == "Shibboleth" and fps[0].role == "authentication"


def test_header_signature_and_value_regex():
    # Presence match + a value-regex match (Via: cloudfront), from a lowercased header map.
    fps = fp.identify_headers(headers={"x-jenkins": "2.4", "via": "1.1 abc.cloudfront.net"})
    prods = {f.product for f in fps}
    assert "Jenkins" in prods and "Amazon CloudFront" in prods


def test_header_value_regex_no_false_match():
    # `via` present but not CloudFront/Heroku → no CDN label from it.
    fps = fp.identify_headers(headers={"via": "1.1 squid"})
    assert all(f.product not in ("Amazon CloudFront", "Heroku") for f in fps)


def test_identify_all_combines_product_and_headers():
    fps = fp.identify_all(server="AmazonS3", headers={"x-amz-cf-id": "z"},
                          cookie_names=["SMSESSION"])
    prods = [f.product for f in fps]
    assert "Amazon S3" in prods and "Amazon CloudFront" in prods and "CA SiteMinder" in prods
    assert prods[0] == "Amazon S3"          # banner product leads


def test_multiple_fingerprint_roles_all_score():
    data = {"fingerprints": [{"product": "CA SiteMinder", "role": "authentication"},
                             {"product": "Fortinet FortiGate SSL-VPN", "role": "remote access"}]}
    sig = signals_from_fingerprint("edge.example.com", data)
    assert sig.get("auth_identity") is True and sig.get("high_value_login") is True


def test_cookie_names_from_collapsed_set_cookie():
    # The batched-probe shape: several cookies joined into one Set-Cookie value.
    v = "DSID=abc; Path=/; Secure, MRHSession=def; HttpOnly, foo=bar"
    names = fp.cookie_names_from_set_cookie(v)
    assert "DSID" in names and "MRHSession" in names and "foo" in names
