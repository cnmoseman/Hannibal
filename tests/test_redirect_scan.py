"""Open-redirect scanner (Discover openredirect-scanner.py, reimplemented native).

Pure detection/build helpers are unit-tested; orchestration uses an injected request fn
(no network). Only read-only GET probes are issued.
"""
from __future__ import annotations

from src.webscan import redirect_scan as R

C = R.CANARY  # "evil.example.com"


# ---- Location-based detection -------------------------------------------------
def test_offsite_scheme_host():
    assert R.location_is_offsite(f"https://{C}/x") is not None


def test_offsite_protocol_relative():
    assert R.location_is_offsite(f"//{C}") is not None


def test_offsite_backslash_folds_to_slash():
    assert R.location_is_offsite(f"/\\{C}") is not None      # browsers treat \ as /


def test_offsite_userinfo_bypass():
    assert R.location_is_offsite(f"https://legit.test@{C}/") is not None


def test_offsite_single_slash_scheme():
    assert R.location_is_offsite(f"https:/{C}") is not None


def test_same_origin_path_is_safe():
    assert R.location_is_offsite("/account/home") is None


def test_canary_only_in_path_is_safe():
    # Redirecting to our own host with the canary sitting in the PATH is not an open redirect.
    assert R.location_is_offsite(f"https://trusted.site/{C}") is None


# ---- body (client-side) detection ---------------------------------------------
def test_body_meta_refresh():
    html = f"<meta http-equiv='refresh' content='0;url=https://{C}/'>"
    assert R.body_redirect(html) is not None


def test_body_js_location():
    assert R.body_redirect(f"<script>window.location='https://{C}'</script>") is not None


def test_body_clean():
    assert R.body_redirect("<html>nothing here</html>") is None


# ---- detect() combines status + headers + body --------------------------------
def test_detect_requires_redirect_status_for_location():
    # A 200 with a Location-like header is not a redirect.
    assert R.detect(200, {"location": f"https://{C}"}, "") is None
    assert R.detect(302, {"location": f"https://{C}"}, "") is not None


# ---- URL builder keeps other params, injects raw payload ----------------------
def test_build_preserves_and_injects_raw():
    out = R._build("http://t/login?next=/home&x=1", "next", f"//{C}")
    assert "x=1" in out
    assert f"next=//{C}" in out          # payload not re-encoded


# ---- orchestration with injected request --------------------------------------
async def test_scan_finds_open_redirect():
    async def fake(url):
        # Vulnerable when a payload aiming at the canary is reflected into a 302 Location.
        if C in url:
            return 302, {"location": f"https://{C}/landing"}, ""
        return 200, {}, "<html>ok</html>"

    res = await R.scan("http://target.local/go?next=/home", request=fake)
    assert res.finding_count() >= 1
    assert "open-redirect" in res.summary().lower()


async def test_scan_clean_target():
    async def fake(url):
        return 200, {}, "<html>ok</html>"

    res = await R.scan("http://target.local/go?next=/home", request=fake)
    assert res.finding_count() == 0
    assert "no open redirect" in res.summary().lower()
