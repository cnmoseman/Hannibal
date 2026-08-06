"""WAF detection (Discover dev-waf-detect, reimplemented native).

Two independent signals are unit-tested as pure functions, plus an orchestration test
with an injected fetch so no network is touched.
"""
from __future__ import annotations

from src.webscan import waf


# ---- signature matching -------------------------------------------------------
def test_match_signatures_finds_cloudflare_in_headers():
    headers = {"Server": "cloudflare", "CF-RAY": "abc123-IAD"}
    assert "Cloudflare" in waf.match_signatures(headers, "")


def test_match_signatures_finds_waf_in_body():
    body = "<html><title>Request blocked by Imperva Incapsula</title></html>"
    found = waf.match_signatures({}, body)
    assert "Imperva Incapsula" in found


def test_match_signatures_clean_response_returns_empty():
    headers = {"Server": "Microsoft-IIS/8.5", "Content-Type": "text/html"}
    assert waf.match_signatures(headers, "<html>hello</html>") == []


def test_match_signatures_recognizes_zscaler_browser_access():
    # The `Server: ZBA/1.0` banner marks a Zscaler ZPA Browser Access broker.
    assert "Zscaler ZPA (Browser Access)" in waf.match_signatures({"Server": "ZBA/1.0"}, "")
    assert "Zscaler ZPA (Browser Access)" not in waf.match_signatures({"Server": "nginx"}, "")


# ---- behavioral inference -----------------------------------------------------
def test_behavioral_waf_true_when_attack_blocked():
    assert waf.behavioral_waf(200, 403) is True
    assert waf.behavioral_waf(200, 406) is True
    assert waf.behavioral_waf(200, 429) is True


def test_behavioral_waf_false_when_both_ok():
    assert waf.behavioral_waf(200, 200) is False


def test_behavioral_waf_false_when_baseline_already_error():
    # A site that 500s on the benign request isn't evidence of a WAF.
    assert waf.behavioral_waf(500, 403) is False


def test_behavioral_waf_false_on_missing_data():
    assert waf.behavioral_waf(None, 403) is False
    assert waf.behavioral_waf(200, None) is False


# ---- orchestration with injected fetch ----------------------------------------
async def test_detect_signature_path():
    async def fake_get(url, attack):
        if attack:
            return 200, {}, ""
        return 200, {"CF-RAY": "x"}, "<html></html>"

    res = await waf.detect("http://target.local/", get=fake_get)
    assert res.detected is True
    assert "Cloudflare" in res.wafs
    assert "DETECTED" in res.summary()


async def test_detect_behavioral_only():
    async def fake_get(url, attack):
        return (403, {}, "blocked") if attack else (200, {"Server": "nginx"}, "ok")

    res = await waf.detect("http://target.local/", get=fake_get)
    assert res.detected is True
    assert res.behavioral is True
    assert res.wafs == []  # no signature, behavioral inference only


async def test_detect_clean_target_reports_none():
    async def fake_get(url, attack):
        return 200, {"Server": "Microsoft-IIS/8.5"}, "<html>app</html>"

    res = await waf.detect("http://target.local/", get=fake_get)
    assert res.detected is False
    assert "none" in res.summary().lower()
