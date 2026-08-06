"""User-Agent repository: validation rejects malformed/stale UAs, client hints stay coherent
with the UA, and the loader always yields a non-empty validated rotation."""
from src.osint import user_agents as ua


# The exact malformed UA that prompted this work: a WebKit UA missing "(KHTML, like Gecko)".
MALFORMED = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36"
GOOD_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
GOOD_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
GOOD_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0"


def test_rejects_malformed_webkit_missing_khtml():
    assert not ua.is_valid_ua(MALFORMED)


def test_accepts_well_formed():
    assert ua.is_valid_ua(GOOD_CHROME)
    assert ua.is_valid_ua(GOOD_FIREFOX)
    assert ua.is_valid_ua(GOOD_EDGE)


def test_rejects_junk():
    for bad in ("", "curl/8.0", "python-requests/2.31", "Mozilla/5.0",
                "Mozilla/5.0 (Windows) Firefox/140.0"):   # Firefox w/o Gecko token
        assert not ua.is_valid_ua(bad), bad


def test_hints_match_version_and_platform():
    h = ua.derive_hints(GOOD_CHROME)
    assert 'v="150"' in h["Sec-Ch-Ua"] and "Google Chrome" in h["Sec-Ch-Ua"]
    assert h["Sec-Ch-Ua-Platform"] == '"Windows"' and h["Sec-Ch-Ua-Mobile"] == "?0"
    e = ua.derive_hints(GOOD_EDGE)
    assert "Microsoft Edge" in e["Sec-Ch-Ua"] and 'v="150"' in e["Sec-Ch-Ua"]


def test_firefox_and_safari_send_no_hints():
    assert ua.derive_hints(GOOD_FIREFOX) == {}
    safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
    assert ua.derive_hints(safari) == {}


def test_build_personas_dedupes_and_drops_invalid():
    personas = ua.build_personas([GOOD_CHROME, GOOD_CHROME, MALFORMED, "junk"])
    assert len(personas) == 1 and personas[0]["ua"] == GOOD_CHROME
    assert personas[0]["hints"]["Sec-Ch-Ua-Platform"] == '"Windows"'


def test_builtin_fallback_all_valid():
    assert ua.BUILTIN_UAS and all(ua.is_valid_ua(u) for u in ua.BUILTIN_UAS)


def test_load_personas_always_nonempty_and_valid():
    personas = ua.load_personas()
    assert personas and all(ua.is_valid_ua(p["ua"]) for p in personas)


def test_load_falls_back_when_file_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(ua, "DATA_PATH", tmp_path / "nope.json")
    personas = ua.load_personas()
    assert {p["ua"] for p in personas} == set(ua.BUILTIN_UAS)


def test_load_ignores_malformed_file_entries(monkeypatch, tmp_path):
    import json
    p = tmp_path / "user_agents.json"
    p.write_text(json.dumps({"user_agents": [MALFORMED, GOOD_CHROME]}))
    monkeypatch.setattr(ua, "DATA_PATH", p)
    personas = ua.load_personas()
    assert [x["ua"] for x in personas] == [GOOD_CHROME]   # malformed dropped, good kept


def test_write_and_status_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setattr(ua, "DATA_PATH", tmp_path / "user_agents.json")
    payload = ua.write_repository([GOOD_CHROME, GOOD_FIREFOX, MALFORMED], "test://src")
    assert payload["count"] == 2 and payload["source"] == "test://src"   # malformed dropped
    status = ua.repository_status()
    assert status["count"] == 2 and status["using_refreshed_file"] and status["source"] == "test://src"


def test_extract_versions_takes_freshest():
    raw = [GOOD_CHROME,   # Chrome/150
           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
           GOOD_FIREFOX,  # Firefox/140
           "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15"]
    v = ua._extract_versions(raw)
    assert v["chrome"] == 151 and v["firefox"] == 140 and v["safari"] == "18.2"
    assert v["ios"] == "18_2"        # derived from Safari version when no iPhone UA is present


def test_compose_realistic_is_current_and_diverse():
    import re
    pool = ua._compose_realistic({"chrome": 151, "edge": 150, "firefox": 153,
                                  "safari": "18.2", "ios": "18_2"})
    assert all(ua.is_valid_ua(u) for u in pool)
    # stamps the freshest pulled versions onto the templates
    assert any("Chrome/151.0.0.0" in u for u in pool)
    assert any("Version/18.2" in u for u in pool) and any("iPhone OS 18_2" in u for u in pool)
    # realistic spread: desktop + mobile across several OSes, Edge present
    assert any("iPhone" in u for u in pool) and any("Android" in u for u in pool)
    assert any("Windows" in u for u in pool) and any("Macintosh" in u for u in pool)
    assert any("Edg/" in u for u in pool)
    # Chrome majors are spread across recent versions, not all clustered on one.
    majors = {m.group(1) for u in pool if (m := re.search(r"Chrome/(\d+)\.", u))}
    assert majors >= {"151", "150", "149"}
    # Edge carries the SAME version on both its Chromium and Edg tokens (a mismatch is a tell).
    edge = next(u for u in pool if "Edg/" in u)
    assert re.search(r"Chrome/(\d+)\.", edge).group(1) == re.search(r"Edg/(\d+)\.", edge).group(1)
    # Linux desktop is a token slice, not a third of the pool, and the stale device is gone
    assert len([u for u in pool if "X11; Linux" in u]) <= 2
    assert not any("Pixel 8" in u for u in pool)


# ── Settings endpoints (network mocked — hermetic) ──────────────────────────────
def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from src.api.routes.settings import router
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_get_user_agents_endpoint():
    r = _client().get("/api/settings/user-agents")
    assert r.status_code == 200 and r.json()["count"] >= 1


def test_refresh_endpoint_pulls_and_reloads(monkeypatch):
    from src.osint import http_client
    monkeypatch.setattr(ua, "refresh_repository",
                        lambda: {"updated": "now", "source": "test://feed", "count": 1,
                                 "user_agents": [GOOD_CHROME]})
    reloaded = {}
    monkeypatch.setattr(http_client, "reload_personas", lambda: reloaded.setdefault("n", 7))
    r = _client().post("/api/settings/user-agents/refresh")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] and body["count"] == 7 and body["source"] == "test://feed"
    assert reloaded == {"n": 7}          # live reload was triggered


def test_refresh_endpoint_reports_failure(monkeypatch):
    def _boom():
        raise RuntimeError("all UA sources failed")
    monkeypatch.setattr(ua, "refresh_repository", _boom)
    r = _client().post("/api/settings/user-agents/refresh")
    assert r.status_code == 503 and "refresh failed" in r.json()["detail"].lower()
