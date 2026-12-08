"""Proxy-pool test: each proxy reports its exit IP; credentials never come back."""
import asyncio

import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router
from src.config import load_config
from src.osint import egress_probe


def _fake_echo(table):
    """_echo_ip stand-in: table maps proxy (None = direct) to an IP or an exception."""
    async def echo(proxy, timeout):
        v = table[proxy]
        if isinstance(v, BaseException):
            raise v
        return v
    return echo


def test_label_masks_credentials():
    assert egress_probe.label("http://u:secret@proxy.example:8080") == "http://***@proxy.example:8080"
    assert egress_probe.label("socks5://user@10.0.0.1:1080") == "socks5://***@10.0.0.1:1080"
    assert egress_probe.label("socks5://127.0.0.1:1080") == "socks5://127.0.0.1:1080"
    assert egress_probe.label("http://u:p@[::1]:3128") == "http://***@[::1]:3128"


def test_probe_reports_ok_failed_and_leaking(monkeypatch):
    monkeypatch.setattr(egress_probe, "_echo_ip", _fake_echo({
        None: "198.51.100.7",
        "http://good:1": "203.0.113.5",
        "http://bad:2": ConnectionError("connection refused"),
        "http://leak:3": "198.51.100.7",
    }))
    out = asyncio.run(egress_probe.probe(["http://good:1", "http://bad:2", "http://leak:3"]))
    assert out["direct_ip"] == "198.51.100.7"
    good, bad, leak = out["results"]
    assert good["ok"] and good["ip"] == "203.0.113.5" and not good["same_as_direct"]
    assert not bad["ok"] and bad["ip"] is None and "refused" in bad["error"]
    assert not bad["same_as_direct"]
    assert leak["ok"] and leak["same_as_direct"]


def test_probe_never_leaks_password_in_errors(monkeypatch):
    p = "http://alice:hunter2@proxy.example:8080"
    monkeypatch.setattr(egress_probe, "_echo_ip", _fake_echo({
        None: "198.51.100.7", p: OSError(f"cannot reach {p} (pw hunter2)")}))
    r = asyncio.run(egress_probe.probe([p]))["results"][0]
    assert r["proxy"] == "http://***@proxy.example:8080"
    assert "hunter2" not in r["error"] and "alice" not in r["error"]


def test_probe_explains_missing_socks_support(monkeypatch):
    monkeypatch.setattr(egress_probe, "_echo_ip", _fake_echo({
        None: None,
        "socks5://127.0.0.1:1080": ImportError(
            "Using SOCKS proxy, but the 'socksio' package is not installed."),
    }))
    out = asyncio.run(egress_probe.probe(["socks5://127.0.0.1:1080"]))
    assert out["direct_ip"] is None
    assert "SOCKS support isn't installed" in out["results"][0]["error"]


def test_probe_direct_failure_still_tests_proxies(monkeypatch):
    monkeypatch.setattr(egress_probe, "_echo_ip", _fake_echo({
        None: TimeoutError(), "http://good:1": "203.0.113.5"}))
    out = asyncio.run(egress_probe.probe(["http://good:1"]))
    assert out["direct_ip"] is None
    assert out["results"][0]["ok"] and not out["results"][0]["same_as_direct"]


# ── route ────────────────────────────────────────────────────────────────────

def _client(tmp_path, monkeypatch, proxies=None):
    cfg = tmp_path / "config.yaml"
    body = {"llm": {"provider": "openai", "model": "gpt-4o", "api_key_env": "X"}}
    if proxies is not None:
        body["osint"] = {"egress": {"proxies": proxies}}
    cfg.write_text(yaml.safe_dump(body))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfg)
    monkeypatch.setattr(settings_mod, "get_config", lambda: load_config(str(cfg)))
    seen = []

    async def fake_probe(ps, **kw):
        seen.append(list(ps))
        return {"direct_ip": "198.51.100.7", "results": []}
    monkeypatch.setattr(egress_probe, "probe", fake_probe)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app), seen


def test_route_tests_the_draft_list_cleaned(tmp_path, monkeypatch):
    c, seen = _client(tmp_path, monkeypatch, proxies=["http://saved:1"])
    r = c.post("/api/settings/egress/test",
               json={"proxies": [" http://draft:1 ", "", "http://draft:1"]})
    assert r.status_code == 200
    assert seen == [["http://draft:1"]]


def test_route_falls_back_to_the_saved_pool(tmp_path, monkeypatch):
    c, seen = _client(tmp_path, monkeypatch, proxies=["http://saved:1"])
    assert c.post("/api/settings/egress/test", json={}).status_code == 200
    assert seen == [["http://saved:1"]]


def test_route_rejects_empty_bad_scheme_and_too_many(tmp_path, monkeypatch):
    c, seen = _client(tmp_path, monkeypatch)
    assert c.post("/api/settings/egress/test", json={}).status_code == 400
    assert c.post("/api/settings/egress/test", json={"proxies": ["ftp://x:21"]}).status_code == 400
    many = [f"http://p{i}:80" for i in range(egress_probe.MAX_PROXIES + 1)]
    assert c.post("/api/settings/egress/test", json={"proxies": many}).status_code == 400
    assert seen == []


def test_probe_explains_unsupported_scheme(monkeypatch):
    monkeypatch.setattr(egress_probe, "_echo_ip", _fake_echo({
        None: None,
        "socks4://127.0.0.1:1080": ValueError(
            "Unknown scheme for proxy URL URL('socks4://127.0.0.1:1080')"),
    }))
    out = asyncio.run(egress_probe.probe(["socks4://127.0.0.1:1080"]))
    assert "socks4 isn't supported" in out["results"][0]["error"]
