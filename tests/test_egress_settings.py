"""Egress settings route: read/write osint.egress in config.yaml."""
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router
from src.config import load_config


def _client(cfgfile, monkeypatch):
    # Point both the write path (_CONFIG_PATH) and the read path (get_config) at the
    # temp file, so responses reflect the temp config rather than the cwd config.yaml.
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    monkeypatch.setattr(settings_mod, "get_config", lambda: load_config(str(cfgfile)))
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _seed(tmp_path, osint=None):
    cfg = tmp_path / "config.yaml"
    body = {"llm": {"provider": "openai", "model": "gpt-4o", "api_key_env": "X"}}
    if osint is not None:
        body["osint"] = osint
    cfg.write_text(yaml.safe_dump(body))
    return cfg


def test_get_defaults_when_unset(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).get("/api/settings/egress")
    assert r.status_code == 200
    assert r.json() == {"proxies": [], "policy": "per-host"}


def test_patch_writes_proxies_and_policy(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/egress", json={
        "proxies": ["socks5://127.0.0.1:1080", "http://u:p@h:8080"],
        "policy": "round-robin"})
    assert r.status_code == 200
    assert r.json() == {"proxies": ["socks5://127.0.0.1:1080", "http://u:p@h:8080"],
                        "policy": "round-robin"}
    # Persisted under osint.egress; the llm section is preserved.
    raw = yaml.safe_load(cfg.read_text())
    assert raw["osint"]["egress"]["policy"] == "round-robin"
    assert raw["llm"]["provider"] == "openai"


def test_patch_trims_dedupes_and_drops_blanks(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/egress", json={
        "proxies": ["  socks5://1.2.3.4:1080 ", "", "socks5://1.2.3.4:1080", "http://h:80"]})
    assert r.json()["proxies"] == ["socks5://1.2.3.4:1080", "http://h:80"]


def test_patch_rejects_bad_scheme(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/egress", json={"proxies": ["ftp://nope:21"]})
    assert r.status_code == 400
    assert "must start with" in r.json()["detail"]


def test_patch_rejects_bad_policy(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/egress", json={"policy": "sticky"})
    assert r.status_code == 400


def test_patch_empty_pool_clears(tmp_path, monkeypatch):
    cfg = _seed(tmp_path, osint={"egress": {"proxies": ["socks5://x:1"], "policy": "per-host"}})
    r = _client(cfg, monkeypatch).patch("/api/settings/egress", json={"proxies": []})
    assert r.json()["proxies"] == []
    # policy left untouched when omitted
    assert r.json()["policy"] == "per-host"
