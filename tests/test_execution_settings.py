"""Execution settings route: read/write execution.enforce_scope in config.yaml."""
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router
from src.config import load_config


def _client(cfgfile, monkeypatch):
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    monkeypatch.setattr(settings_mod, "get_config", lambda: load_config(str(cfgfile)))
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _seed(tmp_path, execution=None):
    cfg = tmp_path / "config.yaml"
    body = {"llm": {"provider": "openai", "model": "gpt-4o", "api_key_env": "X"}}
    if execution is not None:
        body["execution"] = execution
    cfg.write_text(yaml.safe_dump(body))
    return cfg


def test_get_defaults_to_enforced(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).get("/api/settings/execution")
    assert r.status_code == 200
    assert r.json() == {"enforce_scope": True}


def test_patch_disables_scope_and_persists(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/execution",
                                        json={"enforce_scope": False})
    assert r.status_code == 200
    assert r.json() == {"enforce_scope": False}
    # Persisted under execution.enforce_scope; the llm section is preserved.
    raw = yaml.safe_load(cfg.read_text())
    assert raw["execution"]["enforce_scope"] is False
    assert raw["llm"]["provider"] == "openai"


def test_patch_re_enables_scope(tmp_path, monkeypatch):
    cfg = _seed(tmp_path, execution={"enforce_scope": False})
    r = _client(cfg, monkeypatch).patch("/api/settings/execution",
                                        json={"enforce_scope": True})
    assert r.json() == {"enforce_scope": True}


def test_patch_omitted_flag_is_noop(tmp_path, monkeypatch):
    cfg = _seed(tmp_path, execution={"enforce_scope": False})
    r = _client(cfg, monkeypatch).patch("/api/settings/execution", json={})
    assert r.json() == {"enforce_scope": False}
