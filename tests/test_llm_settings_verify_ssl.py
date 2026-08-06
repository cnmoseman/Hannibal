"""PATCH /api/settings/llm persists llm.verify_ssl to config.yaml so the self-signed
TLS toggle is UI-driven (not config-only)."""
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router


def _client(cfg_path) -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_patch_writes_verify_ssl_false(tmp_path, monkeypatch):
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text(yaml.safe_dump({"llm": {
        "provider": "openai_compatible", "model": "llama2",
        "api_key_env": "", "base_url": "https://1.1.1.1/v1"}}))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)

    r = _client(cfgfile).patch("/api/settings/llm", json={"verify_ssl": False})
    assert r.status_code == 200

    written = yaml.safe_load(cfgfile.read_text())
    assert written["llm"]["verify_ssl"] is False
    # unrelated fields are preserved
    assert written["llm"]["base_url"] == "https://1.1.1.1/v1"
