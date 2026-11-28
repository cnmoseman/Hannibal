"""Recon Engine P1 slice 2a — the autonomy-dial config section + settings route.

ReconConfig surfaces the graded-autonomy default (dial level) and the SELECT top-N cap in
config.yaml; the /api/settings/recon route reads/writes them. A bad dial value degrades to
the safe default rather than failing validation (matches the runtime normalize()).
"""
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router
from src.config import AppConfig, load_config
from src.recon.autonomy import DEFAULT_AUTONOMY, DEFAULT_SELECT_TOP_N


# The run caps' defaults (ADR R6, src.recon.caps) — every settings response carries them.
_DEFAULT_CAPS = {"time_cap_secs": 3600, "max_hosts": 500, "max_requests": 5000,
                 "max_consecutive_failures": 5, "max_api_calls": 5000}


# ── config model ───────────────────────────────────────────────────────────────
def test_recon_config_defaults():
    cfg = AppConfig()
    assert cfg.recon.autonomy == DEFAULT_AUTONOMY.value
    assert cfg.recon.autonomy == "approve-per-phase"
    assert cfg.recon.select_top_n == DEFAULT_SELECT_TOP_N == 10


def test_recon_config_normalizes_autonomy_value():
    cfg = AppConfig.model_validate({"recon": {"autonomy": "  Auto-Within-Scope "}})
    assert cfg.recon.autonomy == "auto-within-scope"


def test_recon_config_garbage_autonomy_degrades_to_default():
    cfg = AppConfig.model_validate({"recon": {"autonomy": "nonsense"}})
    assert cfg.recon.autonomy == DEFAULT_AUTONOMY.value


def test_recon_config_select_top_n_floored_at_one():
    cfg = AppConfig.model_validate({"recon": {"select_top_n": 0}})
    assert cfg.recon.select_top_n == 1


def test_recon_config_select_top_n_capped_at_ceiling():
    from src.recon.autonomy import MAX_SELECT_TOP_N
    cfg = AppConfig.model_validate({"recon": {"select_top_n": 100_000_000}})
    assert cfg.recon.select_top_n == MAX_SELECT_TOP_N   # a huge value can't defeat the cap


def test_recon_config_null_values_degrade_not_raise():
    # A YAML-null key nested in recon (`autonomy:` / `select_top_n:` with no value) must NOT
    # fail the whole config load — mode="before" validators salvage it to the safe default.
    cfg = AppConfig.model_validate({"recon": {"autonomy": None, "select_top_n": None}})
    assert cfg.recon.autonomy == DEFAULT_AUTONOMY.value
    assert cfg.recon.select_top_n == DEFAULT_SELECT_TOP_N


def test_recon_config_wrong_type_values_degrade_not_raise():
    cfg = AppConfig.model_validate({"recon": {"autonomy": 42, "select_top_n": "lots"}})
    assert cfg.recon.autonomy == DEFAULT_AUTONOMY.value
    assert cfg.recon.select_top_n == DEFAULT_SELECT_TOP_N


# ── settings route ──────────────────────────────────────────────────────────────
def _client(cfgfile, monkeypatch):
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    monkeypatch.setattr(settings_mod, "get_config", lambda: load_config(str(cfgfile)))
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _seed(tmp_path, recon=None):
    cfg = tmp_path / "config.yaml"
    body = {"llm": {"provider": "openai", "model": "gpt-4o", "api_key_env": "X"}}
    if recon is not None:
        body["recon"] = recon
    cfg.write_text(yaml.safe_dump(body))
    return cfg


def test_get_defaults(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).get("/api/settings/recon")
    assert r.status_code == 200
    assert r.json() == {"autonomy": "approve-per-phase", "select_top_n": 10, **_DEFAULT_CAPS}


def test_patch_sets_autonomy_and_cap_and_persists(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch(
        "/api/settings/recon", json={"autonomy": "auto-within-scope", "select_top_n": 25})
    assert r.status_code == 200
    assert r.json() == {"autonomy": "auto-within-scope", "select_top_n": 25, **_DEFAULT_CAPS}
    raw = yaml.safe_load(cfg.read_text())
    assert raw["recon"]["autonomy"] == "auto-within-scope"
    assert raw["recon"]["select_top_n"] == 25
    assert raw["llm"]["provider"] == "openai"   # other sections preserved


def test_patch_bad_autonomy_normalizes_to_default(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={"autonomy": "nope"})
    assert r.json()["autonomy"] == "approve-per-phase"


def test_patch_select_top_n_clamped_to_ceiling(tmp_path, monkeypatch):
    from src.recon.autonomy import MAX_SELECT_TOP_N
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={"select_top_n": 100_000_000})
    assert r.json()["select_top_n"] == MAX_SELECT_TOP_N
    raw = yaml.safe_load(cfg.read_text())
    assert raw["recon"]["select_top_n"] == MAX_SELECT_TOP_N   # the clamped value is persisted


def test_patch_omitted_fields_is_noop(tmp_path, monkeypatch):
    cfg = _seed(tmp_path, recon={"autonomy": "approve-each", "select_top_n": 5})
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={})
    assert r.json() == {"autonomy": "approve-each", "select_top_n": 5, **_DEFAULT_CAPS}


# ── run caps (ADR R6): config validation/clamping + settings round-trip ─────────
def test_recon_config_cap_defaults():
    rc = AppConfig().recon
    assert {k: getattr(rc, k) for k in _DEFAULT_CAPS} == _DEFAULT_CAPS


def test_recon_config_caps_clamped_into_range():
    lo = AppConfig.model_validate({"recon": {
        "time_cap_secs": 0, "max_hosts": 0, "max_requests": -1, "max_consecutive_failures": 0,
        "max_api_calls": 0}}).recon
    # No value disables a cap: 0 / negative floor to the minimum, never "unlimited".
    assert (lo.time_cap_secs, lo.max_hosts, lo.max_requests, lo.max_consecutive_failures) == (60, 1, 1, 1)
    assert lo.max_api_calls == 1
    assert AppConfig.model_validate({"recon": {"max_api_calls": 10**9}}).recon.max_api_calls == 100_000
    hi = AppConfig.model_validate({"recon": {
        "time_cap_secs": 10**9, "max_hosts": 10**9, "max_requests": 10**9,
        "max_consecutive_failures": 10**9}}).recon
    assert (hi.time_cap_secs, hi.max_hosts, hi.max_requests, hi.max_consecutive_failures) == \
        (86_400, 10_000, 1_000_000, 100)


def test_recon_config_caps_null_or_garbage_degrade_to_defaults():
    for bad in (None, "lots", [1], True):
        rc = AppConfig.model_validate({"recon": {k: bad for k in _DEFAULT_CAPS}}).recon
        assert {k: getattr(rc, k) for k in _DEFAULT_CAPS} == _DEFAULT_CAPS


def test_patch_caps_round_trip_and_persist(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    client = _client(cfg, monkeypatch)
    new = {"time_cap_secs": 900, "max_hosts": 50, "max_requests": 2000, "max_consecutive_failures": 3,
           "max_api_calls": 40}
    r = client.patch("/api/settings/recon", json=new)
    assert r.status_code == 200
    assert r.json() == {"autonomy": "approve-per-phase", "select_top_n": 10, **new}
    assert client.get("/api/settings/recon").json() == r.json()      # GET reads back the PATCH
    raw = yaml.safe_load(cfg.read_text())
    assert {k: raw["recon"][k] for k in new} == new                  # persisted to config.yaml
    assert "autonomy" not in raw["recon"]                            # untouched keys aren't written


def test_patch_single_cap_leaves_the_others(tmp_path, monkeypatch):
    cfg = _seed(tmp_path, recon={"max_hosts": 77, "autonomy": "approve-each"})
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={"time_cap_secs": 600})
    body = r.json()
    assert body["time_cap_secs"] == 600 and body["max_hosts"] == 77
    assert body["autonomy"] == "approve-each"


def test_patch_caps_clamped_and_clamped_value_persisted(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={
        "time_cap_secs": 0, "max_hosts": 10**9, "max_requests": 0, "max_consecutive_failures": 10**6})
    assert r.json()["time_cap_secs"] == 60          # 0 does NOT mean "no time cap"
    assert r.json()["max_hosts"] == 10_000
    assert r.json()["max_requests"] == 1
    assert r.json()["max_consecutive_failures"] == 100
    raw = yaml.safe_load(cfg.read_text())
    assert raw["recon"]["time_cap_secs"] == 60 and raw["recon"]["max_hosts"] == 10_000


def test_patch_non_numeric_cap_is_rejected(tmp_path, monkeypatch):
    cfg = _seed(tmp_path)
    r = _client(cfg, monkeypatch).patch("/api/settings/recon", json={"max_hosts": "many"})
    assert r.status_code == 422
    assert "recon" not in yaml.safe_load(cfg.read_text())            # nothing written


def test_config_example_documents_every_recon_key_with_its_default():
    # config.yaml.example carries a commented `recon:` block; uncommented, it must name EVERY
    # ReconConfig key and show the real default, so the documentation can't drift from the model.
    from pathlib import Path
    from src.config import ReconConfig
    text = (Path(__file__).resolve().parent.parent / "config.yaml.example").read_text()
    block = text[text.index("# recon:"):]
    body = "\n".join(line[2:] if line.startswith("# ") else line.lstrip("#")
                     for line in block.splitlines())
    documented = yaml.safe_load(body)["recon"]
    assert documented == ReconConfig().model_dump()
