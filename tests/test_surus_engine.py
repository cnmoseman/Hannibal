"""Slice 2 — AI-driven Surus reuses the L3 engine, grounded by the methodology skill."""
import json
from src import database
from src.autopilot.runner import build_run_config
from src.autopilot import manager as mgr

SCOPE = {"domains": ["acme.com"], "ips": [], "cidrs": [], "engagement_type": "pentest"}


def test_build_run_config_target_override():
    cfg = build_run_config("e1", SCOPE, target="shop.acme.com")
    assert cfg.target == "shop.acme.com"          # Surus target overrides scope default


def test_build_run_config_defaults_to_scope_when_no_target():
    cfg = build_run_config("e1", SCOPE)
    assert cfg.target == "acme.com"


def test_start_surus_run_grounds_selector_and_targets(monkeypatch, tmp_path):
    database.init_db(str(tmp_path / "s.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES (?,?,?,?,?,?)", ("e1", "T", json.dumps(SCOPE), "active", "x", "x"))
    captured = {}

    def _fake_start(eid, scope, **kw):
        captured.update({"eid": eid, "scope": scope, **kw})
        return ("run-1", object())

    monkeypatch.setattr(mgr.manager, "start_run", _fake_start)
    run_id, _run = mgr.start_surus_run("e1", "shop.acme.com", "webapp")
    assert run_id == "run-1"
    assert captured["target"] == "shop.acme.com"
    assert captured["scope"]["domains"] == ["acme.com"]        # scope loaded from the engagement
    assert "Adaptation rules" in captured["methodology"]       # the skill guide was loaded + passed
