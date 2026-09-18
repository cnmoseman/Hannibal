"""Live notifier configuration (lead-set, hot-reloaded — no container restart).

Covers the cp_settings KV store twin, the config builder, the notifier `probe` test path, and the
three lead-gated endpoints:

  GET  /v1/settings/notifier        (require_lead) — masked config for the dashboard form
  PUT  /v1/settings/notifier        (require_lead) — persist + hot-reload + audit
  POST /v1/settings/notifier/test   (require_lead) — send a test alert, per-backend result

No Postgres and no network: MemoryStore is the store, and the delivery backends are stubbed.
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    # make sure no env notifier is configured, so the default is "off / env"
    for k in list(__import__("os").environ):
        if k.startswith("COMMAND_POST_NOTIFY"):
            monkeypatch.delenv(k, raising=False)
    return TestClient(importlib.import_module("command_post.app").create_app())


# ── config.notifier_config_from_dict ─────────────────────────────────────────

def test_config_from_dict_defaults_and_coercion():
    from command_post import config
    # empty -> disabled, default event set, default port
    c0 = config.notifier_config_from_dict({})
    assert c0.enabled is False
    assert c0.smtp_port == 587
    assert c0.events == frozenset(config.notify_event_choices())
    # coercion: strings trimmed, bad port -> 587, events lowercased from a list
    c1 = config.notifier_config_from_dict({
        "webhook_url": "  https://hook.example/x  ", "smtp_port": "not-an-int",
        "events": ["Findings", " KEV "], "smtp_password": " keep spaces "})
    assert c1.webhook_url == "https://hook.example/x"
    assert c1.enabled is True
    assert c1.smtp_port == 587
    assert c1.events == frozenset({"findings", "kev"})
    assert c1.smtp_password == " keep spaces "   # password NOT stripped


# ── MemoryStore cp_settings twin ─────────────────────────────────────────────

def test_store_setting_roundtrip_and_isolation():
    from command_post.app import MemoryStore
    s = MemoryStore()
    assert s.get_setting("notifier") is None
    row = s.set_setting("notifier", {"webhook_url": "https://h/x"}, set_by="lead-user")
    assert row["key"] == "notifier" and row["set_by"] == "lead-user" and row["updated_at"]
    got = s.get_setting("notifier")
    assert got["value"] == {"webhook_url": "https://h/x"}
    # returned value is a copy — mutating it must not corrupt the stored row
    got["value"]["webhook_url"] = "mutated"
    assert s.get_setting("notifier")["value"]["webhook_url"] == "https://h/x"


# ── notifier.probe ───────────────────────────────────────────────────────────

def test_probe_reports_per_backend(monkeypatch):
    from command_post.notifier import Notifier
    from command_post.config import notifier_config_from_dict
    calls = []
    monkeypatch.setattr(Notifier, "_post_json",
                        staticmethod(lambda url, body: calls.append(url) or None))
    n = Notifier(notifier_config_from_dict(
        {"webhook_url": "https://hook/x", "slack_url": "https://slack/y"}))
    results = n.probe()
    assert {r["backend"] for r in results} == {"webhook", "slack"}
    assert all(r["ok"] for r in results)
    assert len(calls) == 2


def test_probe_surfaces_backend_error(monkeypatch):
    from command_post.notifier import Notifier
    from command_post.config import notifier_config_from_dict
    monkeypatch.setattr(Notifier, "_post_json",
                        staticmethod(lambda url, body: "connection refused"))
    n = Notifier(notifier_config_from_dict({"webhook_url": "https://hook/x"}))
    results = n.probe()
    assert results == [{"backend": "webhook", "ok": False, "detail": "connection refused"}]


# ── endpoints ────────────────────────────────────────────────────────────────

def test_get_defaults_to_env_off(monkeypatch):
    with _client(monkeypatch) as c:
        r = c.get("/v1/settings/notifier", auth=_LEAD)
        assert r.status_code == 200, r.text
        b = r.json()
        assert b["enabled"] is False and b["source"] == "env"
        assert b["events"] and "event_choices" in b
        assert "smtp_password" not in b and b["smtp_password_set"] is False


def test_get_requires_lead(monkeypatch):
    with _client(monkeypatch) as c:
        assert c.get("/v1/settings/notifier").status_code == 401


def test_put_persists_masks_and_enables(monkeypatch):
    with _client(monkeypatch) as c:
        r = c.put("/v1/settings/notifier", auth=_LEAD, json={
            "slack_url": "https://hooks.slack.com/services/T/B/X",
            "events": ["findings", "kev"]})
        assert r.status_code == 200, r.text
        b = r.json()
        assert b["enabled"] is True and b["source"] == "stored"
        assert b["set_by"] == "lead-user" and b["updated_at"]
        assert b["events"] == ["findings", "kev"]
        # re-read reflects the stored config
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["enabled"] is True


def test_put_keeps_password_when_blank(monkeypatch):
    with _client(monkeypatch) as c:
        c.put("/v1/settings/notifier", auth=_LEAD, json={
            "smtp_host": "smtp.local", "smtp_to": "ops@local", "smtp_password": "s3cret"})
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["smtp_password_set"] is True
        # a follow-up save that omits the password must NOT wipe it
        c.put("/v1/settings/notifier", auth=_LEAD, json={"smtp_from": "cp@local"})
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["smtp_password_set"] is True
        # explicit clear wipes it
        c.put("/v1/settings/notifier", auth=_LEAD, json={"smtp_password_clear": True})
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["smtp_password_set"] is False


def test_put_rejects_non_http_url(monkeypatch):
    with _client(monkeypatch) as c:
        r = c.put("/v1/settings/notifier", auth=_LEAD,
                  json={"webhook_url": "file:///etc/passwd"})
        assert r.status_code == 400
        assert c.put("/v1/settings/notifier").status_code == 401  # lead-only


def test_test_endpoint_400_when_unconfigured(monkeypatch):
    with _client(monkeypatch) as c:
        r = c.post("/v1/settings/notifier/test", auth=_LEAD)
        assert r.status_code == 400


def test_test_endpoint_reports_success(monkeypatch):
    from command_post.notifier import Notifier
    monkeypatch.setattr(Notifier, "_post_json", staticmethod(lambda url, body: None))
    with _client(monkeypatch) as c:
        c.put("/v1/settings/notifier", auth=_LEAD,
              json={"webhook_url": "https://hook.example/x"})
        r = c.post("/v1/settings/notifier/test", auth=_LEAD)
        assert r.status_code == 200, r.text
        b = r.json()
        assert b["ok"] is True
        assert b["results"] == [{"backend": "webhook", "ok": True, "detail": "delivered"}]


# ── review fixes ─────────────────────────────────────────────────────────────

def test_put_empty_events_is_honored(monkeypatch):
    # unchecking every event must NOT silently re-subscribe to the default set (finding #1)
    with _client(monkeypatch) as c:
        b = c.put("/v1/settings/notifier", auth=_LEAD, json={
            "slack_url": "https://hooks.slack.com/services/T/B/X", "events": []}).json()
        assert b["enabled"] is True          # still configured
        assert b["events"] == []             # but subscribed to nothing


def test_test_uses_submitted_form_values(monkeypatch):
    # Send Test must probe the CURRENT form values, not just the saved config (finding #2)
    from command_post.notifier import Notifier
    seen = []
    monkeypatch.setattr(Notifier, "_post_json",
                        staticmethod(lambda url, body: seen.append(url) or None))
    with _client(monkeypatch) as c:
        # nothing saved yet; test an unsaved webhook typed into the form
        r = c.post("/v1/settings/notifier/test", auth=_LEAD,
                   json={"webhook_url": "https://typed-but-unsaved/x"})
        assert r.status_code == 200, r.text
        assert seen == ["https://typed-but-unsaved/x"]


def test_delete_reverts_to_env(monkeypatch):
    with _client(monkeypatch) as c:
        c.put("/v1/settings/notifier", auth=_LEAD,
              json={"slack_url": "https://hooks.slack.com/services/T/B/X"})
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["source"] == "stored"
        b = c.delete("/v1/settings/notifier", auth=_LEAD).json()
        assert b["source"] == "env" and b["enabled"] is False
        # re-read confirms the row is gone (back to env)
        assert c.get("/v1/settings/notifier", auth=_LEAD).json()["source"] == "env"
        assert c.delete("/v1/settings/notifier").status_code == 401   # lead-only


def test_event_choices_include_env_custom_event(monkeypatch):
    # a custom event configured via env must appear as a choice so a save can't drop it (finding #6)
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    monkeypatch.setenv("COMMAND_POST_NOTIFY_WEBHOOK_URL", "https://hook/x")
    monkeypatch.setenv("COMMAND_POST_NOTIFY_EVENTS", "findings,custom_thing")
    with TestClient(importlib.import_module("command_post.app").create_app()) as c:
        b = c.get("/v1/settings/notifier", auth=_LEAD).json()
        assert b["source"] == "env" and b["enabled"] is True
        assert set(b["events"]) == {"findings", "custom_thing"}
        assert "custom_thing" in b["event_choices"]
