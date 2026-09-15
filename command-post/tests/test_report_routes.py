"""Route tests for the Tier-1 CP Report tab (lead-gated report deliverables).

Mirrors tests/test_health.py: a TestClient(create_app()) with the named lead
account set. Asserts the lead auth gate, the section-catalogue JSON, the three
HTML render routes (Technical / Exec / Surus) end-to-end through the vendored HC
builders + adapter binding, the Surus has-run gating, 404 on an unknown
engagement, that redaction is real on the request path (secret masked by default,
present with redact=0), and that a poisoned theme param can't inject CSS.
"""

from __future__ import annotations

import importlib

import pytest
from core.fingerprint import AggFinding

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient

# A synthetic GitHub PAT (ghp_ + 36 alnum) — matches secret_scan.github_token.
FAKE_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # gitleaks:allow — synthetic, split so no literal token in source

_LEAD = ("alice-lead", "lead-pw")
_BRAND_WORDMARK = "ĦΔΠΠΙΒΔŁ"  # ĦΔΠΠΙΒΔŁ


def _agg(engagement_id, fingerprint, source, severity, title, asset,
         *, promoted=True, withdrawn=False, data=None) -> AggFinding:
    a = AggFinding(engagement_id, fingerprint, source, severity, title, asset,
                   {"alice"}, "2026-09-01T00:00:00Z", "2026-09-10T00:00:00Z",
                   dict(data or {}))
    a.promoted = promoted
    a.withdrawn = withdrawn
    return a


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "alice-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _seed(c, engagement_id="eng-1", *, surus=True):
    store = c.app.state.store
    store.upsert_engagement(engagement_id, name="Operation Test")
    crit = _agg(engagement_id, "fp-crit", "surus-nuclei" if surus else "nuclei",
                "critical", "Remote Code Execution", "10.0.0.5",
                data={"endpoint": f"https://10.0.0.5/callback?token={FAKE_SECRET}",
                      "description": f"Leaked token: {FAKE_SECRET}",
                      "cve_ids": '["CVE-2021-44228"]', "category": "injection"})
    high = _agg(engagement_id, "fp-high", "manual", "high", "Reflected XSS",
                "app.example.com",
                data={"description": "reflected input", "cve_ids": ["CVE-2020-0001"]})
    gone = _agg(engagement_id, "fp-gone", "surus-cve", "critical",
                "WITHDRAWN", "10.0.0.9", withdrawn=True)
    store.write_aggregates([crit, high, gone])
    store.add_operator_audit([
        {"engagement_id": engagement_id, "operator_id": "alice", "seq": 1,
         "fingerprint": "a1", "ts": "2026-09-05T10:00:00Z", "event_type": "executed",
         "agent_name": "surus-runner", "command": "nuclei -u https://10.0.0.5",
         "target": "10.0.0.5", "output": "done", "exit_code": 0, "entry_hash": "h1",
         "prev_hash": ""},
    ])
    return store


# --------------------------------------------------------------------------- #
# /report/sections
# --------------------------------------------------------------------------- #
def test_sections_requires_lead(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/report/sections").status_code == 401
    assert c.get("/report/sections", auth=("admin", "changeme")).status_code == 401


def test_sections_shape(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/report/sections", auth=_LEAD)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) >= {"findings", "groups"}
    assert isinstance(body["findings"], list) and body["findings"]
    assert all("id" in s and "label" in s for s in body["findings"])
    assert isinstance(body["groups"], list) and body["groups"]


# --------------------------------------------------------------------------- #
# render routes: 401 / 200 / 404
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("path", ["/report/eng-1", "/report/eng-1?style=exec",
                                  "/report/surus/eng-1"])
def test_render_requires_lead(monkeypatch, path):
    c = _client(monkeypatch)
    _seed(c)
    assert c.get(path).status_code == 401


@pytest.mark.parametrize("path,label", [
    ("/report/eng-1", "technical"),
    ("/report/eng-1?style=exec", "exec"),
    ("/report/surus/eng-1", "surus"),
])
def test_render_ok_with_lead(monkeypatch, path, label):
    c = _client(monkeypatch)
    _seed(c)
    r = c.get(path, auth=_LEAD)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/html")
    page = r.text
    assert _BRAND_WORDMARK in page
    assert "--sev-critical:" in page
    # withdrawn finding never surfaces in any deliverable.
    assert "WITHDRAWN" not in page


def test_render_unknown_engagement_404(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    assert c.get("/report/does-not-exist", auth=_LEAD).status_code == 404
    assert c.get("/report/does-not-exist?style=exec", auth=_LEAD).status_code == 404
    assert c.get("/report/surus/does-not-exist", auth=_LEAD).status_code == 404


# --------------------------------------------------------------------------- #
# Surus status gating
# --------------------------------------------------------------------------- #
def test_surus_status_requires_lead(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/report/surus/status/eng-1").status_code == 401


def test_surus_status_true_when_surus_present(monkeypatch):
    c = _client(monkeypatch)
    _seed(c, surus=True)
    r = c.get("/report/surus/status/eng-1", auth=_LEAD)
    assert r.status_code == 200
    assert r.json()["has_run"] is True


def test_surus_status_false_without_surus_findings(monkeypatch):
    c = _client(monkeypatch)
    _seed(c, "eng-2", surus=False)  # only nuclei/manual sources, no surus-*
    r = c.get("/report/surus/status/eng-2", auth=_LEAD)
    assert r.status_code == 200
    assert r.json()["has_run"] is False


# --------------------------------------------------------------------------- #
# Redaction + theme sanitization on the request path
# --------------------------------------------------------------------------- #
def test_redaction_default_on_and_opt_out(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    # Default (no redact param) masks the secret.
    default = c.get("/report/eng-1", auth=_LEAD).text
    assert FAKE_SECRET not in default
    # Explicit redact=0 returns the raw value (an intentional un-redacted export),
    # proving the secret is genuinely in the rendered surface.
    raw = c.get("/report/eng-1?redact=0", auth=_LEAD).text
    assert FAKE_SECRET in raw


def test_theme_param_cannot_inject_css(monkeypatch):
    c = _client(monkeypatch)
    _seed(c)
    r = c.get("/report/eng-1", auth=_LEAD,
              params={"bg": "url(javascript:alert(1))",
                      "sev_critical": "expression(alert(1))"})
    assert r.status_code == 200
    assert "javascript:alert" not in r.text
    assert "expression(alert" not in r.text
