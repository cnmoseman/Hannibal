"""HC-side engagement-metadata push (src/team_server/{client,sync}.py).

The Command Post switcher cards render a friendly name + type/phase badges per engagement.
HC feeds those via POST /v1/meta, pushed on every sync — UNCONDITIONALLY (even with zero
findings, so an enrolled-but-empty engagement still gets a name) and BEFORE the findings
loop, wrapped best-effort so a meta failure never fails an accepted findings push.
"""
from __future__ import annotations

from src.config import CommandPostConfig
from src.team_server import sync as S
from src.team_server.client import PushClient, PushError


# ── client.push_meta wire shape ──────────────────────────────────────────────

def test_push_meta_posts_expected_body():
    captured: dict = {}

    class _Resp:
        status_code = 200
        content = b"{}"

        def raise_for_status(self):
            return None

        def json(self):
            return {}

    class _Fake:
        def post(self, path, json, headers=None):
            captured["path"] = path
            captured["json"] = json
            return _Resp()

    client = PushClient("https://cp:8443", client_cert="/c.crt", client_key="/c.key")
    client._client = _Fake()
    client.push_meta("alice", "eng-1", {
        "engagement_name": "Cannae", "engagement_type": "red_team",
        "engagement_phase": "recon"})
    assert captured["path"] == "/v1/meta"
    assert captured["json"] == {
        "operator_id": "alice", "engagement_id": "eng-1",
        "engagement_name": "Cannae", "engagement_type": "red_team",
        "engagement_phase": "recon"}


def test_push_meta_defaults_missing_fields_to_empty():
    captured: dict = {}

    class _Resp:
        status_code = 200
        content = b""

        def raise_for_status(self):
            return None

    class _Fake:
        def post(self, path, json, headers=None):
            captured["json"] = json
            return _Resp()

    client = PushClient("https://cp:8443", client_cert="/c.crt", client_key="/c.key")
    client._client = _Fake()
    client.push_meta("alice", "eng-1", {})
    assert captured["json"] == {
        "operator_id": "alice", "engagement_id": "eng-1",
        "engagement_name": "", "engagement_type": "", "engagement_phase": ""}


# ── sync._read_engagement_meta mapping (mirrors the engagement route) ─────────

def test_read_engagement_meta_maps_name_type_phase(monkeypatch):
    class _Row(dict):
        def __getitem__(self, k):
            return dict.__getitem__(self, k)

    row = _Row(name="Cannae",
               scope_json='{"engagement_type": "red_team", "current_phase": "exploitation"}')

    class _Conn:
        def execute(self, *a):
            return type("C", (), {"fetchone": lambda self: row})()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(S, "get_conn", lambda: _Conn())
    assert S._read_engagement_meta("eng-1") == {
        "engagement_name": "Cannae", "engagement_type": "red_team",
        "engagement_phase": "exploitation"}


def test_read_engagement_meta_defaults_phase_recon(monkeypatch):
    class _Row(dict):
        def __getitem__(self, k):
            return dict.__getitem__(self, k)

    row = _Row(name="Zama", scope_json='{"engagement_type": "pentest"}')

    class _Conn:
        def execute(self, *a):
            return type("C", (), {"fetchone": lambda self: row})()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(S, "get_conn", lambda: _Conn())
    assert S._read_engagement_meta("eng-1")["engagement_phase"] == "recon"


def test_read_engagement_meta_none_when_missing_or_error(monkeypatch):
    class _Conn:
        def execute(self, *a):
            return type("C", (), {"fetchone": lambda self: None})()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(S, "get_conn", lambda: _Conn())
    assert S._read_engagement_meta("eng-1") is None

    def boom():
        raise RuntimeError("db locked")
    monkeypatch.setattr(S, "get_conn", boom)
    assert S._read_engagement_meta("eng-1") is None


def test_read_all_engagement_meta_returns_every_row(monkeypatch):
    rows = [
        {"id": "eng-1", "name": "Cannae",
         "scope_json": '{"engagement_type": "red_team", "current_phase": "recon"}'},
        {"id": "eng-2", "name": "Zama", "scope_json": '{"engagement_type": "pentest"}'},
    ]

    class _Conn:
        def execute(self, *a):
            return type("C", (), {"fetchall": lambda self: rows})()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(S, "get_conn", lambda: _Conn())
    got = dict(S._read_all_engagement_meta())
    assert got["eng-1"] == {"engagement_name": "Cannae",
                            "engagement_type": "red_team", "engagement_phase": "recon"}
    assert got["eng-2"]["engagement_phase"] == "recon"  # defaulted
    assert len(got) == 2


def test_read_all_engagement_meta_empty_on_error(monkeypatch):
    def boom():
        raise RuntimeError("db locked")
    monkeypatch.setattr(S, "get_conn", boom)
    assert S._read_all_engagement_meta() == []


# ── run_once wiring ──────────────────────────────────────────────────────────

def _wire_common(monkeypatch, client):
    monkeypatch.setattr(S, "_config_problem", lambda cfg: None)
    monkeypatch.setattr(S.findings_store, "list_findings", lambda eng, **kw: [])
    monkeypatch.setattr(S, "_funnel_maps", lambda eng: ({}, {}))
    monkeypatch.setattr(S, "_client_for", lambda cfg: client)
    monkeypatch.setattr(S.audit_trail, "get_audit_log", lambda *a, **k: [])
    monkeypatch.setattr(S, "_read_full_audit", lambda eng: [])
    monkeypatch.setattr(S, "_save", lambda eng, res: None)
    monkeypatch.setattr(S, "_read_all_engagement_meta",
                        lambda: [("eng-1", {"engagement_name": "Cannae",
                                            "engagement_type": "red_team",
                                            "engagement_phase": "recon"})])


def test_run_once_pushes_meta_even_with_zero_findings(monkeypatch):
    calls: list = []

    class _FakeClient:
        def __enter__(self): return self
        def __exit__(self, *a): return False

        def push_meta(self, op, eng, meta):
            calls.append((op, eng, meta))
            return {}

        def push(self, op, eng, batch):
            return {"replayed": False, "count": len(batch), "delta": {}}

        def push_activity(self, op, eng, cmds):
            return len(cmds)

        def push_audit(self, op, eng, entries, tip_sig=None):
            return len(entries)

    _wire_common(monkeypatch, _FakeClient())
    res = S.run_once(CommandPostConfig(operator_id="alice"), "eng-1")
    # Meta is pushed once, unconditionally, despite zero findings.
    assert calls == [("alice", "eng-1", {"engagement_name": "Cannae",
                                         "engagement_type": "red_team",
                                         "engagement_phase": "recon"})]
    assert res.ok is True


def test_run_once_meta_failure_does_not_fail_findings(monkeypatch):
    pushed: list = []

    class _FakeClient:
        def __enter__(self): return self
        def __exit__(self, *a): return False

        def push_meta(self, op, eng, meta):
            raise PushError("Command Post rejected the meta push (403).")

        def push(self, op, eng, batch):
            pushed.append(batch)
            return {"replayed": False, "count": len(batch), "delta": {"new": 1}}

        def push_activity(self, op, eng, cmds):
            return len(cmds)

        def push_audit(self, op, eng, entries, tip_sig=None):
            return len(entries)

    _wire_common(monkeypatch, _FakeClient())
    # One finding so the findings push is exercised past the (failing) meta push.
    monkeypatch.setattr(S.findings_store, "list_findings",
                        lambda eng, **kw: [{"fingerprint": "fp1", "source": "s",
                                            "severity": "high", "title": "t", "asset": "h1"}])
    res = S.run_once(CommandPostConfig(operator_id="alice"), "eng-1")
    assert pushed and res.pushed == 1     # findings landed despite the meta failure
    assert res.ok is True
