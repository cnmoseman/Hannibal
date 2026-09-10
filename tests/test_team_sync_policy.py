"""Per-engagement sync policy (LEAD WINS): the CP client verb, the never-raises HC driver, and
the sweep_once gating that skips a lead-'manual' engagement while an 'auto' one still syncs.

Two properties are load-bearing:
  * fetch_engagement_policy FAILS OPEN — a 404/transport/config error yields the engagement-wide
    'auto' default so an unreachable or older CP behaves exactly like today.
  * the manual push/pull DRIVERS (run_once, pull_team_findings) stay policy-agnostic — the mode
    gate lives only in the auto-sync sweep, never in the drivers the manual buttons call.
"""
from __future__ import annotations

import asyncio

import pytest

from src import database
from src.config import CommandPostConfig
from src.team_server import autosync, sync
from src.team_server.client import PushClient, PushError


# ── fixtures / helpers ──────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _reset_module_state(monkeypatch):
    autosync._running = False
    autosync._skip.clear()
    autosync._audit_hwm.clear()
    # Stub the once-per-sweep meta fan-out so a sweep never opens a real mTLS client.
    monkeypatch.setattr(sync, "push_all_meta", lambda cp, only_ids=None: 0)
    yield
    autosync._running = False
    autosync._skip.clear()
    autosync._audit_hwm.clear()


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        for eid in ("auto-eng", "manual-eng"):
            c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                      "VALUES (?,?,?,?,?,?)", (eid, eid, "{}", "active", "now", "now"))
    return ["auto-eng", "manual-eng"]


def _cfg(**kw):
    base = {"enabled": True, "base_url": "https://cp:8443", "operator_id": "op",
            "client_cert": "/c.crt", "client_key": "/c.key", "ca_cert": "/ca.crt",
            "verify_tls": True, "auto_sync": True, "auto_sync_interval_seconds": 60}
    base.update(kw)
    return CommandPostConfig(**base)


# ── client verb: GET /v1/sync-policy, 404 fails open ────────────────────────────

class _Resp:
    def __init__(self, payload=None, status_code=200):
        self._payload = payload or {}
        self.status_code = status_code
        self.content = b"x"

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class _FakeHTTP:
    def __init__(self, resp):
        self._resp = resp
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        return self._resp


def _client_with(fake) -> PushClient:
    c = PushClient("https://cp:8443", client_cert="/c.crt", client_key="/c.key")
    c._client = fake     # bypass the real mTLS httpx client
    return c


def test_client_fetch_policy_404_fails_open():
    # An older CP without the route 404s -> the client returns {'mode':'auto'} (no set_by), which
    # the driver reads as "no policy" -> local default. It must NOT raise on the 404.
    c = _client_with(_FakeHTTP(_Resp(status_code=404)))
    assert c.fetch_engagement_policy("e1") == {"mode": "auto"}


def test_client_fetch_policy_returns_payload():
    c = _client_with(_FakeHTTP(_Resp(
        {"engagement_id": "e1", "mode": "manual", "set_by": "lead", "updated_at": "t"})))
    pol = c.fetch_engagement_policy("e1")
    assert pol["mode"] == "manual" and pol["set_by"] == "lead"


# ── sync.fetch_engagement_policy: NEVER raises, fails open ──────────────────────

class _FakeClient:
    def __init__(self, pol=None, exc=None):
        self._pol = pol
        self._exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def fetch_engagement_policy(self, engagement_id):
        if self._exc:
            raise self._exc
        return self._pol


def test_sync_fetch_policy_fail_open_on_transport_error(monkeypatch):
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(exc=PushError("CP down")))
    pol = sync.fetch_engagement_policy(_cfg(), "e1")
    assert pol == {"engagement_id": "e1", "mode": "auto", "set_by": "", "updated_at": None}


def test_sync_fetch_policy_fail_open_on_404_default(monkeypatch):
    # The client's 404 fallback {'mode':'auto'} (no set_by) normalizes to the unset default.
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(pol={"mode": "auto"}))
    pol = sync.fetch_engagement_policy(_cfg(), "e1")
    assert pol["mode"] == "auto" and pol["set_by"] == ""


def test_sync_fetch_policy_fail_open_on_bad_config():
    # A config problem must never raise here (the loop/status route depend on it) -> default.
    pol = sync.fetch_engagement_policy(_cfg(operator_id=""), "e1")
    assert pol["mode"] == "auto" and pol["set_by"] == ""


def test_sync_fetch_policy_returns_lead_set(monkeypatch):
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(
        pol={"engagement_id": "e1", "mode": "manual", "set_by": "lead", "updated_at": "t"}))
    pol = sync.fetch_engagement_policy(_cfg(), "e1")
    assert pol["mode"] == "manual" and pol["set_by"] == "lead"


def test_sync_fetch_policy_invalid_mode_fails_open(monkeypatch):
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(pol={"mode": "weird"}))
    assert sync.fetch_engagement_policy(_cfg(), "e1")["mode"] == "auto"


# ── sweep_once gating: LEAD WINS per engagement ─────────────────────────────────

def test_sweep_skips_lead_manual_engagement(db, monkeypatch):
    # Lead sets manual-eng -> 'manual' (skip both push and pull); auto-eng is unset -> falls back
    # to the operator's local default ('auto') and syncs. A manual engagement is NOT added to
    # _skip, so a later flip back to 'auto' resumes on the next sweep with no restart.
    policy = {"auto-eng": {"mode": "auto", "set_by": ""},
              "manual-eng": {"mode": "manual", "set_by": "lead"}}
    monkeypatch.setattr(sync, "fetch_engagement_policy", lambda cp, eid: policy[eid])
    pushed, pulled = [], []
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True:
                        (pushed.append(eid), sync.SyncResult(ok=True))[1])
    monkeypatch.setattr(sync, "pull_team_findings",
                        lambda cp, eid: (pulled.append(eid), sync.PullResult(ok=True))[1])
    n = asyncio.run(autosync.sweep_once(_cfg()))
    assert n == 2                                         # both engagements considered
    assert pushed == ["auto-eng"] and pulled == ["auto-eng"]   # manual one fully skipped
    assert autosync._skip == set()                       # manual is a policy choice, not a skip


def test_sweep_lead_auto_overrides_local_default_off(db, monkeypatch):
    # Operator's local default is OFF (auto_sync=False). An UNSET engagement therefore defaults to
    # 'manual' and is skipped; a lead-SET 'auto' engagement OVERRIDES that and syncs (LEAD WINS).
    policy = {"auto-eng": {"mode": "auto", "set_by": "lead"},
              "manual-eng": {"mode": "auto", "set_by": ""}}
    monkeypatch.setattr(sync, "fetch_engagement_policy", lambda cp, eid: policy[eid])
    pushed = []
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True:
                        (pushed.append(eid), sync.SyncResult(ok=True))[1])
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: sync.PullResult(ok=True))
    asyncio.run(autosync.sweep_once(_cfg(auto_sync=False)))
    assert pushed == ["auto-eng"]                        # lead 'auto' wins; unset stays local-manual


# ── the manual drivers stay policy-agnostic ─────────────────────────────────────

class _FullFakeClient:
    """A no-op stand-in covering the verbs run_once + pull_team_findings call."""
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def push_meta(self, *a):
        return {}

    def push(self, operator_id, engagement_id, batch):
        return {"count": len(batch), "replayed": False,
                "delta": {"new": len(batch), "updated": 0, "operators_added": 0}}

    def push_activity(self, *a):
        return 0

    def push_audit(self, *a, **k):
        return 0

    def pull_team_findings(self, engagement_id):
        return []


def test_manual_drivers_are_not_policy_gated(db, monkeypatch):
    # run_once and pull_team_findings must NEVER consult the sync policy — the manual push/pull
    # buttons work regardless of the lead's auto/manual mode. Make fetch_engagement_policy explode;
    # if a driver called it the raise would be swallowed into ok=False, failing the asserts below.
    def boom(*a, **k):
        raise AssertionError("manual driver consulted the sync policy")
    monkeypatch.setattr(sync, "fetch_engagement_policy", boom)
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FullFakeClient())
    assert sync.run_once(_cfg(), "auto-eng").ok is True
    assert sync.pull_team_findings(_cfg(), "auto-eng").ok is True


# ── metadata fan-out is gated by effective mode ─────────────────────────────────

def test_sweep_pushes_meta_only_for_auto_engagements(db, monkeypatch):
    # A lead-'manual' (or locally-manual) engagement must not auto-PUSH its metadata either — the
    # once-per-sweep push_all_meta fan-out is gated to the effectively-auto engagements only.
    policy = {"auto-eng": {"mode": "auto", "set_by": ""},
              "manual-eng": {"mode": "manual", "set_by": "lead"}}
    monkeypatch.setattr(sync, "fetch_engagement_policy", lambda cp, eid: policy[eid])
    meta_ids = []
    monkeypatch.setattr(sync, "push_all_meta",
                        lambda cp, only_ids=None: (meta_ids.append(sorted(only_ids) if only_ids is not None else None), 0)[1])
    monkeypatch.setattr(sync, "run_once",
                        lambda cp, eid, *, push_meta=True, push_audit=True: sync.SyncResult(ok=True))
    monkeypatch.setattr(sync, "pull_team_findings", lambda cp, eid: sync.PullResult(ok=True))
    asyncio.run(autosync.sweep_once(_cfg()))
    assert meta_ids == [["auto-eng"]]                    # manual engagement's metadata never pushed


# ── a trust failure is NOT an enrollment gap ────────────────────────────────────

def test_untrusted_403_not_classified_as_not_enrolled(monkeypatch):
    # The CP's untrusted-cert 403 reads "...not trusted or the operator is not enrolled..." and so
    # contains "not enrolled"; it must NOT be flagged not_enrolled (which permanently skips the
    # engagement). Only a genuine enrollment 403 is.
    class _Raiser:
        def __init__(self, msg): self.msg = msg
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def fetch_engagement_policy(self, eid): raise PushError(self.msg)
    untrusted = ("Command Post rejected the client cert (403): it is not trusted or the "
                 "operator is not enrolled for this engagement.")
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _Raiser(untrusted))
    assert not sync.fetch_engagement_policy(_cfg(), "auto-eng").get("not_enrolled")
    enrolled = "403: operator is not enrolled for this engagement"
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _Raiser(enrolled))
    assert sync.fetch_engagement_policy(_cfg(), "auto-eng").get("not_enrolled") is True
