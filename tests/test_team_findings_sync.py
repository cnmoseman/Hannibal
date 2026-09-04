"""Team Findings PULL (the DOWN half of bidirectional sync): the wire->local mapper, the
client verb, the never-raises driver, and the load-bearing ECHO regression that guarantees a
pulled teammate finding can never be re-pushed under this operator's cert.
"""
from __future__ import annotations

import pytest

from src import database, findings_store, team_findings_store
from src.config import CommandPostConfig
from src.team_server import sync
from src.team_server.client import PushClient, PushError


def _cfg(**kw):
    base = {"base_url": "https://cp:8443", "operator_id": "bob", "client_cert": "/c.crt",
            "client_key": "/c.key", "ca_cert": "/ca.crt", "verify_tls": True}
    base.update(kw)
    return CommandPostConfig(**base)


def _agg(fp, **kw):
    """A CP _agg_to_dict-shaped payload."""
    base = {"engagement_id": "e1", "fingerprint": fp, "source": "nuclei", "severity": "high",
            "title": f"t-{fp}", "asset": "h1", "reported_by": ["alice"], "first_seen": "",
            "last_seen": "", "promoted": False, "withdrawn": False, "withdrawn_by": [],
            "lead_withdrawn": False, "withdrawn_reason": "", "data": {}}
    base.update(kw)
    return base


# ── inverse mapper ────────────────────────────────────────────────────────────

def test_wire_to_team_finding_round_trips():
    m = sync._wire_to_team_finding("e1", _agg("a", reported_by=["alice", "bob"],
                                             data={"cvss": 9.8}))
    assert m["fingerprint"] == "a" and m["reported_by"] == ["alice", "bob"]
    assert m["data_json"] == '{"cvss":9.8}' and m["_oversize"] is False


def test_wire_to_team_finding_size_guards_the_blob():
    huge = {"blob": "x" * (sync._MAX_TEAM_DATA_BYTES + 10)}
    m = sync._wire_to_team_finding("e1", _agg("a", data=huge))
    assert m["data_json"] == "{}" and m["_oversize"] is True     # dropped, metadata kept
    assert m["fingerprint"] == "a"


def test_wire_to_team_finding_rejects_junk():
    assert sync._wire_to_team_finding("e1", "not a dict") is None
    assert sync._wire_to_team_finding("e1", {"no": "fingerprint"}) is None


# ── client verb ───────────────────────────────────────────────────────────────

class _Resp:
    def __init__(self, payload):
        self._payload = payload
        self.content = b"x"

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


class _FakeHTTP:
    def __init__(self, payload=None, boom=False):
        self._payload = payload or {}
        self._boom = boom

    def get(self, path, params=None):
        if self._boom:
            raise RuntimeError("connection reset")
        return _Resp(self._payload)


def _client_with(fake) -> PushClient:
    c = PushClient("https://cp:8443", client_cert="/c.crt", client_key="/c.key")
    c._client = fake     # bypass the real mTLS httpx client
    return c


def test_pull_team_findings_verb_unwraps_list():
    c = _client_with(_FakeHTTP({"findings": [_agg("a"), _agg("b")]}))
    rows = c.pull_team_findings("e1")
    assert [r["fingerprint"] for r in rows] == ["a", "b"]


def test_pull_team_findings_verb_wraps_errors():
    c = _client_with(_FakeHTTP(boom=True))
    with pytest.raises(PushError):
        c.pull_team_findings("e1")


# ── never-raises driver ───────────────────────────────────────────────────────

class _FakeClient:
    """A stand-in for PushClient used as a context manager by the driver."""
    def __init__(self, rows=None, exc=None):
        self._rows = rows or []
        self._exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def pull_team_findings(self, engagement_id):
        if self._exc:
            raise self._exc
        return self._rows


class _CapturingClient:
    """A fake PushClient for run_once that CAPTURES every findings batch it is asked to push,
    so a test can assert exactly what run_once would send to the CP."""
    def __init__(self):
        self.pushed_batches = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def push_meta(self, operator_id, engagement_id, meta):
        return {}

    def push(self, operator_id, engagement_id, batch):
        self.pushed_batches.append(list(batch))
        return {"count": len(batch), "replayed": False,
                "delta": {"new": len(batch), "updated": 0, "operators_added": 0}}

    def push_activity(self, operator_id, engagement_id, commands):
        return len(commands)

    def push_audit(self, operator_id, engagement_id, entries, tip_sig=None):
        return len(entries)


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at)"
                  " VALUES ('e1','t','{}','active','now','now')")
    return "e1"


def test_driver_stores_rows_and_persists_status(db, monkeypatch):
    monkeypatch.setattr(sync, "_client_for",
                        lambda cfg: _FakeClient(rows=[_agg("a"), _agg("b", withdrawn=True)]))
    res = sync.pull_team_findings(_cfg(), "e1")
    assert res.ok is True and res.stored == 2 and res.withdrawn == 1
    # rows landed in the mirror; status persisted
    assert len(team_findings_store.list_team_findings("e1", include_withdrawn=True)) == 2
    # the withdrawn row 'b' is stored MARKED and hidden by default — full round trip through
    # the driver, not just the store unit test.
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings("e1")] == ["a"]
    assert sync.get_pull_status("e1")["ok"] is True


def test_driver_never_raises_on_transport_error(db, monkeypatch):
    monkeypatch.setattr(sync, "_client_for",
                        lambda cfg: _FakeClient(exc=PushError("CP unreachable")))
    res = sync.pull_team_findings(_cfg(), "e1")     # must NOT raise
    assert res.ok is False and "CP unreachable" in res.message


def test_driver_never_raises_on_bad_config(db):
    res = sync.pull_team_findings(_cfg(operator_id=""), "e1")
    assert res.ok is False and "operator id" in res.message


def test_driver_reports_oversize_trims(db, monkeypatch):
    huge = {"blob": "x" * (sync._MAX_TEAM_DATA_BYTES + 10)}
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(rows=[_agg("a", data=huge)]))
    res = sync.pull_team_findings(_cfg(), "e1")
    assert res.ok is True and res.skipped_oversize == 1
    stored = team_findings_store.list_team_findings("e1")[0]
    assert stored["data"] == {}                     # blob dropped, row kept


def test_driver_never_raises_on_store_error(db, monkeypatch):
    # The generic-Exception arm: a DB/mapping failure (here replace_engagement raising, e.g. a
    # locked DB) must land in PullResult.ok=False/message, NOT escape as a 500.
    monkeypatch.setattr(sync, "_client_for", lambda cfg: _FakeClient(rows=[_agg("a")]))

    def boom(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(team_findings_store, "replace_engagement", boom)
    res = sync.pull_team_findings(_cfg(), "e1")      # must NOT raise
    assert res.ok is False and "Pull failed" in res.message
    assert sync.get_pull_status("e1")["ok"] is False


def test_pull_forces_engagement_id_from_argument(db, monkeypatch):
    # Cross-engagement isolation: a payload row CLAIMING a different engagement_id must land
    # under the pull's engagement (from the mTLS-scoped request), never the body's — a hostile
    # or buggy CP cannot mislabel a row onto an engagement the operator isn't pulling.
    monkeypatch.setattr(sync, "_client_for",
                        lambda cfg: _FakeClient(rows=[_agg("x", engagement_id="eng-OTHER")]))
    res = sync.pull_team_findings(_cfg(), "eng-A")
    assert res.ok is True and res.stored == 1
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings("eng-A")] == ["x"]
    assert team_findings_store.list_team_findings("eng-OTHER") == []


# ── ECHO REGRESSION (load-bearing): a pulled teammate finding must never enter the
#    `findings` table the push path reads, so it can never be re-pushed under this cert ──

def test_pulled_findings_never_enter_the_push_read(db, monkeypatch):
    # Operator has one OWN local finding, A.
    findings_store.add_manual("e1", title="my own bug", asset="hostA")
    own_before = findings_store.list_findings("e1", active_only=False)
    assert len(own_before) == 1

    # Pull a teammate finding B into the team mirror.
    monkeypatch.setattr(sync, "_client_for",
                        lambda cfg: _FakeClient(rows=[_agg("B-teammate", title="alice bug")]))
    res = sync.pull_team_findings(_cfg(), "e1")
    assert res.ok is True and res.stored == 1

    # THE guarantee: the push read (findings_store.list_findings over the `findings` table) is
    # UNCHANGED — B is absent — so run_once can never push B back to the CP under this cert.
    own_after = findings_store.list_findings("e1", active_only=False)
    assert [f["title"] for f in own_after] == ["my own bug"]
    assert all("teammate" not in (f.get("title") or "") for f in own_after)
    # B lives only in the separate mirror.
    assert [f["fingerprint"] for f in team_findings_store.list_team_findings("e1")] == ["B-teammate"]


def test_run_once_push_batch_excludes_pulled_team_findings(db, monkeypatch):
    # The ECHO invariant at the ACTUAL push boundary: capture every batch run_once would send
    # to the CP and prove a pulled teammate finding (B) is in NONE of them, while the operator's
    # own finding (A) is. This locks the property against a regression that adds a second read
    # source inside run_once (which a list_findings-proxy assertion would not catch).
    findings_store.add_manual("e1", title="my own bug", asset="hostA")
    monkeypatch.setattr(sync, "_client_for",
                        lambda cfg: _FakeClient(rows=[_agg("B-teammate", title="alice bug")]))
    assert sync.pull_team_findings(_cfg(), "e1").ok

    cap = _CapturingClient()
    monkeypatch.setattr(sync, "_client_for", lambda cfg: cap)
    res = sync.run_once(_cfg(), "e1")
    assert res.ok is True
    items = [it for batch in cap.pushed_batches for it in batch]
    titles = [it.get("title") for it in items]
    fps = [it.get("fingerprint") for it in items]
    assert "my own bug" in titles                       # the operator's own finding is pushed
    assert all("alice bug" not in (t or "") for t in titles)   # the teammate finding is NOT
    assert "B-teammate" not in fps
