"""Off-box audit mirror: the local WORM backend, the durable spool, reconciliation
(VERIFIED / TAMPERED-G1 / TAMPERED-G2 / LOCAL_ONLY), the MemoryStore write hook, and
the 3-state badge on both the management and per-operator surfaces.

Tier 1 (pure, no deps) runs everywhere. The endpoint tier sits below the
``importorskip('fastapi')`` guard, matching tests/test_operator_audit.py."""

from __future__ import annotations

import importlib

import pytest

from core import audit_chain
from core import audit_mirror as AM
from core import operator_audit as OA


# ── helpers ───────────────────────────────────────────────────────────────────────
def _mgmt_chain(n: int) -> list:
    chain: list = []
    for i in range(n):
        audit_chain.append(chain, f"2026-07-14T10:0{i}:00Z", "alice", "push", {"i": i})
    return chain


def _oa_rows(operator_id: str, n: int) -> list[dict]:
    chain: list = []
    rows: list[dict] = []
    for i in range(n):
        e = {"ts": f"2026-07-14T10:0{i}:00Z", "event_type": "executed",
             "agent_name": "recon", "command": f"nmap h{i}", "target": f"h{i}",
             "output": "", "source_ip": "", "exit_code": 0}
        ae = OA.append_entry(chain, operator_id, e)
        rows.append({**e, "engagement_id": "eng-1", "operator_id": operator_id,
                     "fingerprint": f"fp{i}", "seq": ae.seq,
                     "payload_hash": ae.payload_hash, "prev_hash": ae.prev_hash,
                     "entry_hash": ae.entry_hash})
    return rows


# ── LocalWormBackend: write-once ───────────────────────────────────────────────────
def test_worm_put_and_get_roundtrip(tmp_path):
    be = AM.LocalWormBackend(str(tmp_path))
    be.put("management/000000000000.json", b"hello")
    assert be.get("management/000000000000.json") == b"hello"
    assert be.exists("management/000000000000.json")


def test_worm_overwrite_raises_and_preserves_bytes(tmp_path):
    be = AM.LocalWormBackend(str(tmp_path))
    be.put("management/000000000000.json", b"original")
    with pytest.raises(AM.ObjectExistsError):
        be.put("management/000000000000.json", b"tampered")
    # The original bytes are untouched — a WORM store never lets the second write land.
    assert be.get("management/000000000000.json") == b"original"


def test_worm_iter_keys_scoped_by_prefix(tmp_path):
    be = AM.LocalWormBackend(str(tmp_path))
    be.put("operator/eng-1/alice/000000000000.json", b"a")
    be.put("operator/eng-1/bob/000000000000.json", b"b")
    be.put("management/000000000000.json", b"m")
    alice = set(be.iter_keys("operator/eng-1/alice/"))
    assert alice == {"operator/eng-1/alice/000000000000.json"}


# ── spool: durability + idempotent flush ───────────────────────────────────────────
def test_spool_survives_reconstruction(tmp_path):
    spool_path = str(tmp_path / "spool.jsonl")
    s1 = AM.MirrorSpool(spool_path)
    rec = AM.management_record(_mgmt_chain(1)[0])
    s1.enqueue(rec)
    # A fresh spool object over the same file still sees the pending record (durable).
    s2 = AM.MirrorSpool(spool_path)
    assert s2.pending() == [rec]


def test_spool_flush_empties_and_is_idempotent(tmp_path):
    be = AM.LocalWormBackend(str(tmp_path / "worm"))
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    for e in _mgmt_chain(3):
        spool.enqueue(AM.management_record(e))
    assert spool.flush(be) == 3
    assert spool.pending() == []            # drained
    # Re-flush of an already-mirrored spool (crash-recovery replay) is a no-op, not an
    # error, even though every key already exists in the WORM store.
    for e in _mgmt_chain(3):
        spool.enqueue(AM.management_record(e))
    assert spool.flush(be) == 3             # counted as flushed (idempotent)
    assert spool.pending() == []


def test_spool_keeps_records_when_backend_unreachable(tmp_path):
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise RuntimeError("mirror down")
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): return iter(())

    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    for e in _mgmt_chain(2):
        spool.enqueue(AM.management_record(e))
    assert spool.flush(_Down()) == 0
    assert len(spool.pending()) == 2        # nothing lost — retried next flush


def test_spool_max_records_drops_oldest(tmp_path):
    # The spool is bounded: a rewrite keeps at most max_records (newest), so a sustained
    # mirror outage can't grow it without bound. A down backend flushes 0, so the rewrite
    # retains everything and the cap must drop the OLDEST records, keeping the newest.
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise RuntimeError("down")
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): return iter(())

    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"), max_records=2)
    for e in _mgmt_chain(4):
        spool.enqueue(AM.management_record(e))
    assert spool.flush(_Down()) == 0        # nothing landed; rewrite runs and caps
    assert [r["seq"] for r in spool.pending()] == [2, 3]   # oldest (0,1) dropped


# ── reconciliation: the four verdicts ──────────────────────────────────────────────
def test_reconcile_verified_when_equal():
    db = [AM.management_record(e) for e in _mgmt_chain(3)]
    assert AM.reconcile(db, list(db)).state == AM.VERIFIED


def test_reconcile_local_only_when_mirror_behind():
    chain = _mgmt_chain(3)
    db = [AM.management_record(e) for e in chain]
    mirror = db[:2]                         # newest DB entry not yet flushed
    assert AM.reconcile(db, mirror).state == AM.LOCAL_ONLY


def test_reconcile_local_only_when_mirror_unreachable():
    db = [AM.management_record(e) for e in _mgmt_chain(1)]
    assert AM.reconcile(db, None).state == AM.LOCAL_ONLY


def test_reconcile_empty_db_unreachable_mirror_is_local_only_not_verified():
    # #4: a wholesale-deletion attacker who ALSO blocks the box's egress presents as exactly
    # "empty DB + unreachable mirror". That must NEVER read VERIFIED (which would mask total
    # erasure) — only a REACHABLE empty mirror over an empty DB is provably clean.
    assert AM.reconcile([], None).state == AM.LOCAL_ONLY   # unreachable => cannot prove clean
    assert AM.reconcile([], []).state == AM.VERIFIED       # reachable + empty => provably clean


def test_management_state_empty_chain_unreachable_is_local_only(tmp_path):
    # End-to-end via the badge helper: an emptied management chain (verify_chain([]) is True)
    # with the backend down must surface LOCAL_ONLY, not a green VERIFIED over an erased trail.
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise OSError("down")
        def get(self, key): raise OSError("down")
        def scope_objects(self, prefix): raise OSError("down")
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    sink = AM.MirrorSink(_Down(), spool, synchronous=True)
    assert sink.management_state([], audit_ok=True) == AM.LOCAL_ONLY


def test_reconcile_g1_wholesale_rewrite_is_tampered():
    # Snapshot the mirror, then recompute a FRESH self-consistent DB chain with
    # different content. verify_chain(DB) would still pass; the mirror diverges.
    mirror = [AM.management_record(e) for e in _mgmt_chain(3)]
    rewritten = []
    forged: list = []
    for i in range(3):
        audit_chain.append(forged, f"2026-07-14T10:0{i}:00Z", "mallory", "push", {"i": i})
    db = [AM.management_record(e) for e in forged]
    assert audit_chain.verify_chain(forged) is True     # self-consistent rewrite
    assert AM.reconcile(db, mirror).state == AM.TAMPERED


def test_reconcile_g2_tail_truncation_is_tampered():
    chain = _mgmt_chain(4)
    mirror = [AM.management_record(e) for e in chain]
    db = mirror[:2]                         # newest rows deleted from the DB
    # The surviving DB prefix still verifies, but the mirror holds seq the DB lacks.
    assert audit_chain.verify_chain(chain[:2]) is True
    assert AM.reconcile(db, mirror).state == AM.TAMPERED


def test_reconcile_operator_chain_verified():
    rows = _oa_rows("alice", 2)
    db = [AM.operator_record(r) for r in rows]
    assert AM.reconcile(db, list(db)).state == AM.VERIFIED


# ── MirrorSink facade: badge states end to end (pure) ──────────────────────────────
def _sink(tmp_path) -> AM.MirrorSink:
    be = AM.LocalWormBackend(str(tmp_path / "worm"))
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    return AM.MirrorSink(be, spool, synchronous=True)


def test_sink_management_state_verified_after_enqueue(tmp_path):
    sink = _sink(tmp_path)
    chain = _mgmt_chain(2)
    for e in chain:
        sink.enqueue_management(e)          # synchronous flush lands them in the WORM
    assert sink.management_state(chain, audit_ok=True) == AM.VERIFIED


def test_sink_management_state_tampered_when_verify_false(tmp_path):
    sink = _sink(tmp_path)
    assert sink.management_state(_mgmt_chain(1), audit_ok=False) == AM.TAMPERED


def test_sink_management_state_local_only_when_backend_down(tmp_path):
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise RuntimeError("down")
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): raise RuntimeError("down")

    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    sink = AM.MirrorSink(_Down(), spool, synchronous=True)
    chain = _mgmt_chain(2)
    for e in chain:
        sink.enqueue_management(e)          # flush fails silently, spool retains
    assert sink.management_state(chain, audit_ok=True) == AM.LOCAL_ONLY


def test_sink_operator_state_tampered_on_g1(tmp_path):
    sink = _sink(tmp_path)
    rows = _oa_rows("alice", 2)
    for r in rows:
        sink.enqueue_operator(r)
    # Recompute a fresh self-consistent chain with edited content but DON'T re-mirror.
    forged: list = []
    tampered_rows = []
    for i in range(2):
        e = {"ts": f"2026-07-14T10:0{i}:00Z", "event_type": "executed",
             "agent_name": "recon", "command": f"rm -rf /{i}", "target": f"h{i}",
             "output": "", "source_ip": "", "exit_code": 0}
        ae = OA.append_entry(forged, "alice", e)
        tampered_rows.append({**e, "engagement_id": "eng-1", "operator_id": "alice",
                              "fingerprint": f"fp{i}", "seq": ae.seq,
                              "payload_hash": ae.payload_hash, "prev_hash": ae.prev_hash,
                              "entry_hash": ae.entry_hash})
    assert OA.verify_operator_chain(tampered_rows) is True
    assert sink.operator_state("eng-1", "alice", tampered_rows, verified=True) == AM.TAMPERED


def test_sink_operator_state_none_when_empty(tmp_path):
    sink = _sink(tmp_path)
    assert sink.operator_state("eng-1", "alice", [], verified=None) is None


def test_compute_metrics_echoes_audit_state():
    from core import metrics as M
    out = M.compute_metrics([], [], audit_ok=True, audit_state="VERIFIED")
    assert out["audit_ok"] is True and out["audit_state"] == "VERIFIED"
    # Default (no mirror) leaves both at their back-compat defaults.
    out2 = M.compute_metrics([], [])
    assert out2["audit_ok"] is None and out2["audit_state"] is None


# ── endpoint tier (MemoryStore-backed app) ─────────────────────────────────────────
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
_VIEWER = ("admin", "changeme")


def _e(ts, command="nmap h1", event_type="executed", exit_code=0) -> dict:
    return {"ts": ts, "event_type": event_type, "agent_name": "recon",
            "command": command, "target": "h1", "output": "", "source_ip": "",
            "exit_code": exit_code}


def _mirror_client(monkeypatch, tmp_path, rbac="alice:eng-1", fps="aabb") -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", fps)
    monkeypatch.setenv("COMMAND_POST_RBAC", rbac)
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_MIRROR_DIR", str(tmp_path / "worm"))
    monkeypatch.setenv("COMMAND_POST_MIRROR_SPOOL_DIR", str(tmp_path / "spool"))
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_mirror_disabled_leaves_badge_two_state(monkeypatch):
    # No COMMAND_POST_MIRROR_DIR -> mirror off -> audit_state absent, audit_ok unchanged.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1",
                                              "entries": [_e("2026-07-14T10:00:00Z")]})
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["audit_ok"] is True and m.get("audit_state") is None


def test_management_badge_verified_with_mirror(monkeypatch, tmp_path):
    c = _mirror_client(monkeypatch, tmp_path)
    # A push writes the management chain AND mirrors it (synchronous local flush).
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "f1", "severity": "high", "title": "t"}]})
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["audit_ok"] is True and m["audit_state"] == "VERIFIED"


def test_management_badge_local_only_when_mirror_unwritable(monkeypatch, tmp_path):
    # Point the WORM dir at a path made un-writable so the flush fails but the push still
    # succeeds and the badge degrades to LOCAL_ONLY (best-effort, non-blocking).
    c = _mirror_client(monkeypatch, tmp_path)
    # Sabotage the sink so every backend op raises, mimicking an unreachable mirror.
    app = c.app
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise RuntimeError("down")
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): raise RuntimeError("down")
    app.state.mirror._backend = _Down()
    app.state.store.mirror._backend = _Down()
    r = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "f1", "severity": "high", "title": "t"}]})
    assert r.status_code == 200            # push not blocked by the down mirror
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["audit_state"] == "LOCAL_ONLY"


def test_operator_badge_verified_with_mirror(monkeypatch, tmp_path):
    c = _mirror_client(monkeypatch, tmp_path)
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1",
                                              "entries": [_e("2026-07-14T10:00:00Z")]})
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    op = d["operators"][0]
    assert op["verified"] is True and op["state"] == "VERIFIED"


def test_operator_badge_g1_rewrite_tampered(monkeypatch, tmp_path):
    # Ingest, mirror, then wholesale-rewrite alice's stored chain (fresh + consistent)
    # WITHOUT touching the mirror. verify_operator_chain still True; reconcile -> TAMPERED.
    c = _mirror_client(monkeypatch, tmp_path, rbac="alice:eng-1,bob:eng-1", fps="aabb,bbcc")
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1",
        "entries": [_e("2026-07-14T10:00:00Z", command="nmap h1")]})
    c.post("/v1/audit", headers=_BOB, json={"engagement_id": "eng-1",
        "entries": [_e("2026-07-14T10:00:00Z", command="bob-clean")]})
    store = c.app.state.store
    # Rebuild alice's chain from scratch with edited content — self-consistent.
    forged: list = []
    ae = OA.append_entry(forged, "alice", _e("2026-07-14T10:00:00Z", command="rm -rf /"))
    old = store.operator_audit[("eng-1", "alice")][0]
    store.operator_audit[("eng-1", "alice")] = [{
        **old, "command": "rm -rf /", "seq": ae.seq, "payload_hash": ae.payload_hash,
        "prev_hash": ae.prev_hash, "entry_hash": ae.entry_hash}]
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    by_op = {o["operator"]: o for o in d["operators"]}
    assert by_op["alice"]["verified"] is True         # crypto alone is fooled
    assert by_op["alice"]["state"] == "TAMPERED"      # the mirror catches it
    assert by_op["bob"]["state"] == "VERIFIED"        # independent, untouched


def test_operator_badge_g2_truncation_tampered(monkeypatch, tmp_path):
    c = _mirror_client(monkeypatch, tmp_path)
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="c0"),
        _e("2026-07-14T10:01:00Z", command="c1"),
        _e("2026-07-14T10:02:00Z", command="c2")]})
    store = c.app.state.store
    # Delete the newest rows from the DB; the surviving prefix still verifies.
    store.operator_audit[("eng-1", "alice")] = store.operator_audit[("eng-1", "alice")][:1]
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    op = d["operators"][0]
    assert op["verified"] is True and op["state"] == "TAMPERED"


def test_audit_push_still_succeeds_when_mirror_enqueue_raises(monkeypatch, tmp_path):
    # A raising mirror hook must NOT fail the operator's /v1/audit ingest.
    c = _mirror_client(monkeypatch, tmp_path)
    def _boom(*a, **k): raise RuntimeError("mirror explode")
    c.app.state.store.mirror.enqueue_operator = _boom
    r = c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1",
                                                  "entries": [_e("2026-07-14T10:00:00Z")]})
    assert r.status_code == 200 and r.json()["accepted"] == 1


# ── S3 backend (injected fake client; boto3 not required) ──────────────────────────
class _FakeS3:
    """Minimal put/head/get/list fake enforcing the PutObject-only contract at the
    code level: it has NO delete_object, so any attempt to call one is an AttributeError."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.put_calls = 0

    def put_object(self, Bucket, Key, Body):  # noqa: N803 (boto3 kwarg names)
        self.put_calls += 1
        self.objects[Key] = Body

    def head_object(self, Bucket, Key):  # noqa: N803
        if Key not in self.objects:
            raise _NotFound()
        return {}

    def get_object(self, Bucket, Key):  # noqa: N803
        if Key not in self.objects:
            raise _NotFound()
        import io
        return {"Body": io.BytesIO(self.objects[Key])}

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken=None):  # noqa: N803
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        return {"Contents": [{"Key": k} for k in keys], "IsTruncated": False}


class _NotFound(Exception):
    response = {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}


def test_s3_backend_put_get_and_write_once():
    from command_post.s3_sink import S3Backend

    fake = _FakeS3()
    be = S3Backend("bkt", prefix="audit-mirror/", client=fake)
    be.put("management/000000000000.json", b"a")
    assert be.get("management/000000000000.json") == b"a"
    assert fake.objects == {"audit-mirror/management/000000000000.json": b"a"}
    # write-once: second put of the same key raises, never overwrites.
    with pytest.raises(AM.ObjectExistsError):
        be.put("management/000000000000.json", b"b")
    assert fake.objects["audit-mirror/management/000000000000.json"] == b"a"


def test_s3_backend_never_deletes():
    from command_post.s3_sink import S3Backend

    fake = _FakeS3()
    be = S3Backend("bkt", client=fake)
    be.put("management/000000000000.json", b"a")
    # The fake has no delete_object; assert the backend never grew a call to one.
    assert not hasattr(fake, "delete_object")
    assert list(be.iter_keys("management/")) == ["management/000000000000.json"]


def test_s3_backend_class_exposes_no_delete_or_retention_method():
    # Assert the "never deletes / never overrides retention" contract against the CLASS
    # itself (its method surface), not just against the self-defined fake — a delete or
    # retention-override method could never be added without failing here.
    from command_post.s3_sink import S3Backend
    names = {n.lower() for n in dir(S3Backend)}
    banned = {"delete", "delete_object", "delete_object_version", "delete_objects",
              "remove", "put_object_retention", "putobjectretention", "put_retention",
              "bypass_governance", "bypassgovernanceretention", "put_object_legal_hold",
              "legal_hold", "put_object_lock_configuration"}
    assert names.isdisjoint(banned)


# ── S3 version-shadow attack (the CRITICAL finding) ────────────────────────────────
class _FakeS3Versioned:
    """A VERSIONING S3 fake: put_object appends a new version (newest-first), and
    list_object_versions / get_object(VersionId=) expose them. Lets the test simulate an
    on-box attacker shadowing a key with a NEW version (which GOVERNANCE Object Lock does
    NOT prevent) and assert scope_objects reads the earliest version + flags >1 version."""

    def __init__(self):
        self.versions: dict[str, list] = {}   # key -> [newest, ..., oldest]
        self._n = 0

    def put_object(self, Bucket, Key, Body):  # noqa: N803
        self._n += 1
        self.versions.setdefault(Key, []).insert(
            0, {"VersionId": f"v{self._n}", "Body": Body, "LastModified": self._n})

    def head_object(self, Bucket, Key):  # noqa: N803
        if not self.versions.get(Key):
            raise _NotFound()
        return {}

    def get_object(self, Bucket, Key, VersionId=None):  # noqa: N803
        vs = self.versions.get(Key) or []
        if not vs:
            raise _NotFound()
        if VersionId is None:
            chosen = vs[0]
        else:
            chosen = next((v for v in vs if v["VersionId"] == VersionId), None)
            if chosen is None:
                raise _NotFound()
        import io
        return {"Body": io.BytesIO(chosen["Body"])}

    def list_object_versions(self, Bucket, Prefix, KeyMarker=None, VersionIdMarker=None):  # noqa: N803
        out = []
        for k, vs in sorted(self.versions.items()):
            if not k.startswith(Prefix):
                continue
            for v in vs:  # newest-first, matching real S3
                out.append({"Key": k, "VersionId": v["VersionId"],
                            "LastModified": v["LastModified"]})
        return {"Versions": out, "IsTruncated": False}


def test_s3_scope_objects_reads_earliest_and_flags_version_shadow(tmp_path):
    from command_post.s3_sink import S3Backend
    fake = _FakeS3Versioned()
    be = S3Backend("bkt", prefix="audit-mirror/", client=fake)
    chain = _mgmt_chain(1)
    rec = AM.management_record(chain[0])
    key = AM.record_key(rec)
    be.put(key, AM.serialize(rec))                       # legit first write (v1)
    got = list(be.scope_objects("management/"))
    assert len(got) == 1 and got[0][0] == key and got[0][2] is False
    assert AM.deserialize(got[0][1]) == rec              # earliest version = the original

    # Attacker SHADOWS the key with a new version, bypassing put()'s exists() guard
    # (a raw S3 PutObject — GOVERNANCE locks existing versions, not a new-version put).
    fake.put_object(Bucket="bkt", Key="audit-mirror/" + key, Body=b"shadow")
    shadowed = {k: (data, overwritten) for k, data, overwritten in be.scope_objects("management/")}
    data, overwritten = shadowed[key]
    assert data == AM.serialize(rec)                     # still reads the immutable original
    assert overwritten is True                           # flagged: the key now has >1 version


def test_s3_version_shadow_reconciles_tampered(tmp_path):
    # Even a shadow whose EARLIEST version still matches the DB must trip TAMPERED via the
    # version count — the whole point: a matching earliest is not proof of no tamper.
    from command_post.s3_sink import S3Backend
    fake = _FakeS3Versioned()
    be = S3Backend("bkt", prefix="audit-mirror/", client=fake)
    chain = _mgmt_chain(2)
    for e in chain:
        rec = AM.management_record(e)
        be.put(AM.record_key(rec), AM.serialize(rec))
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    sink = AM.MirrorSink(be, spool, synchronous=False, verdict_ttl=0)
    assert sink.reconcile_management(chain).state == AM.VERIFIED   # clean baseline
    # Shadow seq0 with a SECOND version whose bytes still equal the original.
    rec0 = AM.management_record(chain[0])
    fake.put_object(Bucket="bkt", Key="audit-mirror/" + AM.record_key(rec0),
                    Body=AM.serialize(rec0))
    assert sink.reconcile_management(chain).state == AM.TAMPERED


# ── async (synchronous=False) non-blocking + single-flight + backoff ────────────────
def test_async_enqueue_non_blocking_and_single_flight(tmp_path):
    import threading
    import time
    release = threading.Event()

    class _Blocking(AM.SinkBackend):
        def __init__(self):
            self.entered = threading.Event()
            self.done: list = []
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): return iter(())
        def put(self, key, data):
            self.entered.set()
            release.wait(5)          # block the network PUT until released
            self.done.append(key)

    be = _Blocking()
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    sink = AM.MirrorSink(be, spool, synchronous=False, min_flush_interval=0)
    chain = _mgmt_chain(2)
    t0 = time.monotonic()
    sink.enqueue_management(chain[0])
    assert time.monotonic() - t0 < 1.0          # enqueue did NOT wait on the blocked put
    assert be.entered.wait(2)                   # the flush thread is inside the blocked put
    # 2nd enqueue MID-PUT: still fast (append lock is not held across the network I/O) and
    # single-flight (no 2nd mirror-flush thread spawned).
    t1 = time.monotonic()
    sink.enqueue_management(chain[1])
    assert time.monotonic() - t1 < 1.0
    alive = [th for th in threading.enumerate() if th.name == "mirror-flush"]
    assert len(alive) <= 1
    release.set()
    deadline = time.monotonic() + 3
    while not be.done and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(be.done) >= 1                     # at least the first record landed


def test_async_down_backend_leaves_pending(tmp_path):
    class _Down(AM.SinkBackend):
        def put(self, key, data): raise RuntimeError("down")
        def exists(self, key): return False
        def get(self, key): return None
        def iter_keys(self, prefix): return iter(())

    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    sink = AM.MirrorSink(_Down(), spool, synchronous=False, min_flush_interval=0)
    sink.enqueue_management(_mgmt_chain(1)[0])   # push-equivalent returns, never raises
    th = sink._flush_thread
    if th is not None:
        th.join(2)
    assert len(spool.pending()) == 1             # nothing lost — retried on the next flush


# ── reconcile precedence: a real divergence beats a pending flush ───────────────────
def test_reconcile_forge_plus_unmirrored_is_tampered():
    chain = _mgmt_chain(3)
    recs = [AM.management_record(e) for e in chain]
    db = [dict(recs[0]), {**recs[1], "entry_hash": "FORGED"}, dict(recs[2])]
    mirror = [dict(recs[0]), dict(recs[1])]      # recs[2] pushed but not yet mirrored
    # G1 divergence at the shared seq must win over the pending (unmirrored) seq.
    assert AM.reconcile(db, mirror).state == AM.TAMPERED


def test_reconcile_extra_plus_unmirrored_is_tampered():
    chain = _mgmt_chain(3)
    recs = [AM.management_record(e) for e in chain]
    db = [dict(recs[0]), dict(recs[1])]          # DB: seq0, seq1
    mirror = [dict(recs[0]), dict(recs[2])]      # mirror has seq2 (extra) AND lacks seq1
    assert AM.reconcile(db, mirror).state == AM.TAMPERED


# ── partial crash mid-drain (idempotent replay of an already-PUT record) ────────────
def test_flush_partial_crash_mid_drain(tmp_path):
    be = AM.LocalWormBackend(str(tmp_path / "worm"))
    spool = AM.MirrorSpool(str(tmp_path / "spool.jsonl"))
    recs = [AM.management_record(e) for e in _mgmt_chain(3)]
    # Simulate a crash AFTER rec0 was PUT but BEFORE the spool was trimmed: rec0 already
    # in the WORM store, all three still queued.
    be.put(AM.record_key(recs[0]), AM.serialize(recs[0]))
    for r in recs:
        spool.enqueue(r)
    assert spool.flush(be) == 3                  # rec0 idempotent no-op; rec1/rec2 land
    assert spool.pending() == []
    for r in recs:
        assert be.exists(AM.record_key(r))


# ── item 6: a record still pending in the spool downgrades VERIFIED -> LOCAL_ONLY ───
def test_spool_pending_downgrades_verified_to_local_only(tmp_path):
    sink = _sink(tmp_path)
    chain = _mgmt_chain(2)
    for e in chain:
        sink.enqueue_management(e)               # synchronous flush lands them
    assert sink.management_state(chain, audit_ok=True) == AM.VERIFIED
    # A record still sitting in the spool for THIS scope means a just-pushed entry may not
    # be durably mirrored yet -> refuse VERIFIED (truncating it would be invisible).
    sink._spool.enqueue(AM.management_record(chain[0]))
    assert sink.management_state(chain, audit_ok=True) == AM.LOCAL_ONLY


def test_operator_state_pending_downgrades_to_local_only(tmp_path):
    # The per-operator badge applies the same pending-spool honesty rule as the management
    # badge, but keyed on the OPERATOR scope prefix (a distinct code path), so cover it too.
    sink = _sink(tmp_path)
    rows = _oa_rows("alice", 2)
    for r in rows:
        sink.enqueue_operator(r)                 # synchronous flush lands them
    assert sink.operator_state("eng-1", "alice", rows, verified=True) == AM.VERIFIED
    sink._spool.enqueue(AM.operator_record(rows[0]))   # unflushed record for this scope
    assert sink.operator_state("eng-1", "alice", rows, verified=True) == AM.LOCAL_ONLY


# ── management divergence surfaces through /v1/metrics audit_state (not just audit_ok) ─
def test_management_badge_g1_rewrite_tampered_via_metrics(monkeypatch, tmp_path):
    c = _mirror_client(monkeypatch, tmp_path)
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "f1", "severity": "high", "title": "t"}]})
    store = c.app.state.store
    # Wholesale-rewrite the management chain: fresh + self-consistent + DIFFERENT content,
    # NOT re-mirrored. verify_chain stays True, so TAMPERED can only come from reconcile.
    forged: list = []
    audit_chain.append(forged, "2026-07-14T10:00:00Z", "mallory", "push", {"x": 1})
    assert audit_chain.verify_chain(forged) is True
    store.audit = forged
    m = c.get("/v1/metrics", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert m["audit_ok"] is True and m["audit_state"] == "TAMPERED"


# ── item 3: deleting ALL of an operator's rows still flags TAMPERED (endpoint tier) ─
def test_operator_badge_whole_deletion_tampered(monkeypatch, tmp_path):
    c = _mirror_client(monkeypatch, tmp_path)
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="c0"),
        _e("2026-07-14T10:01:00Z", command="c1")]})
    store = c.app.state.store
    # Whole-operator wipe: delete EVERY per-operator row (down to zero, not just to one).
    del store.operator_audit[("eng-1", "alice")]
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    by_op = {o["operator"]: o for o in d["operators"]}
    assert "alice" in by_op                       # surfaced from the mirror, not the DB
    assert by_op["alice"]["state"] == "TAMPERED"
    assert by_op["alice"]["count"] == 0


# ── item 2: production refuses the on-box local WORM backend ────────────────────────
def test_assert_secure_config_rejects_local_mirror_in_production(monkeypatch, tmp_path):
    from command_post import config
    monkeypatch.setenv("COMMAND_POST_ENV", "production")
    monkeypatch.setenv("COMMAND_POST_PROXY_SECRET", "x" * 40)
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "y" * 40)
    monkeypatch.setenv("COMMAND_POST_SIGNER_TOKEN", "z" * 40)
    monkeypatch.setenv("POSTGRES_PASSWORD", "p" * 40)
    monkeypatch.setenv("STEPCA_INIT_PASSWORD", "s" * 40)
    monkeypatch.setenv("COMMAND_POST_MIRROR_DIR", str(tmp_path / "worm"))  # enables backend=local
    monkeypatch.delenv("COMMAND_POST_MIRROR_BACKEND", raising=False)
    monkeypatch.delenv("COMMAND_POST_MIRROR_BUCKET", raising=False)
    with pytest.raises(RuntimeError, match="local"):
        config.assert_secure_config()
