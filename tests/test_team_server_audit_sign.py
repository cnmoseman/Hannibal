"""HC-side Phase-2 batch-tip signer (src/team_server/audit_tip.py).

Because the HC (``src``) and the Command Post (``command-post``) are separate deployables
with disjoint import roots, the HC reproduces the CP's canonical message + chain machinery
locally. These tests PIN that duplicate to the real ``command-post/core`` byte-for-byte
(imported here via a sys.path insert), so any drift in either canonical shape fails loudly:

  * canonical_tip_message bytes are identical to core.audit_sig;
  * compute_tip (seq, entry_hash) is identical to core.operator_audit.compute_tip;
  * the produced tip_sig is ACCEPTED by core.audit_sig.verify_tip_with_cert_pem for the
    matching key/cert and REJECTED for a wrong key;
  * build_tip_sig is best-effort (None on no/blank/missing key or empty batch);
  * PushClient.push_audit forwards tip_sig in the /v1/audit body.
"""
from __future__ import annotations

import datetime
import importlib
import sys
from pathlib import Path

import pytest

from src.team_server import audit_tip
from src.team_server.client import PushClient

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


# ── import the REAL command-post/core so we can assert byte-for-byte parity ──
_CP_DIR = Path(__file__).resolve().parents[1] / "command-post"


def _cp_core():
    """Import command-post's core.audit_sig + core.operator_audit off-tree. The HC app has
    no top-level ``core`` package, so inserting the command-post dir is collision-free."""
    if str(_CP_DIR) not in sys.path:
        sys.path.insert(0, str(_CP_DIR))
    return (importlib.import_module("core.audit_sig"),
            importlib.import_module("core.operator_audit"))


def _make_leaf(cn: str = "operator:alice") -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            cert.public_bytes(serialization.Encoding.PEM))


def _e(ts, **kw) -> dict:
    base = {"ts": ts, "event_type": "executed", "agent_name": "recon",
            "command": "nmap x", "target": "h1", "output": "", "source_ip": "",
            "exit_code": 0}
    base.update(kw)
    return base


_ENTRIES = [_e("2026-08-17T00:00:00Z"),
            _e("2026-08-17T00:01:00Z", command="curl y", exit_code=1),
            _e("2026-08-17T00:00:00Z")]  # a duplicate — must dedup exactly like the CP


def test_canonical_message_is_byte_identical_to_cp():
    cp_sig, _cp_oa = _cp_core()
    a = audit_tip.canonical_tip_message("eng-1", "alice", 3, "deadbeef")
    b = cp_sig.canonical_tip_message("eng-1", "alice", 3, "deadbeef")
    assert a == b
    # the domain tag is pinned in lockstep
    assert audit_tip.TIP_DOMAIN_TAG == cp_sig.TIP_DOMAIN_TAG


def test_compute_tip_matches_cp_seq_and_entry_hash():
    _cp_sig, cp_oa = _cp_core()
    hc = audit_tip.compute_tip("eng-1", "alice", _ENTRIES)
    cp = cp_oa.compute_tip("eng-1", "alice", _ENTRIES)
    assert hc is not None and cp is not None
    assert hc == (cp.seq, cp.entry_hash)
    # a batch with nothing to add tips out at None on both sides
    assert audit_tip.compute_tip("eng-1", "alice", []) is None


def test_build_tip_sig_round_trips_against_cp_verifier(tmp_path):
    cp_sig, cp_oa = _cp_core()
    key_pem, cert_pem = _make_leaf()
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(key_pem)

    tip_sig = audit_tip.build_tip_sig("eng-1", "alice", _ENTRIES, str(keyfile))
    assert tip_sig and tip_sig["alg"] == audit_tip.ALG_ECDSA_P256_SHA256

    tip = cp_oa.compute_tip("eng-1", "alice", _ENTRIES)
    msg = cp_sig.canonical_tip_message("eng-1", "alice", tip.seq, tip.entry_hash)
    assert cp_sig.verify_tip_with_cert_pem(cert_pem, msg, tip_sig["sig_b64"]) is True


def test_build_tip_sig_wrong_key_rejected(tmp_path):
    cp_sig, cp_oa = _cp_core()
    signer_key, _c = _make_leaf()
    _other_key, other_cert = _make_leaf(cn="operator:mallory")
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(signer_key)

    tip_sig = audit_tip.build_tip_sig("eng-1", "alice", _ENTRIES, str(keyfile))
    tip = cp_oa.compute_tip("eng-1", "alice", _ENTRIES)
    msg = cp_sig.canonical_tip_message("eng-1", "alice", tip.seq, tip.entry_hash)
    assert cp_sig.verify_tip_with_cert_pem(other_cert, msg, tip_sig["sig_b64"]) is False


def test_build_tip_sig_is_best_effort_none(tmp_path):
    key_pem, _cert = _make_leaf()
    keyfile = tmp_path / "op.key"
    keyfile.write_bytes(key_pem)
    assert audit_tip.build_tip_sig("eng-1", "alice", _ENTRIES, "") is None
    assert audit_tip.build_tip_sig("eng-1", "alice", [], str(keyfile)) is None
    assert audit_tip.build_tip_sig("eng-1", "alice", _ENTRIES, "/no/such/key") is None


def test_push_audit_forwards_tip_sig_in_body():
    captured: dict = {}

    class _Resp:
        status_code = 200
        content = b"{}"

        def raise_for_status(self):
            return None

        def json(self):
            return {"accepted": 2}

    class _Fake:
        def post(self, path, json, headers=None):
            captured["path"] = path
            captured["json"] = json
            return _Resp()

    client = PushClient("https://cp:8443", client_cert="/c.crt", client_key="/c.key")
    client._client = _Fake()
    sig = {"alg": "ecdsa-p256-sha256", "sig_b64": "AAAA"}
    assert client.push_audit("alice", "eng-1", _ENTRIES, sig) == 2
    assert captured["path"] == "/v1/audit"
    assert captured["json"]["tip_sig"] == sig
    client.push_audit("alice", "eng-1", _ENTRIES)  # unsigned
    assert "tip_sig" not in captured["json"]


def test_signed_push_rejection_retries_unsigned_so_entries_still_ingest(monkeypatch):
    # LOW (sync.py): with signing enabled, a SIGNED-push rejection (e.g. an operator_id /
    # cert-CN mismatch making the CP-recomputed tip diverge -> 400) must NOT drop the whole
    # audit batch. run_once retries ONCE with tip_sig=None so the entries ingest UNSIGNED.
    from src.team_server import sync as S
    from src.team_server.client import PushError
    from src.config import CommandPostConfig

    audit_calls: list = []

    class _FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def push(self, op, eng, batch):
            return {"replayed": False, "count": len(batch), "delta": {}}

        def push_activity(self, op, eng, cmds):
            return len(cmds)

        def push_audit(self, op, eng, entries, tip_sig=None):
            audit_calls.append(tip_sig)
            if tip_sig is not None:
                raise PushError("operator_id/cert-CN mismatch (400)")  # signed push rejected
            return len(entries)  # the unsigned retry ingests

    monkeypatch.setattr(S, "_config_problem", lambda cfg: None)
    monkeypatch.setattr(S.findings_store, "list_findings", lambda eng, **kw: [])
    monkeypatch.setattr(S, "_funnel_maps", lambda eng: ({}, {}))
    monkeypatch.setattr(S, "_client_for", lambda cfg: _FakeClient())
    monkeypatch.setattr(S.audit_trail, "get_audit_log", lambda *a, **k: [])
    monkeypatch.setattr(S, "_read_full_audit",
                        lambda eng: [{"ts": "2026-07-14T10:00:00Z",
                                      "event_type": "executed", "command": "nmap h1"}])
    monkeypatch.setattr(S.audit_tip, "build_tip_sig",
                        lambda *a, **k: {"alg": "ecdsa-p256-sha256", "sig_b64": "AAAA"})
    monkeypatch.setattr(S, "_save", lambda eng, res: None)

    res = S.run_once(CommandPostConfig(operator_id="alice"), "eng-1")
    # Signed attempt first, then the unsigned retry — the batch is NOT dropped.
    assert audit_calls == [{"alg": "ecdsa-p256-sha256", "sig_b64": "AAAA"}, None]
    assert res.audit == 1        # the entries ingested UNSIGNED
    assert res.ok is True        # findings success is never downgraded by the signing seam


def test_unsigned_push_transport_failure_stays_nonfatal(monkeypatch):
    # A genuine transport failure on the (already unsigned) audit push must stay non-fatal:
    # it is swallowed, the findings success is preserved, and there is NO second retry.
    from src.team_server import sync as S
    from src.team_server.client import PushError
    from src.config import CommandPostConfig

    audit_calls: list = []

    class _FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def push(self, op, eng, batch):
            return {"replayed": False, "count": len(batch), "delta": {}}

        def push_activity(self, op, eng, cmds):
            return len(cmds)

        def push_audit(self, op, eng, entries, tip_sig=None):
            audit_calls.append(tip_sig)
            raise PushError("connection reset")

    monkeypatch.setattr(S, "_config_problem", lambda cfg: None)
    monkeypatch.setattr(S.findings_store, "list_findings", lambda eng, **kw: [])
    monkeypatch.setattr(S, "_funnel_maps", lambda eng: ({}, {}))
    monkeypatch.setattr(S, "_client_for", lambda cfg: _FakeClient())
    monkeypatch.setattr(S.audit_trail, "get_audit_log", lambda *a, **k: [])
    monkeypatch.setattr(S, "_read_full_audit",
                        lambda eng: [{"ts": "2026-07-14T10:00:00Z",
                                      "event_type": "executed", "command": "nmap h1"}])
    monkeypatch.setattr(S.audit_tip, "build_tip_sig", lambda *a, **k: None)  # unsigned to begin
    monkeypatch.setattr(S, "_save", lambda eng, res: None)

    res = S.run_once(CommandPostConfig(operator_id="alice"), "eng-1")
    assert audit_calls == [None]   # one unsigned attempt, no spurious retry
    assert res.audit == 0
    assert res.ok is True          # findings landed; the audit-seam failure is non-fatal
