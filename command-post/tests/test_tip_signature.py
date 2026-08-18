"""Phase-2 batch-tip signatures on POST /v1/audit + the badge SIGNED dimension.

Covers the CP verifier end-to-end with an IN-TEST generated key/cert (ECDSA P-256 AND
RSA): a valid signature ingests and the badge shows signed; a tampered entry/tip or a
transplanted signature rejects 4xx and stores nothing; an untrusted cert is refused by
trust before verify; an absent signature ingests unsigned and a later signed->unsigned
advance is flagged as a downgrade; the D2 shape/length guards; the MemoryStore tip-sig
store + PgStore interface parity; and the best-effort off-box mirror publish.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib
from urllib.parse import quote

import pytest

from core import audit_sig
from core import operator_audit as OA

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

_VIEWER = ("admin", "changeme")


# ── in-test key/cert + request helpers ──────────────────────────────────────────────
def _make_ca(cn: str = "Hannibal Test Step-CA") -> tuple[object, bytes]:
    """A self-signed CA (ECDSA P-256) standing in for step-ca in the mirror tests, so a
    leaf it ISSUES chains to a pinned root exactly as a real step-ca-issued leaf does.
    Returns (ca_private_key, ca_cert_pem)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


def _make_leaf(kind: str = "ec", cn: str = "operator:alice",
               ca: tuple | None = None, expired: bool = False) -> tuple[bytes, bytes, str]:
    """Return (private_key_pem, cert_pem, sha256-DER-fingerprint-hex). Self-signed by
    default (the shape mtls._fingerprint_from_pem derives its fingerprint from). When
    ``ca=(ca_key, ca_cert_pem)`` is given, the leaf is ISSUED BY that CA so it chains to a
    pinned step-ca root — the shape the badge re-verify now requires for a green 'signed'.
    ``expired=True`` dates the leaf entirely in the past (a rotated short-lived operator
    leaf), to prove a historical signature stays 'signed' after the cert expires."""
    if kind == "ec":
        key: object = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        nb, na = now - datetime.timedelta(days=3), now - datetime.timedelta(days=1)
    else:
        nb, na = now - datetime.timedelta(days=1), now + datetime.timedelta(days=1)
    builder = (x509.CertificateBuilder().subject_name(subj)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(nb).not_valid_after(na))
    if ca is not None:
        ca_key, ca_cert_pem = ca
        builder = builder.issuer_name(x509.load_pem_x509_certificate(ca_cert_pem).subject)
        cert = builder.sign(ca_key, hashes.SHA256())
    else:
        cert = builder.issuer_name(subj).sign(key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return key_pem, cert_pem, fp


def _headers(cert_pem: bytes, cn: str = "operator:alice") -> dict:
    """The forwarded mTLS headers a terminating proxy would set: the whole peer PEM
    (percent-escaped) + the subject DN. client_leaf_pem/client_identity both read these."""
    return {"x-ssl-client-cert": quote(cert_pem.decode("ascii")),
            "x-ssl-client-s-dn": f"CN={cn}"}


def _e(ts, event_type="executed", agent="recon", command="nmap x", target="h1",
       output="", source_ip="", exit_code=0) -> dict:
    return {"ts": ts, "event_type": event_type, "agent_name": agent, "command": command,
            "target": target, "output": output, "source_ip": source_ip,
            "exit_code": exit_code}


def _tip_sig(key_pem: bytes, eng: str, op: str, entries: list[dict]) -> dict:
    tip = OA.compute_tip(eng, op, entries)
    msg = audit_sig.canonical_tip_message(eng, op, tip.seq, tip.entry_hash)
    alg, sig_b64 = audit_sig.sign_tip(key_pem, msg)
    return {"alg": alg, "sig_b64": sig_b64}


def _client(monkeypatch, fp: str, rbac: str = "alice:eng-1|eng-2", **env) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", fp)
    monkeypatch.setenv("COMMAND_POST_RBAC", rbac)
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return TestClient(importlib.import_module("command_post.app").create_app())


def _read(c: TestClient, eng: str = "eng-1") -> dict:
    return c.get("/v1/audit", params={"engagement_id": eng}, auth=_VIEWER).json()


# ── happy path: valid signature ingests + badge shows signed ─────────────────────────
@pytest.mark.parametrize("kind", ["ec", "rsa"])
def test_valid_signature_ingests_and_badge_signed(monkeypatch, kind):
    key, cert, fp = _make_leaf(kind)
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z", command="subfinder -d x"),
               _e("2026-07-14T10:05:00Z", command="nmap h1")]
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert r.status_code == 200 and r.json()["accepted"] == 2
    assert r.json()["signed"] is True
    op = _read(c)["operators"][0]
    assert op["operator"] == "alice" and op["verified"] is True
    # chain seq is 0-based, so a 2-entry batch tips at seq 1. With NO mirror configured the
    # only anchor is the DB cache, so the signature verifies but is cautioned "signed_local"
    # (never a green "signed", which requires the off-box, CA-chained mirror anchor).
    assert op["signed"] == "signed_local" and op["signed_seq"] == 1


def test_advancing_while_signing_stays_signed(monkeypatch):
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    e1 = [_e("2026-07-14T10:00:00Z", command="a")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": e1,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", e1)})
    e2 = e1 + [_e("2026-07-14T10:01:00Z", command="b")]  # full log grows
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": e2,
                     "tip_sig": _tip_sig(key, "eng-1", "alice", e2)})
    assert r.status_code == 200 and r.json()["accepted"] == 1  # only e2 is new
    op = _read(c)["operators"][0]
    assert op["signed"] == "signed_local" and op["signed_seq"] == 1  # no mirror -> cautioned


# ── reject paths (batch NOT stored) ─────────────────────────────────────────────────
def test_tampered_entry_rejects_and_stores_nothing(monkeypatch):
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z", command="nmap h1")]
    sig = _tip_sig(key, "eng-1", "alice", entries)
    tampered = [_e("2026-07-14T10:00:00Z", command="rm -rf /")]  # different tip
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": tampered, "tip_sig": sig})
    assert r.status_code == 400 and "verification failed" in r.json()["error"]
    assert _read(c)["operators"] == []  # nothing ingested


def test_corrupt_signature_bytes_reject(monkeypatch):
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z")]
    sig = _tip_sig(key, "eng-1", "alice", entries)
    sig["sig_b64"] = sig["sig_b64"][:-4] + "AAAA"  # flip tail -> invalid signature
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": entries, "tip_sig": sig})
    assert r.status_code == 400
    assert _read(c)["operators"] == []


def test_signature_transplanted_to_other_engagement_rejects(monkeypatch):
    # A signature is bound to (engagement, operator, seq, entry_hash). Lifting an eng-1
    # signature onto an eng-2 push (same operator + cert) must fail: the CP recomputes the
    # message for eng-2 and the eng-1 signature no longer verifies.
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z")]
    sig_eng1 = _tip_sig(key, "eng-1", "alice", entries)
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-2", "entries": entries, "tip_sig": sig_eng1})
    assert r.status_code == 400
    assert _read(c, "eng-2")["operators"] == []


def test_signature_transplanted_to_other_operator_rejects(monkeypatch):
    # alice signs for (alice, eng-1); bob replays it with his own cert. The CP binds the
    # verify message to operator bob (from bob's cert) -> alice's signature fails.
    ak, ac, afp = _make_leaf("ec", cn="operator:alice")
    bk, bc, bfp = _make_leaf("ec", cn="operator:bob")
    c = _client(monkeypatch, f"{afp},{bfp}", rbac="alice:eng-1,bob:eng-1")
    entries = [_e("2026-07-14T10:00:00Z")]
    alice_sig = _tip_sig(ak, "eng-1", "alice", entries)
    r = c.post("/v1/audit", headers=_headers(bc, cn="operator:bob"),
               json={"engagement_id": "eng-1", "entries": entries, "tip_sig": alice_sig})
    assert r.status_code == 400
    assert _read(c)["operators"] == []


def test_untrusted_attacker_cert_with_self_valid_sig_rejected(monkeypatch):
    # The attacker presents THEIR OWN cert (untrusted fingerprint) and a signature that is
    # internally valid for their key. Trust rejects at the gate (403) BEFORE any verify —
    # only a trusted leaf's key can ever be the verifying key (D1).
    alice_fp = _make_leaf("ec")[2]
    c = _client(monkeypatch, alice_fp)  # only alice trusted
    ek, ec_pem, _efp = _make_leaf("ec", cn="operator:alice")  # attacker impersonates CN
    entries = [_e("2026-07-14T10:00:00Z")]
    r = c.post("/v1/audit", headers=_headers(ec_pem),
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(ek, "eng-1", "alice", entries)})
    assert r.status_code == 403  # untrusted client certificate
    assert _read(c)["operators"] == []


def test_tip_sig_without_presented_cert_rejects(monkeypatch):
    # Trust passes via a forwarded FINGERPRINT header (no PEM). client_leaf_pem is then
    # None, so a signature claim cannot be verified -> reject rather than accept-as-signed.
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z")]
    r = c.post("/v1/audit",
               headers={"x-ssl-client-fingerprint": fp,
                        "x-ssl-client-s-dn": "CN=operator:alice"},
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert r.status_code == 400 and "client certificate" in r.json()["error"]


# ── D2 shape / length / emptiness guards ────────────────────────────────────────────
@pytest.mark.parametrize("bad", [
    {"alg": "x", "sig_b64": ""},              # empty
    {"alg": "x", "sig_b64": "   "},           # whitespace only
    {"alg": "x", "sig_b64": "A" * 5000},      # over the length cap
    {"alg": "A" * 100, "sig_b64": "QQ=="},    # alg over the advisory-label cap (storage bloat)
    {"alg": "x"},                             # missing sig_b64
    {"alg": 5, "sig_b64": "QQ=="},            # non-string alg
    "not-an-object",                          # tip_sig not a dict
])
def test_malformed_tip_sig_rejected(monkeypatch, bad):
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1",
                     "entries": [_e("2026-07-14T10:00:00Z")], "tip_sig": bad})
    assert r.status_code == 400
    assert _read(c)["operators"] == []


def test_tip_sig_over_empty_batch_rejects(monkeypatch):
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": [],
                     "tip_sig": {"alg": "ecdsa-p256-sha256", "sig_b64": "QQ=="}})
    assert r.status_code == 400 and "no entries" in r.json()["error"]


# ── absent signature + anti-downgrade ───────────────────────────────────────────────
def test_absent_signature_ingests_unsigned(monkeypatch):
    _key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": [_e("2026-07-14T10:00:00Z")]})
    assert r.status_code == 200 and r.json()["signed"] is False
    op = _read(c)["operators"][0]
    assert op["verified"] is True and op["signed"] == "unsigned"


def test_signed_then_unsigned_advance_is_degraded(monkeypatch):
    # Sign the first batch, then advance the chain with a NO-signature push. A silent strip
    # must degrade the badge, never leave it plain "signed"/"verified".
    key, cert, fp = _make_leaf("ec")
    c = _client(monkeypatch, fp)
    e1 = [_e("2026-07-14T10:00:00Z", command="a")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": e1,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", e1)})
    assert _read(c)["operators"][0]["signed"] == "signed_local"  # no mirror -> cautioned
    e2 = e1 + [_e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": e2})  # no tip_sig
    op = _read(c)["operators"][0]
    assert op["signed"] == "degraded" and op["signed_seq"] is None


def test_stored_signature_over_edited_chain_is_invalid(monkeypatch):
    # A signature exists for the current tip seq, but a stored field is edited in place
    # (attacker with store access). The tip entry_hash changes, so the stored signature no
    # longer covers it -> the badge reads "invalid", not "signed".
    key, cert, fp = _make_leaf("ec")
    app = importlib.import_module("command_post.app")
    c = _client(monkeypatch, fp)
    entries = [_e("2026-07-14T10:00:00Z", command="nmap h1")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": entries,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    # Tamper the stored row in place (chain verify would also trip; the SIGNED axis is
    # independent and must not read "signed").
    store = c.app.state.store
    store.operator_audit[("eng-1", "alice")][0]["command"] = "rm -rf /"
    op = _read(c)["operators"][0]
    assert op["signed"] == "invalid"
    del app  # silence unused


# ── MemoryStore tip-sig store + PgStore interface parity ────────────────────────────
def test_memorystore_tip_sig_store_roundtrip():
    from command_post.app import MemoryStore
    s = MemoryStore()
    assert s.get_tip_signatures("e", "alice") == []
    assert s.signed_high_water_mark("e", "alice") == -1  # never-signed sentinel
    s.save_tip_signature("e", "alice", 3, "H3", "ecdsa-p256-sha256", "sig3", "spki")
    s.save_tip_signature("e", "alice", 5, "H5", "ecdsa-p256-sha256", "sig5", "spki")
    s.save_tip_signature("e", "bob", 1, "HB", "rsa-pkcs1-sha256", "sigb", "spkib")
    got = s.get_tip_signatures("e", "alice")
    assert [g["seq"] for g in got] == [3, 5]
    assert got[1]["entry_hash"] == "H5" and got[1]["sig_b64"] == "sig5"
    assert s.signed_high_water_mark("e", "alice") == 5
    assert s.signed_high_water_mark("e", "bob") == 1
    # Idempotent overwrite on the same key (a full-log re-push), not a duplicate.
    s.save_tip_signature("e", "alice", 5, "H5", "ecdsa-p256-sha256", "sig5b", "spki")
    got2 = s.get_tip_signatures("e", "alice")
    assert [g["seq"] for g in got2] == [3, 5] and got2[1]["sig_b64"] == "sig5b"
    assert len(s.get_tip_signatures("e")) == 3  # all operators


def test_pgstore_tip_sig_interface_parity():
    # The two stores MUST expose the same tip-sig contract (PgStore behavior is exercised
    # by the docker e2e; this locks the interface twin so app.py can call either).
    from command_post.app import MemoryStore
    from command_post.db import PgStore
    for m in ("save_tip_signature", "get_tip_signatures", "signed_high_water_mark"):
        assert callable(getattr(MemoryStore, m)) and callable(getattr(PgStore, m))


# ── D5 best-effort off-box mirror publish ───────────────────────────────────────────
def test_signed_tip_is_mirrored_off_box(monkeypatch, tmp_path):
    key, cert, fp = _make_leaf("ec")
    mdir = tmp_path / "worm"
    c = _client(monkeypatch, fp,
                COMMAND_POST_MIRROR_DIR=str(mdir),
                COMMAND_POST_MIRROR_BACKEND="local",
                COMMAND_POST_MIRROR_SPOOL_DIR=str(tmp_path / "spool"))
    entries = [_e("2026-07-14T10:00:00Z"), _e("2026-07-14T10:01:00Z")]
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert r.status_code == 200
    # sig/<eng>/<op>/<seq>.json written under the WORM root (local backend flushes inline).
    # 0-based seq: a 2-entry batch tips at seq 1.
    sig_obj = mdir / "sig" / "eng-1" / "alice" / f"{1:012d}.json"
    assert sig_obj.is_file()
    import json
    rec = json.loads(sig_obj.read_text())
    assert rec["chain"] == "sig" and rec["seq"] == 1 and rec["sig_b64"]
    assert rec["entry_hash"] and rec["signer_spki_b64"]


# ── H1/H2 trust anchoring: badge re-verify anchors to the OFF-BOX enrolled key ──────────
#
# The badge's "signed/origin-proven" verdict must be anchored to the immutable off-box
# mirror (enrolled operator->key identity + signed records), NOT to the tamperable DB. An
# adversary with DB/box write access must be unable to (H1) FORGE a signed verdict by
# inserting a self-consistent signature row with their OWN key, nor (H2) silently DOWNGRADE
# a real signer to "unsigned" by deleting the signature rows.
from command_post.signer_client import SignedCert  # noqa: E402
from core.enrollment import hash_token  # noqa: E402

_CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBogIB...\n-----END CERTIFICATE REQUEST-----\n"


class _FixedSigner:
    """A fake CSR signer that returns a caller-supplied REAL leaf cert (+ its CA chain), so
    enroll can anchor a genuine, CA-chained operator->key identity the operator then signs
    pushes with."""

    def __init__(self, cert_pem: bytes, ca_pem: bytes = b"ca") -> None:
        self._cert = cert_pem.decode("ascii")
        self._ca = ca_pem.decode("ascii") if isinstance(ca_pem, bytes) else str(ca_pem)

    def sign(self, csr_pem: str, operator_id: str) -> SignedCert:
        return SignedCert(cert_pem=self._cert, ca_pem=self._ca)


def _mirror_env(tmp_path, ca_pem: bytes | None = None) -> dict:
    """Mirror env for the local WORM sink. When ``ca_pem`` is given, also pin it as the
    step-ca roots bundle so a CA-issued leaf's identity anchor chains and reads 'signed'."""
    env = {"COMMAND_POST_MIRROR_DIR": str(tmp_path / "worm"),
           "COMMAND_POST_MIRROR_BACKEND": "local",
           "COMMAND_POST_MIRROR_SPOOL_DIR": str(tmp_path / "spool")}
    if ca_pem is not None:
        roots = tmp_path / "stepca_roots.pem"
        roots.write_bytes(ca_pem)
        env["COMMAND_POST_STEPCA_ROOTS"] = str(roots)
    return env


def _enroll(c: TestClient, cert_pem: bytes, operator_id: str, engagements,
            ca_pem: bytes = b"ca") -> None:
    c.app.state.signer = _FixedSigner(cert_pem, ca_pem)
    c.app.state.store.create_enrollment_token(
        hash_token("join-x"), operator_id, engagements,
        "2999-01-01T00:00:00+00:00", "lead")
    r = c.post("/v1/enroll", json={"token": "join-x", "csr": _CSR})
    assert r.status_code == 200, r.text


def test_forgery_attacker_key_not_anchored_reads_invalid(monkeypatch, tmp_path):
    # H1: a real VERIFIED (honest) chain, its enrolled/mirrored identity SPKI a DIFFERENT
    # (honest) key. An attacker with DB write access injects a self-consistent tip-sig row
    # with their OWN key at the real tip (seq, entry_hash). The OLD code trusted the SPKI in
    # the row and would read "signed" (forged). The badge must read NOT signed (invalid).
    ca = _make_ca()
    key, cert, _fp = _make_leaf("ec", cn="operator:carol", ca=ca)   # CA-issued honest leaf
    c = _client(monkeypatch, "", rbac="", **_mirror_env(tmp_path, ca[1]))  # trust starts empty
    _enroll(c, cert, "carol", ["eng-1"], ca_pem=ca[1])              # anchors honest identity
    assert c.app.state.mirror.trusted_spkis("carol")               # identity mirrored off-box, CA-chained
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    # Honest chain, pushed UNSIGNED (no honest signature exists anywhere).
    c.post("/v1/audit", headers=_headers(cert, cn="operator:carol"),
           json={"engagement_id": "eng-1", "entries": entries})
    op = _read(c)["operators"][0]
    assert op["operator"] == "carol" and op["verified"] is True and op["signed"] == "unsigned"
    # Attacker forges a signature over the REAL tip with THEIR key + inserts the DB row.
    ak, ac, _afp = _make_leaf("ec")
    tip = OA.compute_tip("eng-1", "carol", entries)
    msg = audit_sig.canonical_tip_message("eng-1", "carol", tip.seq, tip.entry_hash)
    aalg, asig = audit_sig.sign_tip(ak, msg)
    _spki_alg, aspki = audit_sig.leaf_spki_b64(ac)
    store = c.app.state.store
    store.save_tip_signature("eng-1", "carol", tip.seq, tip.entry_hash, aalg, asig, aspki)
    # Attacker ALSO poisons the DB anchor CACHE with their key — the off-box mirror wins.
    store.save_operator_spki("carol", "deadbeef", aalg, aspki)
    op = _read(c)["operators"][0]
    # The attacker key is not an ENROLLED/mirrored SPKI, so re-verify fails: not origin-proven.
    assert op["signed"] == "invalid"
    # Sanity: the attacker signature IS internally valid over the real tip against their own
    # key — the old row-SPKI logic is exactly what would have been fooled.
    assert audit_sig.verify_tip_with_spki_b64(aspki, msg, asig) is True


def test_enroll_anchors_identity_then_signed_push_is_signed(monkeypatch, tmp_path):
    # SIGNED-HAPPY: enroll writes the operator->key identity off-box; a later valid signed
    # push re-verifies against that ENROLLED mirror SPKI and reads "signed".
    ca = _make_ca()
    key, cert, _fp = _make_leaf("ec", cn="operator:carol", ca=ca)
    c = _client(monkeypatch, "", rbac="", **_mirror_env(tmp_path, ca[1]))
    _enroll(c, cert, "carol", ["eng-1"], ca_pem=ca[1])
    _enrolled_alg, enrolled_spki = audit_sig.leaf_spki_b64(cert)
    assert enrolled_spki in c.app.state.mirror.trusted_spkis("carol")
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:05:00Z", command="b")]
    r = c.post("/v1/audit", headers=_headers(cert, cn="operator:carol"),
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(key, "eng-1", "carol", entries)})
    assert r.status_code == 200 and r.json()["signed"] is True
    op = _read(c)["operators"][0]
    assert op["operator"] == "carol" and op["signed"] == "signed" and op["signed_seq"] == 1


def test_db_stripped_signature_survives_via_mirror(monkeypatch, tmp_path):
    # H2 anti-downgrade: a signed operator whose operator_tip_sig DB rows are DELETED but
    # whose mirror sig + identity records survive must NOT read plain "unsigned"/green — the
    # badge re-verifies from the immutable off-box copy and still reads "signed".
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", ca=ca)
    c = _client(monkeypatch, fp, **_mirror_env(tmp_path, ca[1]))
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": entries,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert _read(c)["operators"][0]["signed"] == "signed"
    store = c.app.state.store
    # Attacker DELETES every DB tip-sig row (the H2 strip). The mirror sig + identity survive.
    store.operator_tip_sig.clear()
    assert store.signed_high_water_mark("eng-1", "alice") == -1  # DB HWM reset to never-signed
    op = _read(c)["operators"][0]
    assert op["signed"] == "signed"  # re-verified from the immutable mirror, never "unsigned"


def test_db_stripped_then_chain_advanced_is_degraded_not_unsigned(monkeypatch, tmp_path):
    # H2 corollary: after a DB strip, if the chain ADVANCED past the last mirror-anchored
    # signature, the badge reads "degraded" (a signer that stopped signing) — never the
    # benign "unsigned" that would hide that this operator once signed.
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", ca=ca)
    c = _client(monkeypatch, fp, **_mirror_env(tmp_path, ca[1]))
    e1 = [_e("2026-07-14T10:00:00Z", command="a")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": e1,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", e1)})
    store = c.app.state.store
    store.operator_tip_sig.clear()  # strip the DB signature rows
    # Advance the chain UNSIGNED past the mirror-anchored signed tip.
    e2 = e1 + [_e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": e2})
    op = _read(c)["operators"][0]
    assert op["signed"] == "degraded" and op["signed_seq"] is None


def test_attacker_planted_identity_object_not_ca_chained_is_rejected(monkeypatch, tmp_path):
    # H1 core (the fix): the attacker's real lever is PutObject to the mirror, not just the DB.
    # They author a NEW single-version identity object under identity/<op>/ carrying their OWN
    # key. Since it does not chain to the pinned step-ca root, trusted_spkis must reject it — a
    # bare single-version object is no longer sufficient to be trusted.
    from core.audit_spool import record_key, serialize
    ca = _make_ca()
    key, cert, _fp = _make_leaf("ec", cn="operator:carol", ca=ca)
    c = _client(monkeypatch, "", rbac="", **_mirror_env(tmp_path, ca[1]))
    _enroll(c, cert, "carol", ["eng-1"], ca_pem=ca[1])
    _alg, honest_spki = audit_sig.leaf_spki_b64(cert)
    assert honest_spki in c.app.state.mirror.trusted_spkis("carol")
    # Attacker PutObjects a fresh identity object with a self-signed (non-step-ca) leaf.
    _ak, ac, afp = _make_leaf("ec", cn="operator:carol")   # self-signed => NOT CA-chained
    aalg, aspki = audit_sig.leaf_spki_b64(ac)
    rec = {"chain": "identity", "operator_id": "carol", "fingerprint": afp, "alg": aalg,
           "spki_b64": aspki, "leaf_pem": ac.decode("ascii"), "chain_pem": ""}
    c.app.state.mirror._backend.put(record_key(rec), serialize(rec))
    trusted = c.app.state.mirror.trusted_spkis("carol")
    assert aspki not in trusted     # planted non-step-ca key rejected (fails CA chaining)
    assert honest_spki in trusted   # the genuine CA-chained anchor still stands (rotation-safe)


def test_mirror_reachable_unanchored_dbcache_forge_not_signed(monkeypatch, tmp_path):
    # #2: an operator that is fp-trusted but was NEVER identity-anchored off-box (only UNSIGNED
    # pushes) has a VERIFIED chain and NO mirror identity. A DB-write attacker inserts a tip-sig
    # row AND poisons operator_cert_keys with their own key. Because the mirror is REACHABLE,
    # trusted_spkis returns empty and the code must NOT fall back to the DB cache for a GREEN
    # verdict. With no off-box anchor available the badge reads the cautioned amber
    # "signed_local" (explicitly "not proven off-box"), NEVER a green "signed" — the attacker
    # cannot forge origin proof. (Once a real anchor exists, an attacker key reads "invalid" —
    # see test_forgery_attacker_key_not_anchored_reads_invalid.)
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", cn="operator:dave", ca=ca)
    c = _client(monkeypatch, fp, rbac="dave:eng-1", **_mirror_env(tmp_path, ca[1]))
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert, cn="operator:dave"),
           json={"engagement_id": "eng-1", "entries": entries})  # UNSIGNED: no identity anchored
    op = _read(c)["operators"][0]
    assert op["operator"] == "dave" and op["verified"] is True and op["signed"] == "unsigned"
    assert c.app.state.mirror.trusted_spkis("dave") == set()   # reachable, but nothing anchored
    ak, ac, _afp = _make_leaf("ec")                            # attacker's own key
    tip = OA.compute_tip("eng-1", "dave", entries)
    msg = audit_sig.canonical_tip_message("eng-1", "dave", tip.seq, tip.entry_hash)
    aalg, asig = audit_sig.sign_tip(ak, msg)
    _spki_alg, aspki = audit_sig.leaf_spki_b64(ac)
    store = c.app.state.store
    store.save_tip_signature("eng-1", "dave", tip.seq, tip.entry_hash, aalg, asig, aspki)
    store.save_operator_spki("dave", "deadbeef", aalg, aspki)   # poison the DB cache too
    assert _read(c)["operators"][0]["signed"] == "signed_local"   # cautioned amber, never green


def test_signed_but_identity_not_yet_anchored_reads_signed_local_not_invalid(monkeypatch, tmp_path):
    # Review finding #1: in prod the mirror is async, so an operator's identity object may be
    # spooled but not yet FLUSHED off-box when the next badge poll runs — trusted_spkis then
    # returns empty (reachable, nothing anchored yet). A legitimately-signed tip must read the
    # cautioned "signed_local", NEVER the red "invalid" tamper alarm, and upgrade to green
    # "signed" once the anchor lands.
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", ca=ca)
    c = _client(monkeypatch, fp, **_mirror_env(tmp_path, ca[1]))
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": entries,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert _read(c)["operators"][0]["signed"] == "signed"   # anchor present + flushed -> green
    # Simulate the pre-flush window: the identity anchor is not yet visible off-box.
    monkeypatch.setattr(c.app.state.mirror, "trusted_spkis", lambda op: set())
    assert _read(c)["operators"][0]["signed"] == "signed_local"   # cautioned, NOT "invalid"


def test_signed_tip_stays_signed_after_leaf_expiry(monkeypatch, tmp_path):
    # Regression (no false tamper alarm): a short-lived operator leaf that has since EXPIRED
    # must still re-verify a tip it signed while valid as "signed", not "invalid". The audit
    # signature — not the cert's clock — is the evidence; CA-chaining proves issuance only.
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", ca=ca, expired=True)   # leaf dated entirely in the past
    c = _client(monkeypatch, fp, **_mirror_env(tmp_path, ca[1]))
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    r = c.post("/v1/audit", headers=_headers(cert),
               json={"engagement_id": "eng-1", "entries": entries,
                     "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert r.status_code == 200 and r.json()["signed"] is True
    # The enrolled/pushed identity leaf is expired, but it still CHAINS to the pinned CA.
    assert c.app.state.mirror.trusted_spkis("alice")
    assert _read(c)["operators"][0]["signed"] == "signed"   # issuance proven, not validity


def test_mirror_unreachable_falls_back_to_dbcache_as_signed_local(monkeypatch, tmp_path):
    # #2 corollary: a CONFIGURED-but-UNREACHABLE mirror may still re-verify against the DB
    # cache, but only as the cautioned "signed_local" — never a green "signed" (whose off-box
    # anchor proof is unavailable).
    from core.audit_mirror import MirrorUnreachable
    ca = _make_ca()
    key, cert, fp = _make_leaf("ec", ca=ca)
    c = _client(monkeypatch, fp, **_mirror_env(tmp_path, ca[1]))
    entries = [_e("2026-07-14T10:00:00Z", command="a"),
               _e("2026-07-14T10:01:00Z", command="b")]
    c.post("/v1/audit", headers=_headers(cert),
           json={"engagement_id": "eng-1", "entries": entries,
                 "tip_sig": _tip_sig(key, "eng-1", "alice", entries)})
    assert _read(c)["operators"][0]["signed"] == "signed"   # reachable + CA-chained => green
    def _boom(_op):
        raise MirrorUnreachable("backend down")
    monkeypatch.setattr(c.app.state.mirror, "trusted_spkis", _boom)
    assert _read(c)["operators"][0]["signed"] == "signed_local"   # cautioned, not green


# ── new store twins: enrolled operator->key anchor cache ────────────────────────────
def test_operator_spki_store_twin_parity():
    from command_post.app import MemoryStore
    from command_post.db import PgStore
    for m in ("save_operator_spki", "get_operator_spkis"):
        assert callable(getattr(MemoryStore, m)) and callable(getattr(PgStore, m))


def test_memorystore_operator_spki_roundtrip():
    from command_post.app import MemoryStore
    s = MemoryStore()
    assert s.get_operator_spkis("carol") == set()
    s.save_operator_spki("carol", "FP1", "ecdsa-p256-sha256", "spkiA")
    s.save_operator_spki("carol", "FP2", "ecdsa-p256-sha256", "spkiB")
    s.save_operator_spki("carol", "FP1", "ecdsa-p256-sha256", "spkiA2")  # rotate same fp
    assert s.get_operator_spkis("carol") == {"spkiA2", "spkiB"}
    assert s.get_operator_spkis("nobody") == set()
