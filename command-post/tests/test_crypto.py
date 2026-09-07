"""Opt-in at-rest blob encryption (command_post.crypto) + the two PgStore anchors.

Three tiers, matching the suite's pure-logic style (no Postgres):
  (a) the crypto codec: round-trip, pass-through when key is None, legacy-plaintext auto-detect,
      idempotence, and fail-closed reads;
  (b) the READ anchors wired into db.py (PgStore._oa_row / _row_to_agg decrypt via self._dek) —
      driven with a lightweight stand-in `self`, no live DB;
  (c) the operator-audit hash-chain still verifies with `output` encrypted at rest (encrypt happens
      AFTER hashing; _oa_row decrypts before verify).

The default-off path is a pure pass-through and never imports `cryptography`; the encrypting tiers
are gated behind importorskip so a machine without the wheel skips rather than fails.
"""
from __future__ import annotations

import json
import os
import types

import pytest

from command_post import crypto
from command_post.db import PgStore

# core hash-chain (tier c)
from core import operator_audit as OA


def _key() -> bytes:
    return os.urandom(32)


# ── (a) crypto codec ──────────────────────────────────────────────────────────────────────────
def test_passthrough_when_key_none():
    # DEFAULT OFF: every function is identity, and cryptography is never touched.
    assert crypto.wrap_json({"a": 1}, None) == {"a": 1}
    assert crypto.unwrap_json({"a": 1}, None) == {"a": 1}
    assert crypto.wrap_text("hello", None) == "hello"
    assert crypto.unwrap_text("hello", None) == "hello"


def test_json_roundtrip_and_ciphertext():
    pytest.importorskip("cryptography")
    key = _key()
    env = crypto.wrap_json({"secret": "value", "n": 5}, key)
    assert isinstance(env, dict) and env.get("__enc__") and env.get("v") == 1
    assert "value" not in json.dumps(env)          # plaintext is not present on disk
    assert crypto.unwrap_json(env, key) == {"secret": "value", "n": 5}


def test_text_roundtrip_and_ciphertext():
    pytest.importorskip("cryptography")
    key = _key()
    ct = crypto.wrap_text("22/tcp open ssh", key)
    assert ct.startswith("hbenc1:") and "open ssh" not in ct
    assert crypto.unwrap_text(ct, key) == "22/tcp open ssh"


def test_legacy_plaintext_passes_through_on_read():
    pytest.importorskip("cryptography")
    key = _key()
    # A value written before encryption was enabled has no envelope/prefix -> returned as-is.
    assert crypto.unwrap_json({"plain": "dict"}, key) == {"plain": "dict"}
    assert crypto.unwrap_text("plain text", key) == "plain text"


def test_always_encrypts_envelope_lookalikes():
    # Content that LOOKS like our envelope/marker must be SEALED, not passed through in the clear
    # (the confidentiality-bypass class of bug). It then round-trips back to the original value.
    pytest.importorskip("cryptography")
    key = _key()
    lookalike = {"__enc__": "attacker", "v": 1, "secret": "creds"}
    env = crypto.wrap_json(lookalike, key)
    assert "creds" not in json.dumps(env)             # sealed, not stored plaintext
    assert crypto.unwrap_json(env, key) == lookalike

    txt = "hbenc1:80/tcp open"                         # output legitimately starting with the marker
    ct = crypto.wrap_text(txt, key)
    assert ct != txt and crypto.unwrap_text(ct, key) == txt


def test_strict_envelope_shape_on_read():
    # A dict that merely CONTAINS __enc__ (extra keys, or wrong v) is NOT our envelope -> passthrough,
    # so a decrypt is never attempted on arbitrary finding data (the read-DoS class of bug).
    pytest.importorskip("cryptography")
    key = _key()
    assert crypto.unwrap_json({"__enc__": "x", "host": "h"}, key) == {"__enc__": "x", "host": "h"}
    assert crypto.unwrap_json({"__enc__": "x", "v": 2}, key) == {"__enc__": "x", "v": 2}


def test_empty_values_stay_empty():
    key = _key()
    assert crypto.wrap_text("", key) == ""            # blank output is not encrypted
    assert crypto.wrap_json(None, key) is None


def test_read_fails_closed_without_key():
    pytest.importorskip("cryptography")
    key = _key()
    env = crypto.wrap_json({"s": 1}, key)
    ct = crypto.wrap_text("out", key)
    with pytest.raises(crypto.BlobDecryptError):
        crypto.unwrap_json(env, None)                 # encrypted but no DEK -> refuse, don't leak
    with pytest.raises(crypto.BlobDecryptError):
        crypto.unwrap_text(ct, None)


def test_wrong_key_raises_typed_blobdecrypterror():
    pytest.importorskip("cryptography")
    env = crypto.wrap_json({"s": 1}, _key())
    ct = crypto.wrap_text("out", _key())
    with pytest.raises(crypto.BlobDecryptError):      # typed, not a raw InvalidTag -> callers isolate
        crypto.unwrap_json(env, _key())
    with pytest.raises(crypto.BlobDecryptError):
        crypto.unwrap_text(ct, _key())


# ── (b) read anchors wired into db.py ───────────────────────────────────────────────────────────
def _agg_row(data, **over) -> dict:
    row = {
        "engagement_id": "eng-1", "fingerprint": "fp-1", "source": "nuclei",
        "severity": "high", "title": "t", "asset": "h1", "reported_by": ["alice"],
        "first_seen": "2026-07-14T10:00:00Z", "last_seen": "2026-07-14T10:01:00Z",
        "data": data, "data_operator": "alice", "promoted": False,
        "withdrawn_by": [], "withdrawn": False, "lead_withdrawn": False,
        "withdrawn_reason": "", "withdrawn_at": None,
    }
    row.update(over)
    return row


def _oa_row(output, **over) -> dict:
    row = {
        "engagement_id": "eng-1", "operator_id": "alice", "seq": 1, "fingerprint": "fp-1",
        "ts": "2026-07-14T10:00:00Z", "event_type": "executed", "agent_name": "recon",
        "command": "nmap x", "target": "h1", "output": output, "source_ip": "",
        "exit_code": 0, "payload_hash": "ph", "prev_hash": "", "entry_hash": "eh",
    }
    row.update(over)
    return row


def test_row_to_agg_decrypts_data():
    pytest.importorskip("cryptography")
    key = _key()
    store = types.SimpleNamespace(_dek=key)
    row = _agg_row(crypto.wrap_json({"finding": "detail"}, key))
    agg = PgStore._row_to_agg(store, row)
    assert agg.data == {"finding": "detail"}          # decrypted at the read anchor


def test_row_to_agg_reads_legacy_plaintext_with_dek_off():
    store = types.SimpleNamespace(_dek=None)          # encryption off / legacy row
    agg = PgStore._row_to_agg(store, _agg_row({"legacy": True}))
    assert agg.data == {"legacy": True}


def test_oa_row_decrypts_output():
    pytest.importorskip("cryptography")
    key = _key()
    store = types.SimpleNamespace(_dek=key)
    row = _oa_row(crypto.wrap_text("sensitive command output", key))
    assert PgStore._oa_row(store, row)["output"] == "sensitive command output"


def test_oa_row_reads_legacy_plaintext_with_dek_off():
    store = types.SimpleNamespace(_dek=None)
    assert PgStore._oa_row(store, _oa_row("legacy plaintext"))["output"] == "legacy plaintext"


# ── (c) hash-chain preserved with output encrypted at rest ──────────────────────────────────────
def _ingest(operator_id: str, raw: list[dict]) -> list[dict]:
    chain: list = []
    out: list[dict] = []
    for e in raw:
        ae = OA.append_entry(chain, operator_id, e)
        out.append({**e, "operator_id": operator_id, "seq": ae.seq,
                    "payload_hash": ae.payload_hash, "prev_hash": ae.prev_hash,
                    "entry_hash": ae.entry_hash})
    return out


def _entry(ts, output):
    return {"ts": ts, "event_type": "executed", "agent_name": "recon", "command": "nmap x",
            "target": "h1", "output": output, "source_ip": "", "exit_code": 0}


def test_hash_chain_verifies_with_output_encrypted():
    pytest.importorskip("cryptography")
    key = _key()
    store = types.SimpleNamespace(_dek=key)
    rows = _ingest("alice", [_entry("2026-07-14T10:00:00Z", "scan: 22 open"),
                             _entry("2026-07-14T10:01:00Z", "scan: host down")])

    # Simulate the write anchor: hashes are computed over PLAINTEXT (already in `rows`), THEN the
    # stored `output` is encrypted. Read them back through the decrypting read anchor.
    stored = [{**r, "engagement_id": "eng-1", "fingerprint": f"fp-{r['seq']}",
               "output": crypto.wrap_text(r["output"], key)} for r in rows]
    assert all(s["output"].startswith("hbenc1:") for s in stored)     # ciphertext at rest

    readback = [PgStore._oa_row(store, s) for s in stored]
    assert [x["output"] for x in readback] == [r["output"] for r in rows]  # plaintext on read
    # verify_operator_chain recomputes payload_hash over the decrypted output -> still valid.
    assert OA.verify_operator_chain(readback) is True


# ── read anchors degrade per-row instead of 500ing the whole listing ────────────────────────────
def test_row_to_agg_degrades_on_undecryptable():
    pytest.importorskip("cryptography")
    env = crypto.wrap_json({"x": 1}, _key())          # a real envelope
    store = types.SimpleNamespace(_dek=None)          # DEK gone (encryption toggled off)
    agg = PgStore._row_to_agg(store, _agg_row(env))
    assert agg.data == {}                             # degraded to empty, not raised


def test_oa_row_degrades_on_undecryptable():
    pytest.importorskip("cryptography")
    ct = crypto.wrap_text("secret", _key())
    store = types.SimpleNamespace(_dek=None)
    out = PgStore._oa_row(store, _oa_row(ct))["output"]
    assert out.startswith("[output unavailable")


# ── (d) WRITE anchors: ciphertext bound to the INSERT, mirror row stays plaintext ────────────────
from contextlib import contextmanager      # noqa: E402
from core.fingerprint import AggFinding     # noqa: E402


class _FakeCursor:
    def __init__(self, conn): self._c = conn
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=()): self._c.log.append((sql, params))
    def fetchall(self): return self._c.rows.pop(0) if self._c.rows else []


class _FakeConn:
    def __init__(self, log, rows): self.log, self.rows = log, rows
    def cursor(self): return _FakeCursor(self)
    def close(self): pass


class _FakePool:
    def __init__(self, rows=None): self.log, self.rows = [], (rows or [])
    @contextmanager
    def connection(self): yield _FakeConn(self.log, self.rows)


def _pg(dek, rows=None) -> PgStore:
    st = PgStore.__new__(PgStore)                     # bypass __init__ (no psycopg)
    st._pool = _FakePool(rows=rows)
    st._Json = lambda o: o                            # identity JSON adapter
    st._dek = dek
    return st


def test_upsert_agg_binds_ciphertext_and_leaves_agg_untouched():
    pytest.importorskip("cryptography")
    key = _key()
    st = _pg(key)
    agg = AggFinding(engagement_id="e", fingerprint="fp", source="nuclei", severity="high",
                     title="t", asset="h1", reported_by={"alice"}, first_seen="2026-01-01T00:00:00Z",
                     last_seen="2026-01-02T00:00:00Z", data={"secret": "creds"}, data_operator="alice",
                     promoted=False, withdrawn_by=set(), withdrawn=False, lead_withdrawn=False,
                     withdrawn_reason="", withdrawn_at="")
    st.write_aggregates([agg])
    _sql, params = st._pool.log[0]
    data_param = params[9]                            # findings_agg.data VALUES param
    assert crypto._is_json_envelope(data_param)       # bound value is an encrypted envelope
    assert "creds" not in json.dumps(data_param)
    assert agg.data == {"secret": "creds"}            # in-memory AggFinding untouched


def test_add_operator_audit_binds_ciphertext_and_mirror_stays_plaintext():
    pytest.importorskip("cryptography")
    key = _key()
    st = _pg(key, rows=[[{"seq": 1}]])                # RETURNING seq -> truthy -> mirror enqueued
    seen = {}
    st.mirror = types.SimpleNamespace(enqueue_operator=lambda row: seen.update(row=dict(row)))
    r = {"engagement_id": "e", "operator_id": "alice", "seq": 1, "fingerprint": "fp",
         "ts": "t", "event_type": "executed", "agent_name": "recon", "command": "nmap",
         "target": "h", "output": "SECRET OUTPUT", "source_ip": "", "exit_code": 0,
         "payload_hash": "ph", "prev_hash": "", "entry_hash": "eh"}
    st.add_operator_audit([r])
    _sql, params = st._pool.log[0]
    assert params[9].startswith("hbenc1:")            # INSERT output param is ciphertext
    assert seen["row"]["output"] == "SECRET OUTPUT"   # the off-box MIRROR got plaintext
    assert r["output"] == "SECRET OUTPUT"             # source row was not mutated


# ── dek_client fail-closed boot path ────────────────────────────────────────────────────────────
def _set_enc(monkeypatch, tmp_path, *, on, dek_bytes=None):
    from command_post import dek_client  # noqa: F401 (import here to keep module top clean)
    monkeypatch.setenv("COMMAND_POST_BLOB_ENCRYPTION", "on" if on else "off")
    if dek_bytes is not None:
        p = tmp_path / "cp_dek"
        p.write_bytes(dek_bytes)
        monkeypatch.setenv("COMMAND_POST_DEK_FILE", str(p))
    return dek_client


def test_dek_off_returns_none(monkeypatch, tmp_path):
    dek_client = _set_enc(monkeypatch, tmp_path, on=False)
    assert dek_client.load() is None


def test_dek_on_valid_returns_32_bytes(monkeypatch, tmp_path):
    pytest.importorskip("cryptography")
    key = os.urandom(32)
    dek_client = _set_enc(monkeypatch, tmp_path, on=True, dek_bytes=key)
    assert dek_client.load() == key


def test_dek_on_missing_raises(monkeypatch, tmp_path):
    from command_post import dek_client
    monkeypatch.setenv("COMMAND_POST_BLOB_ENCRYPTION", "on")
    monkeypatch.setenv("COMMAND_POST_DEK_FILE", str(tmp_path / "nope"))
    with pytest.raises(dek_client.DEKError):
        dek_client.load()


def test_dek_on_wrong_size_raises(monkeypatch, tmp_path):
    dek_client = _set_enc(monkeypatch, tmp_path, on=True, dek_bytes=b"\x00" * 31)
    with pytest.raises(dek_client.DEKError):
        dek_client.load()


# ── config env surface ─────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("val,expected", [(None, False), ("", False), ("off", False),
                                          ("on", True), ("1", True), ("true", True)])
def test_blob_encryption_flag_parsing(monkeypatch, val, expected):
    from command_post import config
    monkeypatch.delenv("COMMAND_POST_DEK_FILE", raising=False)
    if val is None:
        monkeypatch.delenv("COMMAND_POST_BLOB_ENCRYPTION", raising=False)
    else:
        monkeypatch.setenv("COMMAND_POST_BLOB_ENCRYPTION", val)
    cfg = config.blob_encryption_config()
    assert cfg.enabled is expected
    assert cfg.dek_file == "/run/secrets/cp_dek"       # default path


# ── create_app wires the DEK onto the store ─────────────────────────────────────────────────────
def test_create_app_wires_dek_on(monkeypatch, tmp_path):
    pytest.importorskip("cryptography")
    pytest.importorskip("fastapi")
    import importlib
    key = os.urandom(32)
    p = tmp_path / "cp_dek"
    p.write_bytes(key)
    monkeypatch.setenv("COMMAND_POST_BLOB_ENCRYPTION", "on")
    monkeypatch.setenv("COMMAND_POST_DEK_FILE", str(p))
    monkeypatch.delenv("DATABASE_URL", raising=False)   # -> MemoryStore, no Postgres
    app = importlib.import_module("command_post.app").create_app()
    assert app.state.store._dek == key


def test_create_app_dek_off_is_none(monkeypatch):
    pytest.importorskip("fastapi")
    import importlib
    monkeypatch.setenv("COMMAND_POST_BLOB_ENCRYPTION", "off")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    app = importlib.import_module("command_post.app").create_app()
    assert app.state.store._dek is None


# ── the default-off path must never import cryptography (no new hard dependency) ─────────────────
def test_off_path_imports_without_cryptography():
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent      # command-post prototype root
    code = (
        "import builtins\n"
        "_orig = builtins.__import__\n"
        "def _blocked(name, *a, **k):\n"
        "    if name == 'cryptography' or name.startswith('cryptography.'):\n"
        "        raise ImportError('blocked')\n"
        "    return _orig(name, *a, **k)\n"
        "builtins.__import__ = _blocked\n"
        "from command_post import crypto\n"
        "assert crypto.wrap_json({'a': 1}, None) == {'a': 1}\n"
        "assert crypto.wrap_text('x', None) == 'x'\n"
        "print('OK')\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=str(root))
    assert r.returncode == 0 and "OK" in r.stdout, r.stderr
