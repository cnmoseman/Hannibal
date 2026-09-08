"""At-rest encryption for on-disk artifacts (engagement markdown, screenshots, audit.log).

Commit 1 encrypted the whole SQLite store; commit 2 (this) covers the files that live OUTSIDE
the DB. The crypto reuses the operator passphrase via a cached, stable-salt Fernet key
(secrets.encrypt_bytes/decrypt_bytes + encrypt_line/decrypt_line), and artifact_store wraps
files with an ``HBENC1\\n`` magic header so a plaintext legacy file is auto-detected and read
transparently (resumable migration).
"""
from __future__ import annotations

import pytest

from src.safeguards import secrets
from src.safeguards import artifact_store


@pytest.fixture
def enc_env(tmp_path, monkeypatch):
    """Arm file encryption against isolated tmp salts/verifier; reset crypto globals around the test.

    Mirrors the MINIMAL enc_env in test_db_encryption.py: the artifact code takes explicit paths,
    so no bootstrap.load_config redirect is needed here."""
    monkeypatch.setattr(secrets, "_FILE_SALT", tmp_path / ".file_salt")
    monkeypatch.setattr(secrets, "_VERIFIER", tmp_path / ".vault_check")
    secrets.clear_session_passphrase()
    yield tmp_path
    secrets.clear_session_passphrase()


def _arm(passphrase: str = "correct horse battery") -> None:
    secrets.initialize_vault(passphrase)   # writes verifier + sets passphrase
    secrets.enable_file_encryption()       # writes the file salt -> encryption ON


# ── secrets bytes/line crypto core ────────────────────────────────────────────
def test_encrypt_bytes_roundtrip(enc_env):
    _arm()
    raw = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4   # binary, non-utf8
    blob = secrets.encrypt_bytes(raw)
    assert blob != raw
    assert secrets.decrypt_bytes(blob) == raw


def test_encrypt_line_roundtrip_no_newlines(enc_env):
    _arm()
    text = '{"event":"executed","command":"nmap -sV target"}'
    token = secrets.encrypt_line(text)
    assert "\n" not in token          # one-token-per-line framing must survive
    assert secrets.decrypt_line(token) == text


def test_bytes_crypto_fails_closed_when_locked(enc_env):
    _arm()
    blob = secrets.encrypt_bytes(b"secret")
    secrets.clear_session_passphrase()
    with pytest.raises(secrets.SecretsError):
        secrets.decrypt_bytes(blob)
    with pytest.raises(secrets.SecretsError):
        secrets.encrypt_bytes(b"secret")


def test_bytes_crypto_wrong_passphrase_raises(enc_env):
    _arm()
    blob = secrets.encrypt_bytes(b"secret")
    secrets.set_session_passphrase("a different passphrase")
    with pytest.raises(secrets.SecretsError):
        secrets.decrypt_bytes(blob)


def test_file_key_cached_and_dropped_on_lock(enc_env):
    _arm()
    secrets.set_file_key()
    assert secrets._file_key_cache is not None
    secrets.clear_session_passphrase()
    assert secrets._file_key_cache is None


def test_enable_file_encryption_requires_vault(enc_env):
    with pytest.raises(secrets.SecretsError):
        secrets.enable_file_encryption()


# ── artifact_store: magic-header wrap + transparent read ───────────────────────
def test_write_then_read_bytes_roundtrip(enc_env, tmp_path):
    _arm()
    p = tmp_path / "shot.png"
    raw = b"\x89PNG" + bytes(range(256))
    artifact_store.write_bytes(p, raw)
    assert p.read_bytes().startswith(artifact_store.MAGIC)   # on disk = ciphertext
    assert artifact_store.read_bytes(p) == raw                # transparent read


def test_write_then_read_text_roundtrip(enc_env, tmp_path):
    _arm()
    p = tmp_path / "memory.md"
    text = "# Engagement memory\n\nfound creds on host 10.0.0.5\n"
    artifact_store.write_text(p, text)
    assert not p.read_text(encoding="utf-8", errors="replace").startswith("# Engagement")
    assert artifact_store.read_text(p) == text


def test_legacy_plaintext_reads_transparently(enc_env, tmp_path):
    """A file written before encryption (no magic header) must read back verbatim."""
    _arm()
    p = tmp_path / "parser_context.md"
    p.write_text("legacy plaintext parser intel", encoding="utf-8")
    assert artifact_store.read_text(p) == "legacy plaintext parser intel"
    assert artifact_store.read_bytes(p) == b"legacy plaintext parser intel"


def test_read_missing_returns_none(enc_env, tmp_path):
    _arm()
    assert artifact_store.read_bytes(tmp_path / "nope.png") is None
    assert artifact_store.read_text(tmp_path / "nope.md") is None


def test_disabled_writes_plaintext(enc_env, tmp_path):
    """With encryption not armed, artifact_store is a pass-through (no magic header)."""
    # vault not armed -> file_encryption_enabled() is False
    p = tmp_path / "memory.md"
    artifact_store.write_text(p, "plaintext when disabled")
    assert p.read_text(encoding="utf-8") == "plaintext when disabled"
    assert artifact_store.read_text(p) == "plaintext when disabled"


def test_plaintext_content_starting_with_magic_reads_verbatim(enc_env, tmp_path):
    """A plaintext/opt-out install must not misread content that happens to start with the magic
    bytes as ciphertext (unwrap gates decryption on encryption being armed)."""
    # NOT armed: write content whose first bytes are the magic header, verbatim.
    p = tmp_path / "memory.md"
    body = "HBENC1\nnotes about the on-disk format"
    p.write_text(body, encoding="utf-8")
    assert not secrets.file_encryption_enabled()
    assert artifact_store.read_text(p) == body       # returned verbatim, not routed to decrypt


def test_write_fails_closed_when_armed_but_locked(enc_env, tmp_path):
    """A write while armed-but-locked must raise, never silently write plaintext over ciphertext."""
    _arm()
    secrets.clear_session_passphrase()   # armed (salt on disk) but locked
    assert secrets.file_encryption_enabled() and not secrets.secret_available()
    with pytest.raises(secrets.SecretsError):
        artifact_store.write_text(tmp_path / "memory.md", "sensitive")


def test_encrypt_file_in_place_reencrypts_after_plaintext_overwrite(enc_env, tmp_path):
    """The screenshot re-capture case: an encrypted file overwritten with fresh plaintext (same
    name) must re-encrypt, not be left plaintext."""
    _arm()
    p = tmp_path / "a.png"
    artifact_store.write_bytes(p, b"\x89PNG v1")
    assert p.read_bytes().startswith(artifact_store.MAGIC)
    p.write_bytes(b"\x89PNG v2 plaintext")            # simulate gowitness overwrite
    assert not p.read_bytes().startswith(artifact_store.MAGIC)
    assert artifact_store.encrypt_file_in_place(p) is True
    assert p.read_bytes().startswith(artifact_store.MAGIC)
    assert artifact_store.read_bytes(p) == b"\x89PNG v2 plaintext"


def test_read_text_respects_errors_arg(enc_env, tmp_path):
    """digest.py / ingest.py read with errors='replace'; decryption must precede decode."""
    _arm()
    p = tmp_path / "parser_context.md"
    text = "café ☕ recon notes"
    artifact_store.write_text(p, text)
    assert artifact_store.read_text(p, errors="replace") == text


def test_encrypt_file_in_place_is_idempotent(enc_env, tmp_path):
    _arm()
    p = tmp_path / "memory.md"
    p.write_text("legacy body", encoding="utf-8")
    assert artifact_store.encrypt_file_in_place(p) is True      # migrated
    disk = p.read_bytes()
    assert disk.startswith(artifact_store.MAGIC)
    assert artifact_store.encrypt_file_in_place(p) is False     # already encrypted -> no-op
    assert p.read_bytes() == disk                                # untouched
    assert artifact_store.read_text(p) == "legacy body"


def test_locked_read_of_encrypted_fails_closed(enc_env, tmp_path):
    _arm()
    p = tmp_path / "memory.md"
    artifact_store.write_text(p, "sensitive")
    secrets.clear_session_passphrase()
    with pytest.raises(secrets.SecretsError):
        artifact_store.read_text(p)


# ── sweep: migrate a pre-existing plaintext tree ──────────────────────────────
def test_sweep_encrypts_markdown_and_screenshots(enc_env, tmp_path):
    _arm()
    eng = tmp_path / "engagements" / "eng-1"
    eng.mkdir(parents=True)
    (eng / "parser_context.md").write_text("parser intel", encoding="utf-8")
    (eng / "memory.md").write_text("memory body", encoding="utf-8")
    (eng / "notes.txt").write_text("not in scope", encoding="utf-8")   # left alone
    shots = tmp_path / "screenshots" / "eng-1"
    shots.mkdir(parents=True)
    (shots / "a.png").write_bytes(b"\x89PNG plaintext")

    n = artifact_store.sweep_encrypt_artifacts(tmp_path / "engagements", tmp_path / "screenshots")
    assert n == 3
    assert (eng / "parser_context.md").read_bytes().startswith(artifact_store.MAGIC)
    assert (eng / "memory.md").read_bytes().startswith(artifact_store.MAGIC)
    assert (shots / "a.png").read_bytes().startswith(artifact_store.MAGIC)
    assert (eng / "notes.txt").read_bytes() == b"not in scope"      # untouched
    assert artifact_store.read_text(eng / "parser_context.md") == "parser intel"
    assert artifact_store.read_bytes(shots / "a.png") == b"\x89PNG plaintext"

    # Idempotent / resumable: a second sweep migrates nothing.
    assert artifact_store.sweep_encrypt_artifacts(tmp_path / "engagements", tmp_path / "screenshots") == 0


# ── audit.log per-line encryption ─────────────────────────────────────────────
def test_audit_append_and_read_roundtrip(enc_env, tmp_path, monkeypatch):
    from src.safeguards import audit_trail
    monkeypatch.setattr(audit_trail, "_log_path", str(tmp_path / "audit.log"))
    _arm()
    audit_trail._append_log({"event": "executed", "command": "nmap -sV t"})
    audit_trail._append_log({"event": "blocked", "command": "rm -rf /"})
    on_disk = (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()
    assert all("nmap" not in ln and "rm -rf" not in ln for ln in on_disk)   # ciphertext on disk
    recs = audit_trail.read_log_records()
    assert [r["command"] for r in recs] == ["nmap -sV t", "rm -rf /"]


def test_audit_migrate_existing_plaintext_log(enc_env, tmp_path, monkeypatch):
    from src.safeguards import audit_trail
    log = tmp_path / "audit.log"
    monkeypatch.setattr(audit_trail, "_log_path", str(log))
    # Legacy plaintext lines written before encryption.
    log.write_text('{"event":"executed","command":"whoami"}\n', encoding="utf-8")
    _arm()
    assert audit_trail.encrypt_existing_log() is True
    assert "whoami" not in log.read_text(encoding="utf-8")            # now sealed
    assert audit_trail.read_log_records() == [{"event": "executed", "command": "whoami"}]
    assert audit_trail.encrypt_existing_log() is False               # idempotent


def test_audit_migrate_tolerates_non_ascii_legacy_line(enc_env, tmp_path, monkeypatch):
    """A legacy plaintext line with non-ASCII bytes must not abort the whole migration nor be
    dropped on read (decrypt_line's ascii-encode raises UnicodeEncodeError, not SecretsError)."""
    from src.safeguards import audit_trail
    log = tmp_path / "audit.log"
    monkeypatch.setattr(audit_trail, "_log_path", str(log))
    log.write_text('{"event":"executed","command":"grep café"}\n', encoding="utf-8")
    _arm()
    assert audit_trail.encrypt_existing_log() is True                # did not raise
    assert audit_trail.read_log_records() == [{"event": "executed", "command": "grep café"}]
