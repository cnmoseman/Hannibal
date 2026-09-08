"""At-rest encryption for on-disk artifacts that live OUTSIDE the SQLite store.

Commit 1 encrypted the whole DB; this module covers the files beside it: per-engagement markdown
(parser_context.md, memory.md) and gowitness screenshots. (audit.log is per-line encrypted in
src/safeguards/audit_trail.py, which shares the same file key.)

Format — a fixed magic header for transparent, RESUMABLE migration:

    <MAGIC><fernet-token>        encrypted
    <anything else>              legacy plaintext, read back verbatim

``MAGIC`` is ``b"HBENC1\\n"``. It can never collide with the real artifacts: a PNG starts with
``\\x89PNG``, a JPEG with ``\\xff\\xd8``, and engagement markdown is text. So a reader can always tell
an encrypted file from a plaintext one by its first bytes — which means a half-migrated tree (some
files encrypted, some not) reads correctly, and a sweep can re-run safely.

Crypto is the shared, cached file key in src.safeguards.secrets (encrypt_bytes/decrypt_bytes); all
functions fail closed (SecretsError) when an encrypted file is read while the vault is locked.
Writes encrypt only when encryption is armed AND the vault is unlocked; otherwise they pass
through as plaintext, so a plaintext install behaves exactly as before.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Union

from src.safeguards import secrets

MAGIC = b"HBENC1\n"

_PathLike = Union[str, Path]


def _active() -> bool:
    """Encrypt on write only when armed AND unlocked."""
    return secrets.file_encryption_enabled() and secrets.secret_available()


def is_encrypted(blob: bytes) -> bool:
    """True if `blob` carries our encryption magic header."""
    return blob.startswith(MAGIC)


def wrap(raw: bytes) -> bytes:
    """Encrypt `raw` for on-disk storage. Fail CLOSED when encryption is armed but the vault is
    locked: raise rather than silently writing plaintext over what should be an encrypted artifact
    (a silent at-rest downgrade is worse than a surfaced error). Pass through unchanged only on a
    genuinely plaintext install (encryption not armed)."""
    if secrets.file_encryption_enabled():
        if not secrets.secret_available():
            raise secrets.SecretsError("vault locked — refusing to write an artifact in plaintext")
        return MAGIC + secrets.encrypt_bytes(raw)
    return raw


def unwrap(blob: bytes) -> bytes:
    """Return plaintext bytes from an on-disk blob. Decrypt only when the magic header is present
    AND file encryption is armed (the salt exists) — so on a plaintext / opt-out install a file
    whose content merely happens to start with the magic bytes is returned verbatim, never
    mis-routed into decryption. When armed, a magic-prefixed file is genuinely our ciphertext (armed
    writes always encrypt), so decrypt fail-closed; a legacy plaintext file lacks the header and
    passes through."""
    if blob.startswith(MAGIC) and secrets.file_encryption_enabled():
        return secrets.decrypt_bytes(blob[len(MAGIC):])
    return blob


# ── File helpers (the call-site API) ──────────────────────────────────────────
def read_bytes(path: _PathLike) -> Optional[bytes]:
    """Read an artifact's plaintext bytes, transparently decrypting an encrypted file. Returns None
    when the file does not exist (so callers keep their existing missing-file handling)."""
    p = Path(path)
    if not p.exists():
        return None
    return unwrap(p.read_bytes())


def read_text(path: _PathLike, *, encoding: str = "utf-8", errors: str = "strict") -> Optional[str]:
    """Read an artifact as text, decrypting first so char-slicing/decoding never touches ciphertext.
    Returns None when the file is missing. `errors` mirrors the caller's read_text(errors=...)."""
    raw = read_bytes(path)
    if raw is None:
        return None
    return raw.decode(encoding, errors)


def write_bytes(path: _PathLike, raw: bytes) -> None:
    """Write artifact bytes, encrypting when encryption is active. Parent dirs are NOT created here
    (callers already mkdir); matches the existing write_bytes call sites."""
    Path(path).write_bytes(wrap(raw))


def write_text(path: _PathLike, text: str, *, encoding: str = "utf-8") -> None:
    """Write artifact text, encrypting when encryption is active."""
    write_bytes(path, text.encode(encoding))


def _file_is_encrypted(p: Path) -> bool:
    """Cheap header peek — reads only the magic-length prefix, not the whole file. Keeps the sweep
    inexpensive on an already-encrypted tree (e.g. many large PNGs)."""
    try:
        with open(p, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def encrypt_file_in_place(path: _PathLike) -> bool:
    """Encrypt a single existing plaintext artifact in place (used by the migration sweep).

    Returns True if it was migrated, False if it was already encrypted / missing / encryption is
    not active. Atomic: writes a temp sibling then os.replace, so a crash never leaves a partial
    file. Idempotent via the cheap header peek, which is what makes the sweep resumable."""
    p = Path(path)
    if not _active() or not p.is_file() or _file_is_encrypted(p):
        return False
    raw = p.read_bytes()
    tmp = p.with_name(p.name + ".enc.tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(MAGIC + secrets.encrypt_bytes(raw))
            f.flush()
            os.fsync(f.fileno())
        try:
            tmp.chmod(p.stat().st_mode)   # preserve the original file's mode
        except OSError:
            pass
        os.replace(tmp, p)
    except Exception:
        # Encryption raised mid-write (e.g. the vault was locked between the _active() check and
        # here): drop the partial temp so it can't accumulate, and re-raise. The original is intact
        # (os.replace never ran).
        tmp.unlink(missing_ok=True)
        raise
    return True


# Artifacts covered by the migration sweep: per-engagement markdown + gowitness screenshots.
_SWEEP_MARKDOWN = ("parser_context.md", "memory.md")
_SWEEP_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg")


def sweep_encrypt_artifacts(
    engagements_base: _PathLike = "data/engagements",
    screenshots_base: _PathLike = "data/screenshots",
) -> int:
    """Encrypt pre-existing plaintext artifacts in place: each engagement's parser_context.md and
    memory.md, plus every gowitness screenshot. Returns the number of files migrated. No-op when
    encryption isn't active. Idempotent + resumable (per-file header peek), so a partial run just
    finishes next boot."""
    if not _active():
        return 0
    count = 0
    eng_base = Path(engagements_base)
    if eng_base.is_dir():
        for eng in sorted(eng_base.iterdir()):
            if not eng.is_dir():
                continue
            for name in _SWEEP_MARKDOWN:
                if encrypt_file_in_place(eng / name):
                    count += 1
    shot_base = Path(screenshots_base)
    if shot_base.is_dir():
        for eng in sorted(shot_base.iterdir()):
            if not eng.is_dir():
                continue
            for img in sorted(eng.iterdir()):
                if img.suffix.lower() in _SWEEP_IMAGE_SUFFIXES and encrypt_file_in_place(img):
                    count += 1
    return count
