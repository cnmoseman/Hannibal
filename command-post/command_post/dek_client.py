"""Load the at-rest blob-encryption DEK once at boot.

Returns the 32-byte key when COMMAND_POST_BLOB_ENCRYPTION=on and the Docker-secret file holds exactly
32 bytes; returns None when the feature is off (crypto.py then pass-throughs). When the feature is ON
but the key is missing, unreadable, or the wrong size, raises DEKError — fail closed, so an operator
who explicitly asked for encryption never silently writes plaintext instead. Called ONCE from
create_app (via app._make_dek); the 32 bytes are then cached in memory on the store, never re-read.
"""
from __future__ import annotations

from typing import Optional

from . import config

_KEY_BYTES = 32


class DEKError(RuntimeError):
    """Blob encryption is enabled but the DEK could not be loaded (fail-closed at boot)."""


def load() -> Optional[bytes]:
    cfg = config.blob_encryption_config()
    if not cfg.enabled:
        return None                          # feature off -> pass-through, no key needed
    path = cfg.dek_file
    if not path:
        raise DEKError("COMMAND_POST_BLOB_ENCRYPTION=on but COMMAND_POST_DEK_FILE is empty")
    try:
        with open(path, "rb") as fh:
            key = fh.read()
    except OSError as exc:
        raise DEKError(
            f"COMMAND_POST_BLOB_ENCRYPTION=on but the DEK file {path!r} is unreadable: {exc}"
        ) from exc
    if len(key) != _KEY_BYTES:
        raise DEKError(
            f"DEK at {path!r} must be exactly {_KEY_BYTES} bytes (got {len(key)}); "
            f"generate with: head -c{_KEY_BYTES} /dev/urandom > <file>"
        )
    # Eagerly confirm the AES backend is importable so the fail-closed guarantee holds AT BOOT — the
    # crypto layer imports `cryptography` lazily, so without this a missing/broken wheel would slip
    # past boot and instead 500 the first encrypted write/read.
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    except Exception as exc:   # ImportError, or a broken native build
        raise DEKError(
            "COMMAND_POST_BLOB_ENCRYPTION=on but the `cryptography` package is unavailable: "
            f"{exc}"
        ) from exc
    return key
