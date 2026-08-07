"""Persist the LLM provider API key encrypted at rest.

The LLM key used to be set on the running process only (gone on restart), so an
operator on a keyed provider (OpenAI/OpenRouter/Gemini/…) had to re-enter it every
session. This stores it in the same Fernet-encrypted form as OSINT credentials
(see src.safeguards.secrets) under data/llm_key.enc, and reloads it into the
environment at boot.

Precedence at boot: a key already present in the environment (real shell / .env)
ALWAYS wins — the persisted store only fills a gap. The stored record remembers
which env var it belongs to, so a stale key for a since-changed provider is never
applied to the wrong one.
"""
from __future__ import annotations

import logging
import os
import re
import stat
from pathlib import Path
from typing import Optional

from src.safeguards import secrets

log = logging.getLogger(__name__)

_STORE = Path("./data/llm_key.enc")

# A provider API-key env var is an uppercase name ENDING in KEY or TOKEN
# (ANTHROPIC_API_KEY, OPENAI_API_KEY, GROQ_API_KEY, …). This shape allowlist is the
# guard for every path that writes os.environ[name] from a request/config value: it
# admits real provider keys while rejecting process-critical vars an attacker would
# want to poison (PATH, LD_PRELOAD, PYTHONPATH, HTTP(S)_PROXY, NODE_OPTIONS, …), none
# of which end in KEY/TOKEN. See audit finding M5.
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def is_safe_env_name(name: str) -> bool:
    """True if `name` is a safe target for os.environ writes (see module note)."""
    name = (name or "").strip()
    return bool(_ENV_NAME_RE.match(name)) and (name.endswith("KEY") or name.endswith("TOKEN"))


# Env vars THIS module injected into os.environ (vault-managed). Lock revokes exactly
# these, so a key that came from the real environment / .env is never disturbed.
_applied_envs: set[str] = set()


def mark_applied(env_name: str) -> None:
    """Record that `env_name` was set from the vault (so lock can revoke it)."""
    if env_name:
        _applied_envs.add(env_name)


def revoke_applied_keys() -> None:
    """On vault lock: remove vault-injected keys from os.environ. The encrypted
    store on disk is left intact so the key returns on the next unlock."""
    for env in list(_applied_envs):
        os.environ.pop(env, None)
    _applied_envs.clear()


def save_llm_key(env_name: str, key: str) -> None:
    """Encrypt and persist the LLM API key for `env_name`. No-op on blank input."""
    env_name = (env_name or "").strip()
    key = (key or "").strip()
    if not env_name or not key:
        return
    if not is_safe_env_name(env_name):
        log.warning("Refusing to persist LLM key for unsafe env var %r", env_name)
        return
    _STORE.parent.mkdir(parents=True, exist_ok=True)
    _STORE.write_bytes(secrets.encrypt({"env": env_name, "key": key}))
    try:
        _STORE.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600; best-effort on non-POSIX
    except OSError:
        pass


def load_llm_key() -> Optional[tuple[str, str]]:
    """Return (env_name, key) from the store, or None if absent/undecryptable."""
    if not _STORE.exists():
        return None
    try:
        data = secrets.decrypt(_STORE.read_bytes())
    except secrets.SecretsError as exc:
        log.warning("Could not decrypt stored LLM key: %s", exc)
        return None
    env = (data.get("env") or "").strip()
    key = (data.get("key") or "").strip()
    if env and key:
        return env, key
    return None


def apply_persisted_llm_key(expected_env: Optional[str] = None) -> None:
    """At boot: load the persisted key into os.environ if not already set.

    `expected_env` (the configured provider's api_key_env) scopes application so a
    key saved for a different provider is never injected. A key already in the
    environment is left untouched — the real env / .env wins.
    """
    # Locked (no passphrase in effect) → nothing to load; skip quietly rather than
    # attempt a decrypt and log a warning on every locked boot. Keys are loaded on
    # /vault/unlock instead, which is the expected per-session flow.
    if not secrets.secret_available():
        return
    rec = load_llm_key()
    if not rec:
        return
    env, key = rec
    if expected_env and env != expected_env:
        return
    if not is_safe_env_name(env):
        log.warning("Refusing to apply persisted LLM key to unsafe env var %r", env)
        return
    if (os.environ.get(env) or "").strip():
        return  # real env / .env already set it — don't override
    os.environ[env] = key
    _applied_envs.add(env)
    log.info("Loaded persisted LLM API key into %s", env)
