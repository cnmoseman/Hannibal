"""In-memory sudo-password cache, modelled on sudo's own credential timestamp.

The operator enters their sudo password once (via the UI popup); it is held in
this process's RAM for a short TTL so a burst of privileged commands doesn't
re-prompt every time. It is NEVER written to disk, NEVER logged, and NEVER placed
on a command line — the executor feeds it to `sudo -S` over stdin only.

Cleared on TTL expiry, on an authentication failure, on explicit lock, and
(implicitly) whenever the process restarts.
"""
from __future__ import annotations

import time
from typing import Optional

# Default lifetime of a cached password, in seconds (mirrors sudo's ~5 min).
DEFAULT_TTL = 300.0

_state: dict = {"password": None, "expiry": 0.0}


def set_password(password: str, ttl: float = DEFAULT_TTL) -> None:
    """Cache the sudo password for `ttl` seconds. Empty values are ignored."""
    if not password:
        return
    _state["password"] = password
    _state["expiry"] = time.time() + ttl


def get_password() -> Optional[str]:
    """Return the cached password, or None if absent/expired. Expiry clears it."""
    pw = _state["password"]
    if pw is None:
        return None
    if time.time() >= _state["expiry"]:
        clear()
        return None
    return pw


def is_active() -> bool:
    return get_password() is not None


def remaining() -> int:
    """Whole seconds left on the cached password (0 when inactive)."""
    if _state["password"] is None:
        return 0
    return max(0, int(_state["expiry"] - time.time()))


def clear() -> None:
    """Forget the cached password immediately (operator lock / auth failure)."""
    _state["password"] = None
    _state["expiry"] = 0.0
