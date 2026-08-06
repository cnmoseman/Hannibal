"""Platform detection — Linux only."""
from __future__ import annotations

import functools
import sys


@functools.lru_cache(maxsize=1)
def get_platform() -> str:
    """Returns 'kali_native' or 'linux_native'.

    Raises RuntimeError if called on a non-Linux system.
    """
    if sys.platform == "win32":
        raise RuntimeError(
            "Hannibal requires Linux (Kali recommended). "
            "On Windows: run inside WSL2/Kali, a Kali VM, or a Docker container. "
            "See README for setup instructions."
        )
    try:
        with open("/etc/os-release") as f:
            content = f.read().lower()
        if "id=kali" in content or "id_like=kali" in content:
            return "kali_native"
    except OSError:
        pass
    return "linux_native"


def is_kali() -> bool:
    return get_platform() == "kali_native"
