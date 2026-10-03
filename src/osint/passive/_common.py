"""Shared low-level primitives for the passive-OSINT package.

Kept deliberately dependency-free (stdlib only, nothing from the package
__init__) so every ``passive`` submodule can import from here without risking a
circular import back through the package.
"""
from __future__ import annotations


def _host_of(target: str) -> str:
    """Reduce a URL/host/target to a bare hostname."""
    return target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()
