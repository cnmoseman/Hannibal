"""Execution backends for Hannibal.

Callers obtain the active backend via ``get_execution_provider()`` instead of importing
``src.safeguards.executor`` directly. Step 1: always ``LocalKaliProvider``. Later this
factory switches on engagement/app config (local host | isolated MCP-docker container).
"""
from __future__ import annotations

from src.execution.provider import (  # noqa: F401
    ExecutionProvider,
    ExecutionResult,
    SUDO_REQUIRED_MARKER,
)
from src.execution.local_kali import LocalKaliProvider

# Single shared instance for the host backend (cheap, stateless wrapper).
_LOCAL: ExecutionProvider = LocalKaliProvider()


def get_execution_provider() -> ExecutionProvider:
    """Return the active execution backend. Step 1: always the local-host Kali backend."""
    return _LOCAL


__all__ = [
    "ExecutionProvider",
    "ExecutionResult",
    "SUDO_REQUIRED_MARKER",
    "LocalKaliProvider",
    "get_execution_provider",
]
