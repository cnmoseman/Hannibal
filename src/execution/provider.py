"""Backend-agnostic execution interface.

Step 1 of the Engagement Engine: callers target this interface instead of importing
``src.safeguards.executor`` directly, so an isolated MCP-driven Kali container backend
can slot in later without touching any call site. The only implementation today is
``LocalKaliProvider`` (delegates to the existing on-host executor).
"""
from __future__ import annotations

from typing import AsyncIterator, Optional, Protocol

# Re-export execution types so callers have a single import home for them.
from src.safeguards.executor import ExecutionResult, SUDO_REQUIRED_MARKER  # noqa: F401


class ExecutionProvider(Protocol):
    """A place commands run.

    Implementations: ``LocalKaliProvider`` (the local host) today; an isolated
    MCP-driven Kali container later. The command-execution methods mirror the
    existing executor's streaming API exactly.
    """

    # ── command execution ────────────────────────────────────────────────────
    def stream_command(
        self,
        command: str,
        engagement_id: str,
        agent_name: str,
        scope_json: dict,
        rationale: Optional[str] = None,
        timeout: Optional[int] = None,
        sudo_password: Optional[str] = None,
        unattended: bool = False,
    ) -> AsyncIterator[str]:
        """Scope-gate then stream stdout/stderr lines as they arrive. `unattended` enables
        command-chaining containment (for the autopilot; off for operator commands)."""
        ...

    def execute_approved(
        self,
        pending_id: int,
        engagement_id: str,
        agent_name: str,
        command: str,
        scope_json: dict,
        timeout: Optional[int] = None,
        sudo_password: Optional[str] = None,
        unattended: bool = False,
    ) -> AsyncIterator[str]:
        """Stream execution of an already operator-approved command."""
        ...

    # ── host / network identity ──────────────────────────────────────────────
    # The container backend will override these with the container's own egress.
    def source_ip(self) -> Optional[str]:
        """Source IP recorded in the audit trail for this backend."""
        ...

    def public_egress_ip(self, timeout: float = 2.5) -> Optional[str]:
        """Public IP a target sees this backend come from (cached)."""
        ...

    # ── lifecycle (no-ops for local; real for the future container backend) ───
    async def health(self) -> bool:
        """True when the backend is reachable/ready."""
        ...

    async def teardown(self) -> None:
        """Release backend resources (e.g. stop/dispose a container)."""
        ...

    # ── interactive sessions (Milestone 2+: msfconsole / evil-winrm / …) ──────
    async def open_session(self, kind: str) -> str:
        ...

    async def session_send(self, session_id: str, data: str) -> None:
        ...

    async def session_read(self, session_id: str) -> str:
        ...
