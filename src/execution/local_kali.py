"""Local Kali host execution backend.

A thin seam over the existing on-host executor: **no execution logic lives here**, it
only delegates to ``src.safeguards.executor``. That keeps executor.py the single source
of truth (and keeps its tests, which import its internals directly, passing).
"""
from __future__ import annotations

from typing import AsyncIterator, Optional

from src.safeguards import executor
from src.execution.provider import ExecutionProvider


class LocalKaliProvider(ExecutionProvider):
    """Runs commands directly on the local (Kali) host via the existing executor."""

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
        # Return the executor's async generator unchanged (true pass-through).
        return executor.stream_command(
            command=command,
            engagement_id=engagement_id,
            agent_name=agent_name,
            scope_json=scope_json,
            rationale=rationale,
            timeout=timeout,
            sudo_password=sudo_password,
            unattended=unattended,
        )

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
        return executor.execute_approved(
            pending_id=pending_id,
            engagement_id=engagement_id,
            agent_name=agent_name,
            command=command,
            scope_json=scope_json,
            timeout=timeout,
            sudo_password=sudo_password,
            unattended=unattended,
        )

    def source_ip(self) -> Optional[str]:
        return executor.source_ip()

    def public_egress_ip(self, timeout: float = 2.5) -> Optional[str]:
        return executor.public_egress_ip(timeout=timeout)

    async def health(self) -> bool:
        return True

    async def teardown(self) -> None:
        return None

    # Interactive sessions arrive in Milestone 2 (persistent msfconsole/evil-winrm/…).
    async def open_session(self, kind: str) -> str:
        raise NotImplementedError("interactive sessions: milestone 2")

    async def session_send(self, session_id: str, data: str) -> None:
        raise NotImplementedError("interactive sessions: milestone 2")

    async def session_read(self, session_id: str) -> str:
        raise NotImplementedError("interactive sessions: milestone 2")
