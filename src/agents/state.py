"""Shared state type for the LangGraph agent graph."""
from __future__ import annotations

from typing import Annotated, Optional
from typing_extensions import TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class EngagementState(TypedDict):
    """Shared state passed between all agents in the graph."""
    # Conversation history (accumulated via add_messages reducer)
    messages: Annotated[list[BaseMessage], add_messages]

    # Engagement context injected before each graph run
    engagement_id: str
    scope: dict                        # raw scope_json from DB
    target_list: list[str]
    current_phase: str                 # recon | exploitation | scripting | reporting | general

    # Routing: orchestrator sets this to direct flow
    next_agent: str                    # recon | exploitation | scripting | reporting | end

    # Specialist output accumulated here before orchestrator composes final reply
    specialist_output: Optional[str]

    # Prior findings summary for context
    prior_findings: list[dict]

    # Mode flag: command-only chat (tool docs only, knowledge route disabled)
    # vs full mode (autonomous — uses methodology/knowledge skills too).
    command_only: bool

    # Chat interaction mode: "command" (default — runnable commands only) or
    # "advise" (Operator Advisor: situational tactical advice + commands).
    mode: str
