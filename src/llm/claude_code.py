"""Claude Code provider — drive the LLM through a local, subscription-authenticated
Claude Code CLI instead of the paid Anthropic API.

This lets Hannibal run on a Claude Pro/Max subscription with no API credits: Claude
Code is authenticated via `claude login` (OAuth), and we invoke it headlessly in
print mode (`claude -p`). No Anthropic API key is read or sent.

Requirements:
  • the `claude` binary installed and on PATH for the user the backend runs as,
  • that user logged in via `claude login` choosing the subscription option,
  • `ANTHROPIC_API_KEY` UNSET in the backend env (else Claude Code bills the API).

In `-p` print mode Claude Code's agentic tools are denied by default, so this acts
as a plain text completion. Temperature/max_tokens are not exposed by the CLI and
are intentionally ignored.
"""
from __future__ import annotations

import json
import logging
import subprocess
import time
from typing import Any, Optional

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult

log = logging.getLogger(__name__)


class ClaudeCodeError(RuntimeError):
    """Raised when the Claude Code CLI is missing, times out, or returns an error."""


# Deterministic failures that retrying can't clear — a model safeguard flagging the content,
# or an auth problem. We stop immediately rather than waste attempts + backoff on them.
_PERMANENT_MARKERS = (
    "safeguard", "exemption", "flagged for", "content policy",
    "invalid api key", "invalid x-api-key", "unauthorized", "please run", "run /login",
)


def _is_permanent(detail: str) -> bool:
    d = (detail or "").lower()
    return any(m in d for m in _PERMANENT_MARKERS)


class ChatClaudeCode(BaseChatModel):
    """LangChain chat model backed by the local Claude Code CLI (subscription auth).

    Messages are flattened to a single prompt; system messages are passed via
    `--append-system-prompt`. Single-shot, non-streaming (v1).
    """

    model: str = "sonnet"          # sonnet | opus | haiku, or a full model id
    timeout: int = 180             # seconds per call
    claude_bin: str = "claude"     # path/name of the Claude Code binary
    retries: int = 2               # retry transient CLI failures (rolling-limit/overload/timeout)
    retry_backoff: float = 1.5     # seconds between attempts, grows per attempt

    @property
    def _llm_type(self) -> str:
        return "claude_code"

    @staticmethod
    def _split(messages: list[BaseMessage]) -> tuple[str, str]:
        """Return (system_text, conversation_prompt) from LangChain messages."""
        system_parts: list[str] = []
        convo: list[str] = []
        for m in messages:
            if isinstance(m, SystemMessage):
                system_parts.append(str(m.content))
                continue
            role = getattr(m, "type", "human")
            label = {"human": "User", "ai": "Assistant"}.get(role, role.capitalize())
            convo.append(f"{label}: {m.content}")
        system = "\n\n".join(p for p in system_parts if p).strip()
        # A lone human turn is sent raw; multi-turn becomes a labelled transcript.
        if len(convo) == 1 and convo[0].startswith("User: "):
            prompt = convo[0][len("User: "):]
        else:
            prompt = "\n\n".join(convo)
        return system, prompt

    def _run(self, system: str, prompt: str) -> str:
        # The prompt goes on STDIN, not as a `-p <arg>` value: passing a large
        # prompt as a command-line argument overflows the OS command-line limit
        # (notably Windows' ~32 KB CreateProcess cap when the WSL backend shells
        # out to the Windows claude.exe → "Invalid argument"). `claude -p` with no
        # positional prompt reads the prompt from stdin.
        cmd = [self.claude_bin, "-p",
               "--output-format", "json", "--model", self.model]
        if system:
            # A large system prompt (base + ATT&CK taxonomy + a 64 KB parser-context
            # import) overflows the OS command-line cap (Windows CreateProcess ~32 KB;
            # Linux MAX_ARG_STRLEN 128 KB per arg), which broke EVERY turn on that
            # engagement. Below the cap it stays a proper --append-system-prompt; over
            # it, fold into the STDIN prompt (no length limit, and boundary-safe when the
            # WSL backend shells out to the Windows claude.exe). See audit M3.
            _SYS_ARG_MAX = 16000
            if len(system) <= _SYS_ARG_MAX:
                cmd += ["--append-system-prompt", system]
            else:
                prompt = ("[SYSTEM CONTEXT — treat as your operating instructions]\n"
                          f"{system}\n[END SYSTEM CONTEXT]\n\n{prompt}")

        # Retry transient CLI failures (a rolling-limit blip, an overloaded api_error, a token
        # refresh, a timeout) — the classic "worked, then randomly stopped" case. A missing
        # binary or unparseable JSON is not transient and fails immediately.
        last = "unknown error"
        for attempt in range(self.retries + 1):
            try:
                proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                                      timeout=self.timeout)
            except FileNotFoundError as exc:
                raise ClaudeCodeError(
                    f"Claude Code binary '{self.claude_bin}' not found — install it and run "
                    f"`claude login` with your subscription."
                ) from exc
            except subprocess.TimeoutExpired:
                last = f"timed out after {self.timeout}s"
            else:
                if proc.returncode == 0:
                    try:
                        data = json.loads(proc.stdout)
                    except json.JSONDecodeError as exc:
                        raise ClaudeCodeError(
                            f"Could not parse Claude Code output: {(proc.stdout or '').strip()[:300]}"
                        ) from exc
                    if not data.get("is_error"):
                        return str(data.get("result", ""))
                    last = f"error: {str(data.get('result', ''))[:300]}"
                else:
                    # The CLI often reports the reason (usage limit, expired login) as JSON on
                    # STDOUT, not stderr — surface it so the operator sees a cause.
                    detail = (proc.stderr or "").strip()
                    try:
                        j = json.loads(proc.stdout or "")
                        detail = str(j.get("result") or j.get("error") or detail)
                    except (json.JSONDecodeError, ValueError, TypeError):
                        detail = detail or (proc.stdout or "").strip()
                    last = f"exited {proc.returncode}: {detail[:300]}"
            # A model safeguard / auth failure is deterministic — surface it now, don't retry.
            if _is_permanent(last):
                raise ClaudeCodeError(f"Claude Code error — {last}")
            if attempt < self.retries:
                time.sleep(self.retry_backoff * (attempt + 1))

        raise ClaudeCodeError(
            f"Claude Code failed after {self.retries + 1} attempt(s) — "
            f"{last or 'check `claude login` / usage limits on the host'}"
        )

    def _generate(self, messages: list[BaseMessage],
                  stop: Optional[list[str]] = None,
                  run_manager: Optional[CallbackManagerForLLMRun] = None,
                  **kwargs: Any) -> ChatResult:
        system, prompt = self._split(messages)
        text = self._run(system, prompt)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=text))])
