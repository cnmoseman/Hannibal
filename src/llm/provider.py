"""Config-driven LLM provider abstraction.

Returns a LangChain chat model instance based on config.yaml settings.
Supports: openai, anthropic, openai_compatible (Ollama, vLLM, any compatible endpoint),
bedrock (AWS Bedrock via the standard AWS credential chain), and claude_code (local
Claude Code CLI on a Pro/Max subscription — no API credits).
No API keys in source — all read from environment variables.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional

from langchain_core.language_models import BaseChatModel

from src.config import AppConfig, get_config, get_api_key

log = logging.getLogger(__name__)

_attack_cache: Optional[dict] = None

# OpenAI-compatible providers reachable by name — base_url is auto-filled when the
# config doesn't override it. All use the ChatOpenAI client path with a free/keyed API.
_OPENAI_COMPAT_BASES = {
    "grok": "https://api.x.ai/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/",
    "openrouter": "https://openrouter.ai/api/v1",
}


def get_chat_model(cfg: Optional[AppConfig] = None) -> BaseChatModel:
    """Return the configured LangChain chat model."""
    if cfg is None:
        cfg = get_config()

    llm_cfg = cfg.llm
    api_key = get_api_key(llm_cfg)

    provider = llm_cfg.provider.lower()

    if provider == "anthropic":
        from langchain_anthropic import ChatAnthropic
        kwargs = dict(
            model=llm_cfg.model,
            temperature=llm_cfg.temperature,
            max_tokens=llm_cfg.max_tokens,
        )
        if api_key:
            kwargs["anthropic_api_key"] = api_key
        if llm_cfg.base_url:
            kwargs["base_url"] = llm_cfg.base_url
        return ChatAnthropic(**kwargs)

    elif provider in ("openai", "openai_compatible") or provider in _OPENAI_COMPAT_BASES:
        from langchain_openai import ChatOpenAI
        kwargs = dict(
            model=llm_cfg.model,
            temperature=llm_cfg.temperature,
            max_tokens=llm_cfg.max_tokens,
        )
        # OpenAI client requires a non-empty api_key even for local endpoints that ignore it
        kwargs["api_key"] = api_key or "local"
        # Named providers (grok/gemini/openrouter) supply their endpoint unless overridden.
        base_url = llm_cfg.base_url or _OPENAI_COMPAT_BASES.get(provider)
        if base_url:
            kwargs["base_url"] = base_url
        # Opt-in TLS-verification skip for self-signed LOCAL endpoints (e.g. an
        # Ollama box behind a self-signed proxy). Mirrors `curl -k`; disables MITM
        # protection, so it must never be enabled for internet-facing keyed APIs.
        if not llm_cfg.verify_ssl:
            import httpx
            log.warning("LLM TLS verification DISABLED (verify_ssl: false) for %s",
                        base_url or "endpoint")
            kwargs["http_client"] = httpx.Client(verify=False)
            kwargs["http_async_client"] = httpx.AsyncClient(verify=False)
        return ChatOpenAI(**kwargs)

    elif provider == "bedrock":
        # AWS Bedrock via the Converse API. Auth comes from the standard AWS credential
        # chain (env vars / ~/.aws / instance role) — there is no api_key here. `model`
        # is a Bedrock model id or inference-profile id/ARN, e.g.
        # "anthropic.claude-3-5-sonnet-20241022-v2:0" or "us.anthropic.claude-...".
        from langchain_aws import ChatBedrockConverse
        kwargs = dict(
            model=llm_cfg.model,
            temperature=llm_cfg.temperature,
            max_tokens=llm_cfg.max_tokens,
        )
        region = llm_cfg.aws_region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        if region:
            kwargs["region_name"] = region
        if llm_cfg.aws_profile:
            kwargs["credentials_profile_name"] = llm_cfg.aws_profile
        return ChatBedrockConverse(**kwargs)

    elif provider == "claude_code":
        # Drive a local, subscription-authenticated Claude Code CLI — no API key.
        from src.llm.claude_code import ChatClaudeCode
        return ChatClaudeCode(model=llm_cfg.model, timeout=cfg.execution.timeout_seconds)

    else:
        raise ValueError(
            f"Unknown LLM provider '{provider}'. Supported: openai, anthropic, "
            f"openai_compatible, bedrock, claude_code, grok, gemini, openrouter."
        )


def get_attack_data(cfg: Optional[AppConfig] = None) -> dict:
    """Load the bundled MITRE ATT&CK taxonomy (cached after first load)."""
    global _attack_cache
    if _attack_cache is not None:
        return _attack_cache

    if cfg is None:
        cfg = get_config()

    path = Path(cfg.attack.data_file)
    if not path.exists():
        log.warning("ATT&CK data file not found: %s", path)
        return {"tactics": [], "techniques": []}

    with open(path, encoding="utf-8") as f:
        _attack_cache = json.load(f)
    log.info("Loaded ATT&CK data: %d tactics, %d techniques",
             len(_attack_cache.get("tactics", [])),
             len(_attack_cache.get("techniques", [])))
    return _attack_cache


def lookup_technique(technique_id: str, cfg: Optional[AppConfig] = None) -> Optional[dict]:
    """Return technique dict by ID (e.g. 'T1046' or 'T1595.001'), or None."""
    data = get_attack_data(cfg)
    tid = technique_id.upper()
    for tech in data.get("techniques", []):
        if tech["id"].upper() == tid:
            return tech
        for sub in tech.get("sub_techniques", []):
            if sub["id"].upper() == tid:
                return {**sub, "parent_id": tech["id"], "tactic_ids": tech["tactic_ids"]}
    return None


def techniques_for_tool(tool_name: str, cfg: Optional[AppConfig] = None) -> list[dict]:
    """Return all ATT&CK techniques that reference a given tool."""
    data = get_attack_data(cfg)
    results = []
    for tech in data.get("techniques", []):
        if tool_name in tech.get("tool_refs", []):
            results.append(tech)
    return results


def format_attack_context(cfg: Optional[AppConfig] = None) -> str:
    """Return a compact text summary of the ATT&CK taxonomy for injection into agent prompts."""
    data = get_attack_data(cfg)
    lines = ["# MITRE ATT&CK Enterprise Tactics"]
    for t in data.get("tactics", []):
        lines.append(f"- {t['id']} {t['name']}: {t['description']}")
    lines.append("\n# Key Techniques")
    for tech in data.get("techniques", []):
        subs = ", ".join(s["id"] for s in tech.get("sub_techniques", []))
        sub_str = f" (sub: {subs})" if subs else ""
        lines.append(f"- {tech['id']} {tech['name']}{sub_str}: {tech['description'][:80]}")
    return "\n".join(lines)
