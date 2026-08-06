"""bedrock provider: builds ChatBedrockConverse from the AWS credential chain.

No real AWS calls — ChatBedrockConverse is patched to capture the kwargs the
provider passes it (region/profile/model), so we assert the wiring, not boto3.
"""
import langchain_aws

from src.config import AppConfig, LLMConfig
from src.llm import provider as provider_mod


def _cfg(**llm) -> AppConfig:
    llm.setdefault("provider", "bedrock")
    llm.setdefault("model", "anthropic.claude-3-5-sonnet-20241022-v2:0")
    return AppConfig(llm=LLMConfig(**llm))


def _patch(monkeypatch, captured: dict):
    def _factory(**kwargs):
        captured.clear()
        captured.update(kwargs)
        return object()
    monkeypatch.setattr(langchain_aws, "ChatBedrockConverse", _factory)


def test_region_and_profile_from_config(monkeypatch):
    captured: dict = {}
    _patch(monkeypatch, captured)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    provider_mod.get_chat_model(_cfg(aws_region="eu-west-1", aws_profile="pentest"))

    assert captured["model"] == "anthropic.claude-3-5-sonnet-20241022-v2:0"
    assert captured["region_name"] == "eu-west-1"
    assert captured["credentials_profile_name"] == "pentest"


def test_region_falls_back_to_env(monkeypatch):
    captured: dict = {}
    _patch(monkeypatch, captured)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.setenv("AWS_REGION", "us-east-2")

    provider_mod.get_chat_model(_cfg())  # no aws_region in config

    assert captured["region_name"] == "us-east-2"
    # No profile configured → not passed (default credential chain).
    assert "credentials_profile_name" not in captured


def test_no_region_anywhere_omits_region_name(monkeypatch):
    captured: dict = {}
    _patch(monkeypatch, captured)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    provider_mod.get_chat_model(_cfg())

    # boto3 resolves region itself if we don't pass one — provider must not force an empty value.
    assert "region_name" not in captured
