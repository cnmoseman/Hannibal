"""DNS record sections — TXT annotation + grouped rendering in both reports."""
from types import SimpleNamespace
from unittest.mock import patch

from src.api.routes.report_common import annotate_txt, annotate_txt_llm


def test_annotate_spf():
    assert "SPF" in annotate_txt("v=spf1 include:_spf.google.com ~all")


def test_annotate_dmarc():
    assert "DMARC" in annotate_txt("v=DMARC1; p=reject; rua=mailto:d@example.com")


def test_annotate_google_verification():
    assert "Google" in annotate_txt("google-site-verification=abc123")


def test_annotate_ms365():
    assert "Microsoft" in annotate_txt("MS=ms12345678")


def test_annotate_atlassian():
    assert "Atlassian" in annotate_txt("atlassian-domain-verification=abc")


def test_annotate_unknown_txt():
    assert annotate_txt("some random text record") == ""


def test_annotate_spf_without_v_prefix():
    assert "SPF" in annotate_txt("include:spf.protection.outlook.com -all")


def test_annotate_case_insensitive():
    assert "DKIM" in annotate_txt("V=DKIM1; k=rsa; p=MIIB...")


def test_annotate_facebook():
    assert "Meta" in annotate_txt("facebook-domain-verification=abc123def456")


def test_annotate_docusign():
    assert "DocuSign" in annotate_txt("docusign=abc-def-123")


def test_llm_fallback_identifies_unknowns():
    fake_resp = SimpleNamespace(content='["Anthropic domain verification", "unknown"]')
    fake_model = SimpleNamespace(invoke=lambda msgs: fake_resp)
    with patch("src.llm.provider.get_chat_model", return_value=fake_model), \
         patch("src.config.get_config", return_value=None):
        result = annotate_txt_llm(["anthropic-domain-verification=abc", "xyzzy123"])
    assert "Anthropic" in result.get("anthropic-domain-verification=abc", "")
    assert "xyzzy123" not in result


def test_llm_fallback_empty_on_error():
    with patch("src.llm.provider.get_chat_model", side_effect=RuntimeError("no model")), \
         patch("src.config.get_config", return_value=None):
        assert annotate_txt_llm(["something"]) == {}


def test_llm_fallback_empty_list():
    assert annotate_txt_llm([]) == {}
