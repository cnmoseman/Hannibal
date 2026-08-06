"""AI-Recon — two-phase OSINT: direct APIs + LLM-augmented web search."""
import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

from src.osint.ai_recon import (
    ai_recon, _generate_queries, _extract_findings,
    _otx_passive_dns, _anubis_subdomains, _run_api_sources,
)


def _mock_model(response_text: str):
    model = MagicMock()
    resp = MagicMock()
    resp.content = response_text
    model.invoke.return_value = resp
    return model


# ── Phase 1: Direct API tests ───────────────────────────────────────────────

def test_otx_parses_passive_dns():
    otx_response = {
        "passive_dns": [
            {"hostname": "dev.example.com", "address": "203.0.113.1"},
            {"hostname": "staging.example.com", "address": "203.0.113.2"},
            {"hostname": "ns1.cloudflare.com", "address": "1.1.1.1"},
        ]
    }
    mock_resp = MagicMock()
    mock_resp.json.return_value = otx_response
    mock_resp.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)

    with patch("src.osint.ai_recon.httpx.AsyncClient", return_value=mock_client):
        result = asyncio.run(_otx_passive_dns("example.com"))
    assert "dev.example.com" in result
    assert "staging.example.com" in result
    assert "ns1.cloudflare.com" not in result


def test_anubis_parses_json_array():
    anubis_response = ["api.example.com", "blog.example.com", "evil.other.com"]
    mock_resp = MagicMock()
    mock_resp.json.return_value = anubis_response
    mock_resp.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)

    with patch("src.osint.ai_recon.httpx.AsyncClient", return_value=mock_client):
        result = asyncio.run(_anubis_subdomains("example.com"))
    assert "api.example.com" in result
    assert "blog.example.com" in result
    assert "evil.other.com" not in result


def test_api_sources_merge():
    async def _mock_otx(d): return ["otx.example.com"]
    async def _mock_anubis(d): return ["anubis.example.com"]
    async def _mock_rapid(d): return ["rapid.example.com", "otx.example.com"]
    async def _mock_uscan(d): return {"subdomains": ["uscan.example.com"], "tech_stack": ["nginx"]}
    async def _mock_github(d): return {"subdomains": [], "emails": ["test@example.com"], "credentials": []}

    with patch("src.osint.ai_recon._otx_passive_dns", _mock_otx), \
         patch("src.osint.ai_recon._anubis_subdomains", _mock_anubis), \
         patch("src.osint.ai_recon._rapiddns_subdomains", _mock_rapid), \
         patch("src.osint.ai_recon._urlscan_search", _mock_uscan), \
         patch("src.osint.ai_recon._github_code_search", _mock_github):
        result = asyncio.run(_run_api_sources("example.com"))
    assert "otx.example.com" in result["subdomains"]
    assert "anubis.example.com" in result["subdomains"]
    assert "rapid.example.com" in result["subdomains"]
    assert "uscan.example.com" in result["subdomains"]
    assert "test@example.com" in result["emails"]
    assert "nginx" in result["tech_stack"]
    assert result["api_sources_ok"] == 5


# ── Phase 2: LLM search tests ───────────────────────────────────────────────

def test_generate_queries_parses_json():
    queries = [
        {"query": "site:example.com -www", "category": "subdomains"},
        {"query": "example.com inurl:api", "category": "subdomains"},
    ]
    model = _mock_model(json.dumps(queries))
    result = _generate_queries(model, "example.com", "duckduckgo")
    assert len(result) == 2
    assert result[0]["category"] == "subdomains"


def test_generate_queries_strips_markdown_fences():
    queries = [{"query": "test query", "category": "people"}]
    model = _mock_model(f"```json\n{json.dumps(queries)}\n```")
    result = _generate_queries(model, "example.com", "serpapi")
    assert len(result) == 1


def test_generate_queries_uses_explicit_company_name():
    """An explicit company name must reach the query-gen prompt so people/job
    searches key off the brand name, not the bare domain."""
    model = _mock_model(json.dumps([{"query": "q", "category": "people"}]))
    _generate_queries(model, "example.com", "serpapi", company_name="Acme Robotics")
    sent = model.invoke.call_args[0][0][0].content
    assert "Acme Robotics" in sent


def test_generate_queries_derives_company_when_blank():
    """With no company name, the domain label is derived so the prompt still has
    a brand-ish term for people searches."""
    model = _mock_model(json.dumps([]))
    _generate_queries(model, "acmerobotics.com", "serpapi")
    sent = model.invoke.call_args[0][0][0].content
    assert "acmerobotics" in sent.lower()


def test_extract_findings_parses_all_categories():
    findings = {
        "subdomains": ["dev.example.com", "staging.example.com"],
        "emails": ["admin@example.com"],
        "people": [{"name": "Jane Doe", "role": "CTO", "source": "LinkedIn"}],
        "credentials": [{"type": "api_key", "detail": "AWS key in paste", "url": "https://example.org"}],
        "infrastructure": [{"type": "s3_bucket", "detail": "example-backups.s3.amazonaws.com", "url": ""}],
        "tech_stack": ["nginx", "React"],
    }
    model = _mock_model(json.dumps(findings))
    result = _extract_findings(model, "example.com", "test", "subdomains", "some results")
    assert set(result["subdomains"]) == {"dev.example.com", "staging.example.com"}
    assert result["emails"] == ["admin@example.com"]
    assert result["people"][0]["name"] == "Jane Doe"


# ── Full pipeline tests ─────────────────────────────────────────────────────

def test_full_pipeline_merges_both_phases():
    """APIs find subs; LLM finds people. Both should appear in result."""
    async def _mock_apis(d):
        return {
            "subdomains": {"api.example.com", "internal.example.com"},
            "emails": {"ops@example.com"},
            "credentials": [],
            "tech_stack": {"Apache"},
            "api_sources_ok": 3,
        }
    queries = [{"query": "example.com employees", "category": "people"}]
    findings = {
        "subdomains": ["dev.example.com"],
        "emails": ["hr@example.com"],
        "people": [{"name": "John Smith", "role": "CEO", "source": "LinkedIn"}],
        "credentials": [], "infrastructure": [], "tech_stack": ["React"],
    }
    search_results = [{"title": "T", "link": "https://x.com", "snippet": "s"}]

    model = _mock_model("")
    call_count = {"n": 0}
    def _invoke(msgs):
        call_count["n"] += 1
        resp = MagicMock()
        resp.content = json.dumps(queries if call_count["n"] == 1 else findings)
        return resp
    model.invoke.side_effect = _invoke

    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", return_value=model), \
         patch("src.osint.ai_recon._serpapi_key", return_value=None), \
         patch("src.osint.ai_recon.web_search", return_value=search_results), \
         patch("src.osint.ai_recon._fetch_page", return_value=""):
        r = asyncio.run(ai_recon("example.com"))

    hosts = {s["host"] for s in r["subdomains"]}
    assert "api.example.com" in hosts
    assert "internal.example.com" in hosts
    assert "dev.example.com" in hosts
    assert "ops@example.com" in r["emails"]
    assert "hr@example.com" in r["emails"]
    assert r["people"][0]["name"] == "John Smith"
    assert "Apache" in r["tech_stack"]
    assert "React" in r["tech_stack"]
    assert r["api_sources_ok"] == 3


def test_ai_recon_forwards_company_name_to_query_gen():
    """company_name passed to ai_recon must reach the query-generation prompt."""
    async def _mock_apis(d):
        return {"subdomains": set(), "emails": set(), "credentials": [],
                "tech_stack": set(), "api_sources_ok": 0}
    findings = {"subdomains": [], "emails": [], "people": [], "credentials": [],
                "infrastructure": [], "tech_stack": []}
    search_results = [{"title": "T", "link": "https://x.com", "snippet": "s"}]

    prompts_seen: list[str] = []
    model = _mock_model("")
    call_count = {"n": 0}
    def _invoke(msgs):
        call_count["n"] += 1
        prompts_seen.append(msgs[0].content)
        resp = MagicMock()
        resp.content = json.dumps(
            [{"query": "q", "category": "people"}] if call_count["n"] == 1 else findings)
        return resp
    model.invoke.side_effect = _invoke

    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", return_value=model), \
         patch("src.osint.ai_recon._serpapi_key", return_value=None), \
         patch("src.osint.ai_recon.web_search", return_value=search_results), \
         patch("src.osint.ai_recon._fetch_page", return_value=""):
        asyncio.run(ai_recon("example.com", company_name="Globex Corporation"))

    assert any("Globex Corporation" in p for p in prompts_seen)


def test_no_llm_still_gets_api_results():
    """Even with no LLM, API sources should return subdomains."""
    async def _mock_apis(d):
        return {
            "subdomains": {"api.example.com"},
            "emails": set(),
            "credentials": [],
            "tech_stack": set(),
            "api_sources_ok": 2,
        }

    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", side_effect=RuntimeError("no LLM")):
        r = asyncio.run(ai_recon("example.com"))

    assert len(r["subdomains"]) == 1
    assert r["subdomains"][0]["host"] == "api.example.com"
    assert r["api_sources_ok"] == 2


def test_filters_out_of_scope_subdomains():
    async def _mock_apis(d):
        return {
            "subdomains": {"good.example.com", "evil.attacker.com", "not-a-host"},
            "emails": set(), "credentials": [], "tech_stack": set(), "api_sources_ok": 1,
        }

    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", side_effect=RuntimeError("no LLM")):
        r = asyncio.run(ai_recon("example.com"))

    hosts = [s["host"] for s in r["subdomains"]]
    assert "good.example.com" in hosts
    assert "evil.attacker.com" not in hosts
    assert "not-a-host" not in hosts


def test_serpapi_preference_label():
    async def _mock_apis(d):
        return {"subdomains": set(), "emails": set(), "credentials": [],
                "tech_stack": set(), "api_sources_ok": 0}
    queries = [{"query": "test", "category": "subdomains"}]
    findings = {"subdomains": [], "emails": [], "people": [], "credentials": [],
                "infrastructure": [], "tech_stack": []}
    search_results = [{"title": "T", "link": "https://x.com", "snippet": "s"}]

    model = _mock_model("")
    call_count = {"n": 0}
    def _invoke(msgs):
        call_count["n"] += 1
        resp = MagicMock()
        resp.content = json.dumps(queries if call_count["n"] == 1 else findings)
        return resp
    model.invoke.side_effect = _invoke

    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", return_value=model), \
         patch("src.osint.ai_recon._serpapi_key", return_value="sk-test"), \
         patch("src.osint.ai_recon.web_search", return_value=search_results), \
         patch("src.osint.ai_recon._fetch_page", return_value=""):
        r = asyncio.run(ai_recon("example.com", use_serpapi=True))
    assert r["search_engine"] == "serpapi"

    call_count["n"] = 0
    with patch("src.osint.ai_recon._run_api_sources", _mock_apis), \
         patch("src.osint.ai_recon.get_chat_model", return_value=model), \
         patch("src.osint.ai_recon._serpapi_key", return_value="sk-test"), \
         patch("src.osint.ai_recon.web_search", return_value=search_results), \
         patch("src.osint.ai_recon._fetch_page", return_value=""):
        r = asyncio.run(ai_recon("example.com", use_serpapi=False))
    assert r["search_engine"] == "duckduckgo"
