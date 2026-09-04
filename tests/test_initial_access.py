"""Initial-access target ranking — LLM mocked, no network/model needed."""
import asyncio
from types import SimpleNamespace

from src.scoring import initial_access as ia


def _cfg(provider, model="x", base_url=None, verify_ssl=True):
    return SimpleNamespace(llm=SimpleNamespace(provider=provider, model=model,
                                               base_url=base_url, verify_ssl=verify_ssl))


class _FakeModel:
    """Returns a canned JSON assessment keyed by the host in the prompt."""
    def __init__(self, by_host, raise_on=None):
        self.by_host = by_host
        self.raise_on = raise_on or set()
        self.calls = []

    def invoke(self, messages):
        human = messages[-1]
        text = human.content if isinstance(human.content, str) else human.content[0]["text"]
        host = ""
        for line in text.splitlines():
            if line.startswith("Host: "):
                host = line[len("Host: "):].strip()
        self.calls.append({"host": host, "content": human.content})
        if host in self.raise_on:
            raise RuntimeError("model boom")
        js = self.by_host.get(host, '{"priority":10,"tier":"low","reason":"r","angle":"a"}')
        return SimpleNamespace(content=js)


_AGG = {
    "subs": {
        "vpn.acme.com": {"ips": {"1.2.3.4"}}, "www.acme.com": {"ips": {"1.2.3.5"}},
        "db.acme.com": {"ips": {"1.2.3.6"}},
    },
    "ports": [{"target": "db.acme.com", "port": 3306}],
    "nuclei": [{"matched_at": "https://vpn.acme.com/", "severity": "high", "template": "cve-2023-x"}],
    "web": [{"url": "https://vpn.acme.com/", "status": "200", "title": "Login", "tech": ""}],
}
_INTEL = {"results": [{"url": "https://vpn.acme.com/", "status": 200, "title": "VPN Login",
                       "server": "nginx", "technologies": ["nginx"], "file": "vpn.png"}]}


def test_supports_vision_matrix():
    # Provider-level + stable cloud family hints (no capability API for these).
    assert ia.supports_vision(_cfg("anthropic", "claude-opus-4-8")) is True
    assert ia.supports_vision(_cfg("claude_code", "claude-opus-4-8")) is False
    assert ia.supports_vision(_cfg("openai", "gpt-4o")) is True
    assert ia.supports_vision(_cfg("gemini", "gemini-2.0")) is True
    assert ia.supports_vision(_cfg("grok", "grok-2-vision-1212")) is True
    # openai_compatible with no server to query → generic-marker fallback only.
    assert ia.supports_vision(_cfg("openai_compatible", "granite4")) is False
    assert ia.supports_vision(_cfg("openai_compatible", "llava:34b")) is True


def test_supports_vision_queries_server_capabilities(monkeypatch):
    """Ollama models are classified by asking /api/show, not by name — so a model
    with any name is 'vision' iff the server says so."""
    ia._vision_cache.clear()
    seen = {}

    def fake_post(url, json=None, timeout=None, verify=None):
        seen.update(url=url, verify=verify, model=json["model"])
        caps = ["completion", "vision"] if "see" in json["model"] else ["completion"]
        return SimpleNamespace(status_code=200, json=lambda: {"capabilities": caps})

    monkeypatch.setattr(ia.httpx, "post", fake_post)

    # arbitrary tag name; server reports vision → True
    assert ia.supports_vision(_cfg("openai_compatible", "weird-new-see-model:32b",
                                   base_url="https://1.1.1.1/v1", verify_ssl=False)) is True
    assert seen["url"] == "https://1.1.1.1/api/show"   # /v1 stripped to native root
    assert seen["verify"] is False                      # self-signed setting honored
    # server reports no vision → False, regardless of name
    assert ia.supports_vision(_cfg("openai_compatible", "textonly:7b",
                                   base_url="https://1.1.1.1/v1")) is False


def test_supports_vision_unreachable_server_falls_back_to_hints(monkeypatch):
    ia._vision_cache.clear()

    def boom(*a, **k):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(ia.httpx, "post", boom)
    assert ia.supports_vision(_cfg("openai_compatible", "llava", base_url="https://x/v1")) is True
    assert ia.supports_vision(_cfg("openai_compatible", "mystery", base_url="https://x/v1")) is False


def test_build_targets_web_and_non_web():
    ts = {t["host"]: t for t in ia.build_targets(_AGG, _INTEL, "acme.com")}
    assert set(ts) >= {"vpn.acme.com", "www.acme.com", "db.acme.com"}
    assert ts["vpn.acme.com"]["is_web"] is True
    assert ts["vpn.acme.com"]["screenshot_file"] == "vpn.png"
    assert ts["vpn.acme.com"]["server"] == "nginx"
    assert any("high:" in n for n in ts["vpn.acme.com"]["nuclei"])
    assert ts["db.acme.com"]["is_web"] is False
    assert 3306 in ts["db.acme.com"]["ports"]


def test_rank_orders_by_tier_and_sets_metadata_only_warning():
    model = _FakeModel({
        "vpn.acme.com": '{"priority":90,"tier":"critical","reason":"VPN login exposed","angle":"password-spray"}',
        "db.acme.com": '{"priority":60,"tier":"high","reason":"exposed mysql","angle":"cred check"}',
        "www.acme.com": '{"priority":5,"tier":"low","reason":"marketing site","angle":"n/a"}',
    })
    seen = []
    r = asyncio.run(ia.rank_targets(_AGG, _INTEL, "acme.com", cfg=_cfg("claude_code"),
                                    model=model, on_progress=lambda d, t, e: seen.append(d)))
    assert r["analysis_mode"] == "metadata_only"
    assert "metadata only" in r["warning"]
    assert r["targets"][0]["host"] == "vpn.acme.com"
    assert r["targets"][0]["tier"] == "critical"
    assert r["targets"][0]["angle"] == "password-spray"
    assert r["targets"][-1]["host"] == "www.acme.com"
    assert seen == [1, 2, 3]                       # progress fired per target
    # metadata-only must NOT send image content
    assert all(isinstance(c["content"], str) for c in model.calls)


def test_vision_mode_sends_image_block(tmp_path):
    (tmp_path / "vpn.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    model = _FakeModel({"vpn.acme.com": '{"priority":80,"tier":"high","reason":"login","angle":"spray"}'})
    r = asyncio.run(ia.rank_targets(_AGG, _INTEL, "acme.com", cfg=_cfg("anthropic"),
                                    model=model, screenshot_dir=tmp_path))
    assert r["analysis_mode"] == "vision" and r["warning"] is None
    vpn_call = next(c for c in model.calls if c["host"] == "vpn.acme.com")
    assert isinstance(vpn_call["content"], list)   # text + image blocks
    assert any(isinstance(b, dict) and b.get("type") == "image_url" for b in vpn_call["content"])


def test_assess_failure_falls_back_to_surface_score():
    # Model raises for every host → each target still ranked from its surface score.
    model = _FakeModel({}, raise_on={"vpn.acme.com", "www.acme.com", "db.acme.com"})
    r = asyncio.run(ia.rank_targets(_AGG, _INTEL, "acme.com", cfg=_cfg("claude_code"), model=model))
    assert r["count"] == 3
    assert all("tier" in t and "priority" in t for t in r["targets"])


def test_enrich_cves_looks_up_versioned_products(monkeypatch):
    async def fake_lookup(product, version=None, **kw):
        if product == "Apache":
            return {"cves": [{"cve_id": "CVE-A", "cvss": 9.8, "kev": True, "source": "nvd"},
                             {"cve_id": "CVE-B", "cvss": 5.0, "kev": False, "source": "nvd"}]}
        return {"cves": []}
    monkeypatch.setattr(ia, "lookup_cves", fake_lookup)

    cves = asyncio.run(ia._enrich_cves({"server": "Apache/2.4.49", "technologies": []}))
    assert [c["cve_id"] for c in cves] == ["CVE-A", "CVE-B"]   # KEV first, then CVSS
    assert cves[0]["product"] == "Apache 2.4.49"


def test_enrich_cves_noop_without_version(monkeypatch):
    called = {"n": 0}

    async def fake_lookup(*a, **k):
        called["n"] += 1
        return {"cves": []}
    monkeypatch.setattr(ia, "lookup_cves", fake_lookup)

    # unversioned Server/tech → no product to match → no network lookup at all
    assert asyncio.run(ia._enrich_cves({"server": "nginx", "technologies": ["nginx"]})) == []
    assert called["n"] == 0


def test_evidence_text_includes_real_cves():
    t = {"host": "h", "is_web": True, "url": "u", "server": "Apache/2.4.49",
         "technologies": [], "cves": [{"cve_id": "CVE-A", "cvss": 9.8, "kev": True,
                                       "product": "Apache 2.4.49"}]}
    txt = ia._evidence_text(t)
    assert "CVE-A" in txt and "KEV" in txt and "Version-matched CVEs" in txt


def test_rank_attaches_cves_to_entries(monkeypatch):
    async def fake_lookup(product, version=None, **kw):
        return {"cves": [{"cve_id": "CVE-X", "cvss": 9.8, "kev": True, "source": "nvd"}]}
    monkeypatch.setattr(ia, "lookup_cves", fake_lookup)

    agg = {"subs": {"vpn.acme.com": {"ips": {"1.2.3.4"}}}, "ports": [], "nuclei": [], "web": []}
    intel = {"results": [{"url": "https://vpn.acme.com/", "status": 200, "title": "OWA",
                          "server": "Microsoft-IIS/10.0", "technologies": [], "file": "vpn.png"}]}
    model = _FakeModel({"vpn.acme.com": '{"priority":80,"tier":"high","reason":"r","angle":"a"}'})
    r = asyncio.run(ia.rank_targets(agg, intel, "acme.com", cfg=_cfg("claude_code"), model=model))
    assert r["targets"][0]["cves"][0]["cve_id"] == "CVE-X"


def test_rank_feeds_httpx_tech_to_cve_lookup_and_evidence(monkeypatch):
    # httpx -td surfaces a versioned product the gowitness browser sniff missed; it must
    # reach BOTH the CVE fingerprinter and the LLM evidence text, unioned with gowitness tech.
    async def fake_httpx(url, **kw):
        return ["Apache:2.4.49"]
    monkeypatch.setattr(ia, "httpx_technologies", fake_httpx)

    captured = {}

    def fake_fp(server, techs):
        captured["techs"] = techs
        return []
    monkeypatch.setattr(ia, "_fingerprint_products", fake_fp)

    agg = {"subs": {"web.acme.com": {"ips": {"1.2.3.4"}}}, "ports": [], "nuclei": [], "web": []}
    intel = {"results": [{"url": "https://web.acme.com/", "status": 200, "title": "x",
                          "server": "", "technologies": ["nginx"], "file": "w.png"}]}
    model = _FakeModel({"web.acme.com": '{"priority":50,"tier":"medium","reason":"r","angle":"a"}'})
    asyncio.run(ia.rank_targets(agg, intel, "acme.com", cfg=_cfg("claude_code"), model=model))

    # gowitness "nginx" AND httpx "Apache:2.4.49" both reach the CVE fingerprinter…
    assert "nginx" in captured["techs"] and "Apache:2.4.49" in captured["techs"]
    # …and the merged tech is in the evidence the LLM saw.
    call = next(c for c in model.calls if c["host"] == "web.acme.com")
    text = call["content"] if isinstance(call["content"], str) else call["content"][0]["text"]
    assert "Apache:2.4.49" in text and "nginx" in text


def test_rank_httpx_tech_noop_when_binary_missing(monkeypatch):
    # Default (no httpx binary) → httpx_technologies returns [], tech stays as gowitness-only.
    async def no_httpx(url, **kw):
        return []
    monkeypatch.setattr(ia, "httpx_technologies", no_httpx)
    captured = {}

    def fake_fp(server, techs):
        captured["techs"] = techs
        return []
    monkeypatch.setattr(ia, "_fingerprint_products", fake_fp)

    agg = {"subs": {"web.acme.com": {"ips": {"1.2.3.4"}}}, "ports": [], "nuclei": [], "web": []}
    intel = {"results": [{"url": "https://web.acme.com/", "status": 200, "title": "x",
                          "server": "nginx", "technologies": ["nginx"], "file": "w.png"}]}
    model = _FakeModel({"web.acme.com": '{"priority":10,"tier":"low","reason":"r","angle":"a"}'})
    asyncio.run(ia.rank_targets(agg, intel, "acme.com", cfg=_cfg("claude_code"), model=model))
    assert captured["techs"] == "nginx"          # unchanged — no httpx additions


def test_system_prompt_loads_rubric_file_with_fallback(monkeypatch, tmp_path):
    # Uses the editable rubric .md when present; falls back to the built-in default if missing.
    f = tmp_path / "rubric.md"
    f.write_text("CUSTOM RUBRIC BODY", encoding="utf-8")
    monkeypatch.setattr(ia, "_RUBRIC_PATH", f)
    assert ia._load_system_prompt() == "CUSTOM RUBRIC BODY"

    monkeypatch.setattr(ia, "_RUBRIC_PATH", tmp_path / "does_not_exist.md")
    assert ia._load_system_prompt() == ia._SYSTEM_PROMPT_DEFAULT


def test_shipped_rubric_file_is_present_and_loads():
    # The repo ships config/initial_access_rubric.md — the default should not be the fallback.
    assert ia._RUBRIC_PATH.exists()
    txt = ia._load_system_prompt()
    assert "tier" in txt.lower() and "priority" in txt.lower()


def test_parse_assessment_tolerates_fences():
    assert ia._parse_assessment('```json\n{"priority":50,"tier":"medium"}\n```')["tier"] == "medium"
    assert ia._parse_assessment("garbage") == {}


def test_rank_runs_targets_concurrently(monkeypatch):
    # With more web hosts than the concurrency bound the per-target chains must OVERLAP
    # (bounded fan-out), not run strictly serially — track peak simultaneous _assess calls.
    async def no_httpx(url, **kw):
        return []
    monkeypatch.setattr(ia, "httpx_technologies", no_httpx)

    hosts = [f"h{i}.acme.com" for i in range(10)]
    agg = {"subs": {h: {"ips": {"1.2.3.4"}} for h in hosts},
           "ports": [], "nuclei": [], "web": []}
    intel = {"results": [{"url": f"https://{h}/", "status": 200, "title": "x",
                          "server": "", "technologies": [], "file": f"{h}.png"} for h in hosts]}

    state = {"in_flight": 0, "max_in_flight": 0}

    async def fake_assess(t, model, *, with_vision, screenshot_dir, system_prompt=None):
        state["in_flight"] += 1
        state["max_in_flight"] = max(state["max_in_flight"], state["in_flight"])
        for _ in range(3):          # hold the slot open across a few event-loop turns
            await asyncio.sleep(0)
        state["in_flight"] -= 1
        return ia._normalize({"priority": 10, "tier": "low", "reason": "r", "angle": "a"}, t)
    monkeypatch.setattr(ia, "_assess", fake_assess)

    model = _FakeModel({})
    r = asyncio.run(ia.rank_targets(agg, intel, "acme.com", cfg=_cfg("claude_code"),
                                    model=model, concurrency=4))
    assert r["count"] == 10
    assert state["max_in_flight"] > 1               # genuinely concurrent, not serial
    assert state["max_in_flight"] <= 4              # …but never above the bound
    assert state["in_flight"] == 0                  # every slot released


def test_rank_isolates_one_bad_target(monkeypatch):
    # One host's tech-detect raises inside the per-target chain; every target must still
    # be returned (count preserved) and the bad host falls back to its surface score.
    async def flaky_httpx(url, **kw):
        if "bad" in url:
            raise RuntimeError("httpx boom")
        return []
    monkeypatch.setattr(ia, "httpx_technologies", flaky_httpx)

    hosts = ["good.acme.com", "bad.acme.com", "www.acme.com"]
    agg = {"subs": {h: {"ips": {"1.2.3.4"}} for h in hosts},
           "ports": [], "nuclei": [], "web": []}
    intel = {"results": [{"url": f"https://{h}/", "status": 200, "title": "x",
                          "server": "", "technologies": [], "file": f"{h}.png"} for h in hosts]}
    model = _FakeModel({h: '{"priority":10,"tier":"low","reason":"r","angle":"a"}' for h in hosts})
    r = asyncio.run(ia.rank_targets(agg, intel, "acme.com", cfg=_cfg("claude_code"), model=model))
    assert r["count"] == 3
    assert {t["host"] for t in r["targets"]} == set(hosts)
