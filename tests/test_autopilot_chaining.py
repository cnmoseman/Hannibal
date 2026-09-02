"""W4 — deterministic I/O-typed chainer (make_chain_step).

Behavior under test (public surface): chain(stage, allowed_tools, facts) returns a concrete
command ONLY when exactly one enabled stage tool consumes a present typed fact AND has a fillable
chain_template AND that exact command has not already been emitted this run; otherwise None (the
loop then falls to the LLM selector). Placeholders are filled only from validated facts + scope.
"""
from __future__ import annotations

from src.autopilot.chaining import make_chain_step
from src.tools.schema import ToolDefinition

SCOPE = {"domains": ["target.local"], "ips": [], "cidrs": []}


def _tool(name, stage, tier, *, consumes=None, produces=None, chain_template=None):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier,
                          consumes=consumes or [], produces=produces or [],
                          chain_template=chain_template)


WHATWEB = _tool("whatweb", "fingerprint", 1, consumes=["http_urls"], produces=["cms"],
                chain_template="whatweb {url}")
HTTPX = _tool("httpx-toolkit", "fingerprint", 2, consumes=["open_ports"], produces=["http_urls"])
NUCLEI = _tool("nuclei", "vuln_scan", 1, consumes=["http_urls"], chain_template="nuclei -u {url}")
NIKTO = _tool("nikto", "vuln_scan", 1, consumes=["http_urls"])  # no chain_template
GOBUSTER = _tool("gobuster", "content_discovery", 1, consumes=["http_urls"],
                 chain_template="gobuster dir -u {url} -w {wordlist}")  # {wordlist} unfillable
WPSCAN = _tool("wpscan", "cms_enum", 1, consumes=["cms"], chain_template="wpscan --url {url}")
TOOLS = [WHATWEB, HTTPX, NUCLEI, NIKTO, GOBUSTER, WPSCAN]


def _chain(**scope):
    return make_chain_step(scope or SCOPE, tools=TOOLS)


def test_single_consumer_with_fillable_template_emits_command():
    chain = _chain()
    facts = {"http_urls": ["http://target.local/"]}
    assert chain("vuln_scan", ["nuclei"], facts) == "nuclei -u http://target.local/"


def test_two_consumers_is_ambiguous_returns_none():
    # nuclei + nikto both consume http_urls -> ambiguous -> defer to the LLM.
    chain = _chain()
    facts = {"http_urls": ["http://target.local/"]}
    assert chain("vuln_scan", ["nuclei", "nikto"], facts) is None


def test_missing_fact_returns_none():
    chain = _chain()
    assert chain("vuln_scan", ["nuclei"], {}) is None
    assert chain("vuln_scan", ["nuclei"], {"open_ports": ["80"]}) is None  # wrong kind


def test_single_consumer_without_template_returns_none():
    # httpx-toolkit consumes open_ports but has no chain_template -> LLM (stays Tier-2 LLM-led).
    chain = _chain()
    assert chain("fingerprint", ["httpx-toolkit"], {"open_ports": ["80"]}) is None


def test_unfillable_placeholder_returns_none():
    # gobuster's template needs {wordlist}, which has no validated source -> None.
    chain = _chain()
    assert chain("content_discovery", ["gobuster"], {"http_urls": ["http://target.local/"]}) is None


def test_dedup_same_command_only_emitted_once_per_run():
    chain = _chain()
    facts = {"http_urls": ["http://target.local/"]}
    assert chain("vuln_scan", ["nuclei"], facts) == "nuclei -u http://target.local/"
    # Second time the identical command is suppressed (anti-loop) -> None -> LLM.
    assert chain("vuln_scan", ["nuclei"], facts) is None


def test_never_emits_a_tool_outside_allowed_tools():
    # nuclei is the only http_urls-consumer with a template, but it is NOT in allowed_tools here.
    chain = _chain()
    facts = {"http_urls": ["http://target.local/"]}
    assert chain("vuln_scan", ["nikto"], facts) is None  # nikto has no template


def test_cms_fact_chains_wpscan():
    chain = _chain()
    facts = {"cms": ["wordpress"], "http_urls": ["http://target.local/"]}
    assert chain("cms_enum", ["wpscan"], facts) == "wpscan --url http://target.local/"


def test_fills_ports_and_target_from_scope_and_facts():
    # A synthetic template exercising {ports} (from facts) and {target} (from scope).
    tool = _tool("portprobe", "fingerprint", 1, consumes=["open_ports"],
                 chain_template="portprobe -p {ports} {target}")
    chain = make_chain_step(SCOPE, tools=[tool])
    facts = {"open_ports": ["80", "443"]}
    assert chain("fingerprint", ["portprobe"], facts) == "portprobe -p 80,443 target.local"


def test_isolated_seen_sets_per_make_chain_step():
    # Two independent runs must not share the dedup set.
    facts = {"http_urls": ["http://target.local/"]}
    a = _chain()
    b = _chain()
    assert a("vuln_scan", ["nuclei"], facts) == "nuclei -u http://target.local/"
    assert b("vuln_scan", ["nuclei"], facts) == "nuclei -u http://target.local/"
