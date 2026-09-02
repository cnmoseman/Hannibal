"""gitleaks (+ the secondary sslscan/sslyze/joomscan/cmseek) tool-definition guards.

Mirrors tests/test_uncover_tool.py: lock in that each new tool YAML loads, carries
the right binary/invocations, and is categorised correctly for the UI. For gitleaks
the security-critical guard is that NO invocation prints the raw secret and that the
YAML advertises redaction — Hannibal must never ship a credential verbatim."""
from src.api.routes.tools import _CATEGORY
from src.tools import registry as tool_registry


def setup_module():
    tool_registry.load_all("./tools")


# ── gitleaks (primary) ────────────────────────────────────────────────────────────

def test_gitleaks_tool_loads():
    t = tool_registry.get_tool("gitleaks")
    assert t is not None
    assert t.binary == "gitleaks"
    assert t.invocations, "gitleaks should define invocations"


def test_gitleaks_categorised_vuln_analysis():
    assert _CATEGORY.get("gitleaks") == "Vulnerability Analysis"


def test_gitleaks_is_tier1_vuln_scan():
    """Read-only local scan → tier 1 (runs unattended) in the vuln_scan stage."""
    t = tool_registry.get_tool("gitleaks")
    assert t.tier == 1
    assert t.stage == "vuln_scan"


def test_gitleaks_attack_techniques():
    t = tool_registry.get_tool("gitleaks")
    assert "T1552.001" in t.attack_technique_ids
    assert "T1213" in t.attack_technique_ids


def test_gitleaks_version_tolerant_invocations():
    """Ship both the modern dir/git subcommands and the legacy detect form."""
    templates = " ".join(i.template for i in tool_registry.get_tool("gitleaks").invocations)
    assert "gitleaks dir" in templates
    assert "gitleaks git" in templates
    assert "detect" in templates          # legacy < 8.19 fallback
    assert "-f json" in templates         # parseable output


def test_gitleaks_declares_redaction_no_raw_secret_flag():
    """The single highest-risk guard: the tool must advertise redaction and must
    NOT carry any flag that would dump raw secrets to stdout/report unredacted."""
    t = tool_registry.get_tool("gitleaks")
    blob = " ".join(filter(None, [t.output_parsing, t.notes])).lower()
    assert "redact" in blob, "gitleaks YAML must document secret redaction"
    templates = " ".join(i.template for i in t.invocations).lower()
    # No invocation should ask gitleaks to print raw secrets verbatim.
    assert "--no-redact" not in templates
    assert "-v " not in templates and not templates.endswith("-v")


# ── secondary tools (load guards mirroring the primary) ───────────────────────────

def test_sslscan_tool_loads():
    t = tool_registry.get_tool("sslscan")
    assert t is not None and t.binary == "sslscan"
    assert t.tier == 1 and t.stage == "fingerprint"
    assert _CATEGORY.get("sslscan") == "Vulnerability Analysis"


def test_sslyze_tool_loads():
    t = tool_registry.get_tool("sslyze")
    assert t is not None and t.binary == "sslyze"
    assert t.tier == 1 and t.stage == "fingerprint"
    assert _CATEGORY.get("sslyze") == "Vulnerability Analysis"
    assert "--json_out" in " ".join(i.template for i in t.invocations)


def test_joomscan_tool_loads():
    t = tool_registry.get_tool("joomscan")
    assert t is not None and t.binary == "joomscan"
    assert t.tier == 2 and t.stage == "cms_enum"
    assert _CATEGORY.get("joomscan") == "Web Application Analysis"


def test_cmseek_tool_loads():
    t = tool_registry.get_tool("cmseek")
    assert t is not None and t.binary == "cmseek"
    assert t.tier == 2 and t.stage == "cms_enum"
    assert _CATEGORY.get("cmseek") == "Web Application Analysis"


def test_cmseek_invoked_by_absolute_opt_venv_path():
    """CMSeeK is /opt-cloned (no apt/pip) — must run via the absolute venv python,
    like adwshound, or the executor's CWD-relative call fails."""
    templates = " ".join(i.template for i in tool_registry.get_tool("cmseek").invocations)
    assert "/opt/CMSeeK/.venv/bin/python" in templates
    assert "/opt/CMSeeK/cmseek.py" in templates
