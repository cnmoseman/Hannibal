"""garak + promptfoo — offensive AI/LLM-testing tools wired as first-class active
tools. These guards lock in: they load/categorise correctly, they are treated as
ACTIVE (they contact a live target endpoint, not passive OSINT), and they are NOT
pulled into an autopilot stage (manual only, since they need an LLM target)."""
from src.api.routes.tools import _CATEGORY, _PASSIVE_TOOLS
from src.tools import registry as tool_registry


def setup_module():
    tool_registry.load_all("./tools")


def test_garak_loads():
    t = tool_registry.get_tool("garak")
    assert t is not None
    assert t.binary == "garak"
    assert t.invocations, "garak should define invocations"


def test_promptfoo_loads():
    t = tool_registry.get_tool("promptfoo")
    assert t is not None
    assert t.binary == "promptfoo"
    assert any("redteam" in i.template for i in t.invocations)


def test_both_categorised_ai_llm_testing():
    assert _CATEGORY.get("garak") == "AI / LLM Testing"
    assert _CATEGORY.get("promptfoo") == "AI / LLM Testing"


def test_both_are_active_not_passive():
    # They send adversarial traffic to a live target — must never be classed passive.
    assert "garak" not in _PASSIVE_TOOLS
    assert "promptfoo" not in _PASSIVE_TOOLS


def test_not_wired_into_autopilot_stage():
    # Specialised active tools that need an LLM endpoint — must be manual-only, i.e.
    # carry no autopilot `stage`, so the web-app autopilot never fires them blindly.
    for name in ("garak", "promptfoo"):
        t = tool_registry.get_tool(name)
        assert getattr(t, "stage", None) in (None, ""), f"{name} must not join an autopilot stage"
