"""uncover — internet-scan aggregator wired as a query-only (inbound) recon tool
for the PDCP Tier-2 integration. These guards lock in the two things that matter:
it loads/categorises correctly, it works keyless, and — critically — it carries NO
upload/dashboard/egress flags, so no engagement data can leave for a third party."""
from src.api.routes.tools import _CATEGORY
from src.tools import registry as tool_registry


def setup_module():
    tool_registry.load_all("./tools")


def test_uncover_tool_loads():
    t = tool_registry.get_tool("uncover")
    assert t is not None
    assert t.binary == "uncover"
    assert t.invocations, "uncover should define invocations"


def test_uncover_categorised_information_gathering():
    assert _CATEGORY.get("uncover") == "Information Gathering"


def test_uncover_has_keyless_default():
    """Keyless shodan-internetdb engine must be present so it degrades gracefully
    (works before any provider keys are configured)."""
    t = tool_registry.get_tool("uncover")
    templates = " ".join(i.template for i in t.invocations)
    assert "shodan-internetdb" in templates


def test_uncover_is_query_only_no_egress():
    """No engagement data may leave: the command templates must carry no
    upload/dashboard flags (checked on the flags themselves, not the prose)."""
    t = tool_registry.get_tool("uncover")
    templates = " ".join(i.template for i in t.invocations).lower()
    for bad in ("-dashboard", "-cloud-upload", "-cup", "-pdu", "-pd "):
        assert bad not in templates, f"uncover must not contain egress flag {bad!r}"
