"""Tests for the tool registry loader and schema validation."""
import tempfile
import textwrap
from pathlib import Path

import pytest
import yaml

from src.tools import registry as reg
from src.tools.schema import ToolDefinition


VALID_TOOL_YAML = textwrap.dedent("""
name: testtool
purpose: A test tool for unit tests
binary: testtool
invocations:
  - description: Basic run
    template: "testtool {target}"
    example: "testtool 192.168.1.1"
attack_technique_ids:
  - T1046
notes: Test only
""")

MISSING_NAME_YAML = textwrap.dedent("""
purpose: A tool without a name
binary: something
""")

MISSING_PURPOSE_YAML = textwrap.dedent("""
name: noname
binary: something
""")

EMPTY_YAML = ""

INVALID_YAML = "name: [unclosed"


@pytest.fixture(autouse=True)
def clear_registry():
    """Reset registry state between tests."""
    reg._registry.clear()
    reg._errors.clear()
    yield
    reg._registry.clear()
    reg._errors.clear()


class TestToolDefinitionSchema:
    def test_valid_definition_parses(self):
        raw = yaml.safe_load(VALID_TOOL_YAML)
        tool = ToolDefinition.model_validate(raw)
        assert tool.name == "testtool"
        assert tool.purpose == "A test tool for unit tests"
        assert tool.binary == "testtool"
        assert len(tool.invocations) == 1
        assert tool.attack_technique_ids == ["T1046"]

    def test_missing_name_raises(self):
        from pydantic import ValidationError
        raw = yaml.safe_load(MISSING_NAME_YAML)
        with pytest.raises(ValidationError):
            ToolDefinition.model_validate(raw)

    def test_missing_purpose_raises(self):
        from pydantic import ValidationError
        raw = yaml.safe_load(MISSING_PURPOSE_YAML)
        with pytest.raises(ValidationError):
            ToolDefinition.model_validate(raw)

    def test_string_attack_id_coerced_to_list(self):
        raw = yaml.safe_load(VALID_TOOL_YAML)
        raw["attack_technique_ids"] = "T1046"
        tool = ToolDefinition.model_validate(raw)
        assert tool.attack_technique_ids == ["T1046"]

    def test_name_with_spaces_raises(self):
        from pydantic import ValidationError
        raw = yaml.safe_load(VALID_TOOL_YAML)
        raw["name"] = "test tool"
        with pytest.raises(ValidationError):
            ToolDefinition.model_validate(raw)

    def test_empty_invocations_allowed(self):
        raw = yaml.safe_load(VALID_TOOL_YAML)
        raw["invocations"] = []
        tool = ToolDefinition.model_validate(raw)
        assert tool.invocations == []


class TestRegistryLoader:
    def test_load_valid_tool(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "testtool.yaml"
            p.write_text(VALID_TOOL_YAML)
            reg.load_all(d)
        assert "testtool" in [t.name for t in reg.list_tools()]

    def test_invalid_yaml_recorded_as_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.yaml"
            p.write_text(INVALID_YAML)
            reg.load_all(d)
        assert "bad.yaml" in reg.get_errors()

    def test_missing_required_fields_recorded_as_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "noname.yaml"
            p.write_text(MISSING_NAME_YAML)
            reg.load_all(d)
        assert "noname.yaml" in reg.get_errors()
        assert "testtool" not in [t.name for t in reg.list_tools()]

    def test_empty_file_recorded_as_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "empty.yaml"
            p.write_text(EMPTY_YAML)
            reg.load_all(d)
        assert "empty.yaml" in reg.get_errors()

    def test_get_tool_by_name(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "testtool.yaml"
            p.write_text(VALID_TOOL_YAML)
            reg.load_all(d)
        tool = reg.get_tool("testtool")
        assert tool is not None
        assert tool.binary == "testtool"

    def test_get_missing_tool_returns_none(self):
        assert reg.get_tool("nonexistent") is None

    def test_list_tools_returns_all_valid(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.yaml").write_text(VALID_TOOL_YAML)
            second = VALID_TOOL_YAML.replace("name: testtool", "name: testtool2")
            (Path(d) / "b.yaml").write_text(second)
            (Path(d) / "bad.yaml").write_text(MISSING_NAME_YAML)
            reg.load_all(d)
        names = [t.name for t in reg.list_tools()]
        assert "testtool" in names
        assert "testtool2" in names

    def test_error_does_not_crash_other_loads(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "good.yaml").write_text(VALID_TOOL_YAML)
            (Path(d) / "bad.yaml").write_text(INVALID_YAML)
            reg.load_all(d)
        assert "testtool" in [t.name for t in reg.list_tools()]
        assert "bad.yaml" in reg.get_errors()

    def test_nonexistent_dir_does_not_raise(self):
        reg.load_all("/nonexistent/path/to/tools")
        assert reg.list_tools() == []

    def test_registry_summary(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "testtool.yaml").write_text(VALID_TOOL_YAML)
            (Path(d) / "bad.yaml").write_text(INVALID_YAML)
            reg.load_all(d)
        summary = reg.get_registry_summary()
        assert "testtool" in summary["loaded"]
        assert "bad.yaml" in summary["errors"]

    def test_load_all_kali_tools(self):
        """Verify all 11 bundled Kali tool definitions load cleanly."""
        reg.load_all("tools")
        loaded = [t.name for t in reg.list_tools()]
        expected = ["nmap", "gobuster", "ffuf", "nikto", "sqlmap",
                    "hydra", "netcat", "masscan", "enum4linux", "dnsenum", "whatweb"]
        errors = reg.get_errors()
        assert errors == {}, f"Tool definition errors: {errors}"
        for name in expected:
            assert name in loaded, f"Missing tool: {name}"
