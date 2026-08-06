"""TestClient tests for GET /api/tools/health — the Tools-tab availability badges.

Reuses the Doctor's tool-presence probe; hermetic because the seeded tools are all
SKIP-classified (reference-only / windows), so no real binary resolution is needed.
"""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes import tools as tools_route
from src.tools import registry as reg
from src.tools.schema import ToolDefinition


def _tool(name, binary=None, platform="linux", runnable=True, gui=False):
    return ToolDefinition(name=name, purpose="t", binary=binary or name,
                          platform=platform, runnable=runnable, gui=gui)


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(tools_route.router)
    return TestClient(app)


@pytest.fixture(autouse=True)
def seeded_registry():
    reg._registry.clear()
    reg._errors.clear()
    for t in [_tool("mimikatz", runnable=False), _tool("rubeus", "Rubeus.exe", platform="windows")]:
        reg._registry[t.name] = t
    reg._errors["broken.yaml"] = "bad yaml"   # file-level error must NOT appear per-tool
    yield
    reg._registry.clear()
    reg._errors.clear()


def test_tools_health_returns_per_tool_status(client):
    r = client.get("/api/tools/health")
    assert r.status_code == 200
    body = r.json()
    by_name = {e["name"]: e for e in body}
    # Reference-only + windows tools are SKIP (not expected on this Linux host).
    assert by_name["mimikatz"]["status"] == "skip"
    assert by_name["rubeus"]["status"] == "skip"
    # The malformed-YAML registry error is a file-level row, not a per-tool badge.
    assert not any("broken.yaml" in e["name"] for e in body)
    for e in body:
        assert e["status"] in ("ok", "warn", "fail", "skip")
        assert {"name", "status", "detail"}.issubset(e.keys())
