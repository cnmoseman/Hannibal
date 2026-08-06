"""TestClient tests for the Doctor API route.

GET /api/doctor and /api/doctor/preflight are read-only; POST /api/doctor/run streams SSE.
The subprocess seam (`_run`) is monkeypatched to a fake so NO real git / uv / pytest / network
runs — the update cycle is fully hermetic.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes import doctor as doctor_route


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    # Keep diagnostics fully offline/fast: the embedder self-test becomes a SKIP row
    # instead of spawning a real fastembed child process.
    monkeypatch.setenv("HANNIBAL_DISABLE_INTEL_RAG", "1")


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(doctor_route.router)
    return TestClient(app)


def _frames(resp) -> list[dict]:
    return [json.loads(l[6:]) for l in resp.text.splitlines() if l.startswith("data: ")]


@pytest.mark.doctor_smoke
def test_get_doctor_returns_report_shape(client):
    r = client.get("/api/doctor")
    assert r.status_code == 200
    body = r.json()
    assert body["profile"] == "fast"
    assert "hannibal_version" in body and "generated_at" in body
    assert set(["ok", "warn", "fail", "skip", "total"]).issubset(body["summary"].keys())
    assert isinstance(body["results"], list)
    for row in body["results"]:
        assert {"id", "group", "label", "status"}.issubset(row.keys())
        assert row["status"] in ("ok", "warn", "fail", "skip")


def test_preflight_reports_git_status(client, monkeypatch):
    # Fake a clean git work tree via the _run seam.
    def fake_run(cmd, timeout):
        joined = " ".join(cmd)
        if "--is-inside-work-tree" in joined:
            return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
        if "--abbrev-ref" in joined:
            return SimpleNamespace(returncode=0, stdout="main\n", stderr="")
        if "--short" in joined:
            return SimpleNamespace(returncode=0, stdout="deadbee\n", stderr="")
        if "status" in joined:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(doctor_route, "_run", fake_run)

    r = client.get("/api/doctor/preflight")
    assert r.status_code == 200
    body = r.json()
    assert body["is_git"] is True
    assert body["branch"] == "main"
    assert body["head"] == "deadbee"
    assert body["dirty"] is False
    assert body["can_update"] is True


def test_preflight_dirty_disables_update(client, monkeypatch):
    def fake_run(cmd, timeout):
        joined = " ".join(cmd)
        if "--is-inside-work-tree" in joined:
            return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
        if "--abbrev-ref" in joined:
            return SimpleNamespace(returncode=0, stdout="main\n", stderr="")
        if "--short" in joined:
            return SimpleNamespace(returncode=0, stdout="abc1234\n", stderr="")
        if "status" in joined:
            return SimpleNamespace(returncode=0, stdout=" M src/x.py\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(doctor_route, "_run", fake_run)

    body = client.get("/api/doctor/preflight").json()
    assert body["dirty"] is True
    assert body["can_update"] is False
    assert body["dirty_files"] == [" M src/x.py"]
    assert "reason" in body


def test_post_run_streams_start_and_done(client, monkeypatch):
    # Every command succeeds; no real subprocess.
    def fake_run(cmd, timeout):
        joined = " ".join(cmd)
        if "--is-inside-work-tree" in joined:
            out = "true\n"
        elif "status" in joined:
            out = ""                       # clean tree
        elif "pull" in joined:
            out = "Updating a..b\n"         # changed -> restart_required
        elif "pytest" in joined:
            out = "5 passed\n"
        else:
            out = ""
        return SimpleNamespace(returncode=0, stdout=out, stderr="")
    monkeypatch.setattr(doctor_route, "_run", fake_run)
    # Stub the in-process diagnostics step to a clean report so `overall` reflects the
    # cycle mechanics, not whatever tools happen to be (un)installed on the test host.
    from src.doctor.model import DoctorReport
    monkeypatch.setattr(
        "src.doctor.update.run_diagnostics",
        lambda profile="fast": DoctorReport.build(hannibal_version="9.9.9", generated_at="now",
                                                  profile="fast", results=[]))

    with client.stream("POST", "/api/doctor/run", json={"skip_tests": False}) as resp:
        assert resp.headers["content-type"].startswith("text/event-stream")
        text = "".join(resp.iter_text())

    frames = [json.loads(l[6:]) for l in text.splitlines() if l.startswith("data: ")]
    assert frames[0]["type"] == "start"
    assert "steps" in frames[0]
    assert frames[-1]["type"] == "done"
    done = frames[-1]
    assert done["overall"] == "pass"
    assert done["restart_required"] is True
    assert done["report"]["profile"] == "fast"
    # A step frame for each planned step exists.
    step_ids = {f["id"] for f in frames if f["type"] == "step"}
    assert {"preflight_dirty_guard", "git_pull", "uv_sync", "diagnostics"}.issubset(step_ids)


def test_post_run_dirty_tree_aborts(client, monkeypatch):
    def fake_run(cmd, timeout):
        joined = " ".join(cmd)
        if "--is-inside-work-tree" in joined:
            return SimpleNamespace(returncode=0, stdout="true\n", stderr="")
        if "status" in joined:
            return SimpleNamespace(returncode=0, stdout=" M src/x.py\n", stderr="")
        if "pull" in joined:
            raise AssertionError("git pull must not run on a dirty tree")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(doctor_route, "_run", fake_run)

    with client.stream("POST", "/api/doctor/run") as resp:
        text = "".join(resp.iter_text())
    frames = [json.loads(l[6:]) for l in text.splitlines() if l.startswith("data: ")]
    assert frames[-1]["type"] == "done"
    assert frames[-1]["overall"] == "fail"
    guard = [f for f in frames if f.get("id") == "preflight_dirty_guard"]
    assert guard[-1]["status"] == "fail"
