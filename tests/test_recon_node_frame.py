"""A stage runner's status event (type 'warning'/'info'/'error') must reach the browser as a
recon_node frame, keeping its own type as `kind`, so the Surus log never sees a stray frame type."""
from src.osint.active_funnel.model import Funnel, Stage
from src.recon import runners


async def test_runner_warning_keeps_the_recon_node_frame_type(monkeypatch):
    async def fake_stage_runner(stage, funnel, *, governor=None, only=None):
        yield {"type": "warning", "message": "httpx not found"}
        yield {"node": "a.example", "stage": stage.value, "passed": True}

    monkeypatch.setattr(runners._stages, "stage_runner", fake_stage_runner)
    monkeypatch.setattr(runners, "_schedule_reindex", lambda engagement_id: None)
    frames = []

    async def emit(payload):
        frames.append(payload)

    run_stage, _ = runners.build_recon_runners(emit)
    await run_stage(Stage.RESOLVE, Funnel("eng-1"))

    assert [f["type"] for f in frames] == ["recon_node", "recon_node"]
    assert frames[0]["kind"] == "warning" and frames[0]["message"] == "httpx not found"
    assert "kind" not in frames[1] and frames[1]["node"] == "a.example"
