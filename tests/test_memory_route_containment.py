"""Engagement-memory route path containment (audit L5).

_memory_path must resolve through src.common.engagement_data_dir so a non-slug /
traversal engagement id can never escape the data/engagements/ base directory.
"""
import pytest
from fastapi import HTTPException

from src.api.routes import memory as mem


def test_memory_path_slug_id_resolves_under_base():
    p = mem._memory_path("eng-123")
    base = mem.engagement_data_dir("eng-123")
    assert p == base / "memory.md"
    assert p.name == "memory.md"
    # The resolved file stays inside the engagements base.
    assert base in p.parents


@pytest.mark.parametrize("bad", ["../../etc/passwd", "..", ".", "", "a/b", "a\\b", "x/../../y"])
def test_memory_path_rejects_traversal_id(bad):
    with pytest.raises(HTTPException) as ei:
        mem._memory_path(bad)
    assert ei.value.status_code == 404      # unsafe id → clean 404, never an escaped path
