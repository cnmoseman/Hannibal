"""Command output files are contained in a per-engagement output folder, so Hannibal and the
operator always know where a `-o ...` file lands (instead of the install root)."""
from pathlib import Path

from src.safeguards.executor import engagement_output_dir


def test_output_dir_is_per_engagement_and_created(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    d = engagement_output_dir("demo-cannae-barca")
    assert Path(d) == (tmp_path / "data" / "engagements" / "demo-cannae-barca" / "output").resolve()
    assert Path(d).is_dir()          # created on demand


def test_output_dir_sanitizes_traversal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # a malicious id must not escape the engagements tree
    for bad in ("..", ".", "../../etc", "a/../../b"):
        d = Path(engagement_output_dir(bad)).resolve()
        assert (tmp_path / "data" / "engagements") in d.parents
        assert d.name == "output"


def test_output_dir_empty_id_uses_scratch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert Path(engagement_output_dir("")).parent.name == "_scratch"
