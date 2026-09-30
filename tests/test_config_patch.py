"""src.config.patch_config_file — the shared durable/atomic/locked config-write helper that both
the settings and team-server routes go through."""
import os

import pytest
import yaml

from src.config import patch_config_file


def _seed(tmp_path, text: str):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(text, encoding="utf-8")
    return cfg


def test_applies_mutation_and_roundtrips(tmp_path):
    cfg = _seed(tmp_path, "llm:\n  model: old\n")

    def mut(raw):
        raw.setdefault("llm", {})["model"] = "new"

    out = patch_config_file(mut, path=cfg)
    assert out["llm"]["model"] == "new"                          # returned mapping
    assert yaml.safe_load(cfg.read_text())["llm"]["model"] == "new"   # persisted


def test_missing_file_raises_filenotfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        patch_config_file(lambda raw: None, path=tmp_path / "nope.yaml")


def test_non_mapping_config_raises_valueerror(tmp_path):
    cfg = _seed(tmp_path, "- just\n- a\n- list\n")   # top-level sequence, not a mapping
    with pytest.raises(ValueError):
        patch_config_file(lambda raw: None, path=cfg)


def test_mutation_failure_keeps_original_and_leaves_no_temp(tmp_path):
    cfg = _seed(tmp_path, "a: 1\n")

    def boom(raw):
        raise RuntimeError("mutation failed")

    with pytest.raises(RuntimeError):
        patch_config_file(boom, path=cfg)
    assert cfg.read_text() == "a: 1\n"                            # original untouched
    assert not list(tmp_path.glob(".config-*.yaml.tmp"))         # no orphaned temp


def test_dump_failure_cleans_up_temp_and_keeps_original(tmp_path):
    # A non-serializable value makes yaml.safe_dump raise AFTER the temp is created, exercising
    # the cleanup path (unlink the partial temp, leave config.yaml intact).
    cfg = _seed(tmp_path, "a: 1\n")

    def bad(raw):
        raw["x"] = object()

    with pytest.raises(yaml.YAMLError):     # object() is not YAML-serializable
        patch_config_file(bad, path=cfg)
    assert cfg.read_text() == "a: 1\n"
    assert not list(tmp_path.glob(".config-*.yaml.tmp"))


def test_preserves_file_permissions(tmp_path):
    cfg = _seed(tmp_path, "a: 1\n")
    os.chmod(cfg, 0o640)
    patch_config_file(lambda raw: raw.update({"a": 2}), path=cfg)
    assert (os.stat(cfg).st_mode & 0o777) == 0o640               # not mkstemp's 0600
