"""Exec-report scribe: patch-merge + reply/patch split (the streaming turn's core logic)."""
from src.api.routes.osint import _merge_override_patch, _split_reply_patch


# ── patch merge ──────────────────────────────────────────────────────────────
def test_scalar_patch_replaces():
    assert _merge_override_patch({"title": "Old"}, {"title": "New"}) == {"title": "New"}


def test_dict_field_merges_one_level_without_dropping_siblings():
    cur = {"finding_edits": {"a": {"sev": "high"}, "b": {"sev": "low"}}}
    out = _merge_override_patch(cur, {"finding_edits": {"b": {"sev": "critical"}}})
    assert out["finding_edits"]["a"] == {"sev": "high"}          # untouched sibling preserved
    assert out["finding_edits"]["b"] == {"sev": "critical"}      # patched entry updated


def test_null_removes_a_top_level_key():
    assert _merge_override_patch({"title": "X", "summary": "Y"}, {"title": None}) == {"summary": "Y"}


def test_null_removes_a_sub_key_and_prunes_empty_parent():
    cur = {"column_labels": {"H|S": "Asset|State"}}
    out = _merge_override_patch(cur, {"column_labels": {"H|S": None}})
    assert "column_labels" not in out                            # last sub-key gone → parent dropped


def test_reply_and_need_keys_are_not_merged_as_overrides():
    out = _merge_override_patch({}, {"reply": "hi", "need": False, "title": "T"})
    assert out == {"title": "T"}


def test_merge_does_not_mutate_the_input():
    cur = {"finding_edits": {"a": {"sev": "high"}}}
    _merge_override_patch(cur, {"finding_edits": {"a": {"sev": "low"}}})
    assert cur["finding_edits"]["a"]["sev"] == "high"            # original untouched


# ── reply / patch split ──────────────────────────────────────────────────────
def test_split_sentinel_form():
    full = 'Renamed the column.\n===PATCH===\n{"column_labels": {"H|S": "A|B"}}'
    reply, patch = _split_reply_patch(full)
    assert reply == "Renamed the column."
    assert patch == {"column_labels": {"H|S": "A|B"}}


def test_split_falls_back_to_whole_json_with_reply_field():
    # a model that ignored the format and returned the old whole-object JSON
    reply, patch = _split_reply_patch('{"reply": "Done.", "title": "T"}')
    assert reply == "Done." and patch["title"] == "T"


def test_split_plain_text_only_returns_no_patch():
    reply, patch = _split_reply_patch("I need more detail — which section?")
    assert patch is None and "which section" in reply
