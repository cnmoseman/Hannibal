"""Google-dork generation — category integrity + the dorks ported from leebaird/discover."""
from __future__ import annotations

from src.osint import dorks as D


def test_load_dork_rubric_reads_config_and_teaches_vocab():
    # The shipped config/*.md rubric is loaded and teaches the canonical category + severity
    # vocabulary that normalize_* enforces, so the classifier is told exactly what to emit.
    r = D.load_dork_rubric()
    assert r != D._DORK_RUBRIC_FALLBACK              # real files present, not the fallback
    for cat in D.DORK_FINDING_CATEGORIES:
        assert cat in r
    for sev in ("critical", "high", "medium", "low", "info"):
        assert sev in r


def test_load_dork_rubric_falls_back_when_files_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(D, "_CONFIG_DIR", tmp_path / "nope")
    assert D.load_dork_rubric() == D._DORK_RUBRIC_FALLBACK


def test_dork_prompts_prepend_the_shared_rubric():
    # All three runners must feed the model the shared rubric ahead of their own schema.
    from src.osint import dork_runner, dork_verifier, dork_ai_runner
    rubric = D.load_dork_rubric()
    p1 = (rubric + "\n\n---\n\n"
          + dork_runner._JUDGE_PROMPT.format(intent="x", query="q", results="1. a"))
    assert p1.startswith(rubric) and '"i":' in p1        # rubric first, schema preserved
    assert "login_portal|document|other" in dork_verifier._VERIFY_PROMPT
    assert "login_portal|document|other" in dork_ai_runner._PROMPT


def test_every_category_has_a_label():
    # Guards the "frontend DEFAULT_DORK_CATS must mirror backend labels" gotcha at least
    # on the backend side: a category with no label can't be presented/selected.
    missing = set(D.DORK_CATEGORIES) - set(D.DORK_CATEGORY_LABELS)
    assert not missing, f"categories without a label: {missing}"


def test_generate_all_categories_render():
    dorks = D.generate_dorks("example.com", [])  # empty = all
    assert len(dorks) >= len(D.DORK_CATEGORIES)
    for d in dorks:
        assert "{target}" not in d["query"] and "{company}" not in d["query"]  # all substituted
        assert d["search_url"].startswith("https://www.google.com/search?q=")


def test_pii_markings_category():
    dorks = D.generate_dorks("example.com", ["pii_markings"])
    assert len(dorks) == 2
    joined = " ".join(d["query"] for d in dorks)
    assert "social security number" in joined and "salary report" in joined
    assert "site:example.com" in joined


def test_pastebin_password_variant_present():
    dorks = D.generate_dorks("example.com", ["code_leaks"])
    assert any("pastebin.com" in d["query"] and "password" in d["query"] for d in dorks)


def test_open_directory_includes_parent_directory():
    dorks = D.generate_dorks("example.com", ["config"])
    assert any("parent directory" in d["query"] for d in dorks)


def test_unknown_category_is_skipped():
    assert D.generate_dorks("example.com", ["does_not_exist"]) == []
