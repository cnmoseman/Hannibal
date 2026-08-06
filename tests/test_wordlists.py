"""Wordlist selection must be ACCURATE: every path handed to a scanner (or cited in the
LLM context) has to exist on disk, or the ffuf/feroxbuster/dirb/gobuster run fails on a
missing -w. These tests lock that invariant for both the seclists-present and the
seclists-absent (dirb fallback) worlds, so a future _TECH_MAP / path edit can't regress it.
"""
import os
import re

from src.osint import wordlists as wl


def test_available_wordlists_paths_all_exist():
    """available_wordlists() is the ground truth — it must never surface a missing file."""
    a = wl.available_wordlists()
    for _label, path in a["general"]:
        assert os.path.isfile(path), f"general wordlist missing: {path}"
    for tech, path in a["tech"].items():
        assert os.path.isfile(path), f"tech wordlist for {tech} missing: {path}"
    if a["fallback"] is not None:
        assert os.path.isfile(a["fallback"]), f"fallback missing: {a['fallback']}"


def test_summary_cites_only_existing_paths():
    """Every absolute path the LLM-grounding summary names must exist on disk."""
    summary = wl.wordlist_summary()
    for path in re.findall(r"/usr/share/\S+?\.txt", summary):
        assert os.path.isfile(path), f"summary cites missing path: {path}"


def test_select_wordlist_returns_existing_or_none():
    """The scanner selector must return a real file or None — never a guessed path."""
    for techs in (None, [], ["WordPress 6.1"], ["nginx"], ["totally-unknown-stack"]):
        got = wl.select_wordlist(techs)
        assert got is None or os.path.isfile(got), f"select_wordlist({techs}) -> {got}"


def test_tech_map_first_hit_wins_and_exists_when_resolvable():
    """For each tech that resolves at all, find_wordlist_for_tech returns an existing file."""
    for tech in wl._TECH_MAP:
        got = wl.find_wordlist_for_tech(tech)
        assert got is None or os.path.isfile(got), f"{tech} -> {got}"


def test_bundled_tech_wordlists_present_and_resolve():
    """Hannibal ships Grafana/GitLab (Kali's seclists package trims them). They must exist
    on disk AND be what find_wordlist_for_tech returns when seclists lacks that tech."""
    for keyword, fname in wl._BUNDLED_TECH.items():
        bundled = wl._BUNDLED_DIR / fname
        assert bundled.is_file(), f"bundled {fname} missing at {bundled}"
        # A phrase mentioning the tech resolves to a real file (bundled or seclists).
        got = wl.find_wordlist_for_tech(f"{keyword} login page")
        assert got and os.path.isfile(got), f"{keyword} -> {got}"


def test_bundled_used_when_seclists_absent(monkeypatch):
    """With seclists gone, a bundled tech (grafana) still resolves to the shipped copy."""
    monkeypatch.setattr(wl, "web_content_dir", lambda: None)
    got = wl.find_wordlist_for_tech("grafana")
    assert got == str(wl._BUNDLED_DIR / "Grafana.txt")


def test_grounding_when_seclists_absent(monkeypatch):
    """With seclists gone but a dirb list present, the summary names that exact real path
    and explicitly steers the model off any seclists path."""
    monkeypatch.setattr(wl, "web_content_dir", lambda: None)
    monkeypatch.setattr(wl, "_dirb_fallback", lambda: "/usr/share/dirb/wordlists/common.txt")
    summary = wl.wordlist_summary()
    assert "/usr/share/dirb/wordlists/common.txt" in summary
    assert "NOT installed" in summary
    # No seclists path is offered as usable — the only mention steers the model AWAY from it.
    assert "/usr/share/seclists/Discovery" not in summary


def test_grounding_when_nothing_installed(monkeypatch):
    """No seclists and no dirb: the model is told not to emit a -w flag at all."""
    monkeypatch.setattr(wl, "web_content_dir", lambda: None)
    monkeypatch.setattr(wl, "_dirb_fallback", lambda: None)
    summary = wl.wordlist_summary()
    assert "-w" in summary and "install" in summary.lower()
