"""OSINT source picker — two sections + keyless-source selection.

Guards (1) the two-section picker split: "theharvester" (every -b source, keyed or
keyless) vs "other" (app-native scan checks like abuseipdb that are NOT theHarvester
sources); (2) the dead `hudsonrock` source is gone; (3) slow keyless sources stay
selectable but off by default so the default run lands under the wall-clock cap.
"""
from src.osint import api_services as api

# Keyless sources deliberately excluded from the default scan (measured too slow).
# hudsonrock USED to be here but its free API is dead — it's now removed entirely.
_SLOW = {"waybackarchive", "commoncrawl"}


def test_hudsonrock_removed_entirely():
    ids = {s["id"] for s in api.KEYLESS_SOURCES}
    assert "hudsonrock" not in ids                       # gone from the keyless list
    assert "hudsonrock" not in api.VALID_SOURCE_IDS       # and from the valid -b set
    assert "hudsonrock" not in {p["id"] for p in api.theharvester_picker({})}


def test_slow_sources_flagged_non_default():
    flagged = {s["id"] for s in api.KEYLESS_SOURCES if not s.get("default", True)}
    assert flagged == _SLOW


def test_default_selection_excludes_slow_sources():
    sel = set(api.default_selected_sources({}))
    assert sel.isdisjoint(_SLOW), f"slow sources leaked into default: {sel & _SLOW}"


def test_default_selection_keeps_fast_keyless_sources():
    sel = set(api.default_selected_sources({}))
    fast = {s["id"] for s in api.KEYLESS_SOURCES if s.get("default", True)}
    assert fast <= sel


def test_slow_sources_remain_valid_source_ids():
    assert _SLOW <= api.VALID_SOURCE_IDS


# ── Two-section picker ───────────────────────────────────────────────────────
def test_every_picker_item_has_a_known_section():
    for p in api.theharvester_picker({}):
        assert p.get("section") in ("theharvester", "other"), p


def test_theharvester_section_holds_the_b_sources():
    picker = {p["id"]: p for p in api.theharvester_picker({})}
    # keyless -b source
    assert picker["crtsh"]["section"] == "theharvester"
    # keyed -b source (shodan runs via theHarvester -b)
    assert picker["shodan"]["section"] == "theharvester"


def test_other_section_holds_app_native_scan_checks():
    picker = {p["id"]: p for p in api.theharvester_picker({})}
    assert picker["abuseipdb"]["section"] == "other"      # app-native scan check
    assert picker["numverify"]["section"] == "other"
    # serpapi is the AI-Recon/Dorks engine, NOT a standalone scan source → excluded
    assert "serpapi" not in picker
    # the app-native certspotter must not duplicate the keyless theHarvester one
    assert picker["certspotter"]["section"] == "theharvester"


def test_configured_other_source_is_default_selected():
    # An "Other" check joins the default selection once its key is configured, so it
    # runs by default (and unchecking it in the picker is what turns it off).
    sel = set(api.default_selected_sources({"abuseipdb_api_key": "x"}))
    assert "abuseipdb" in sel
    # unconfigured → not auto-selected
    assert "abuseipdb" not in set(api.default_selected_sources({}))
