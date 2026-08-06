"""Finding writeup library — lookup precedence + non-mutating enrich."""
from __future__ import annotations

from src import findings_writeups


def test_exact_cve_match():
    r = findings_writeups.lookup({"cve_ids": ["CVE-2021-44228"]})
    assert r["source"] == "cve"
    assert r["remediation"] and "Log4j" in r["remediation"]


def test_cve_match_is_case_insensitive():
    r = findings_writeups.lookup({"cve_ids": ["cve-2021-44228"]})
    assert r["source"] == "cve"


def test_cve_ids_accepts_json_string():
    r = findings_writeups.lookup({"cve_ids": '["CVE-2021-44228"]'})
    assert r["source"] == "cve"


def test_template_match():
    r = findings_writeups.lookup({"unique_id_from_tool": "git-config"})
    assert r["source"] == "template"
    assert r["remediation"]


def test_category_fallback():
    r = findings_writeups.lookup({"category": "vulnerability"})
    assert r["source"] == "category"
    assert r["remediation"]


def test_finding_type_used_when_no_category():
    r = findings_writeups.lookup({"finding_type": "credential"})
    assert r["source"] == "category"


def test_precedence_cve_beats_template_beats_category():
    # All three tiers could match; CVE must win.
    both = findings_writeups.lookup(
        {"cve_ids": ["CVE-2021-44228"], "unique_id_from_tool": "git-config",
         "category": "vulnerability"})
    assert both["source"] == "cve"
    # Template beats category when there's no CVE.
    tmpl = findings_writeups.lookup(
        {"unique_id_from_tool": "git-config", "category": "vulnerability"})
    assert tmpl["source"] == "template"


def test_no_match_returns_all_none():
    r = findings_writeups.lookup({"category": "does-not-exist"})
    assert r == {"remediation": None, "description": None, "source": None}


def test_enrich_fills_only_empty_fields():
    f = {"category": "vulnerability", "remediation": "", "description": None}
    out = findings_writeups.enrich(f)
    assert out["remediation"]                      # filled from library
    assert out["remediation_source"] == "library"
    # A category entry with no description leaves description untagged/unset.
    assert "description_source" not in out or out.get("description") is None


def test_enrich_never_overwrites_the_findings_own_text():
    f = {"category": "vulnerability", "remediation": "Rotate the keys yourself.",
         "description": "My own words."}
    out = findings_writeups.enrich(f)
    assert out["remediation"] == "Rotate the keys yourself."
    assert out["description"] == "My own words."
    assert "remediation_source" not in out       # own text → no library provenance tag
    assert "description_source" not in out


def test_enrich_is_pure_does_not_mutate_input():
    f = {"category": "vulnerability", "remediation": ""}
    findings_writeups.enrich(f)
    assert f["remediation"] == ""                 # original untouched
    assert "remediation_source" not in f


def test_enrich_tags_description_source_when_filled():
    # A CVE entry carries a description → enrich fills + tags it.
    f = {"cve_ids": ["CVE-2021-44228"], "remediation": "", "description": ""}
    out = findings_writeups.enrich(f)
    assert out["description_source"] == "library"
    assert out["remediation_source"] == "library"
