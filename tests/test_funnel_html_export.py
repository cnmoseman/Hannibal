"""Self-contained interactive HTML export of the active-recon funnel: mirrors the live
Active table, is Hannibal-branded, uses the operator's theme accent, and embeds the
gowitness screenshots as base64 data-URIs so it works offline with no link back to the app."""
from __future__ import annotations

import pytest

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel import html_export as he


@pytest.fixture
def funnel(tmp_path, monkeypatch):
    monkeypatch.setattr(he, "SHOT_ROOT", tmp_path)
    shot_dir = tmp_path / "e1"
    shot_dir.mkdir()
    from PIL import Image
    Image.new("RGB", (24, 18), "blue").save(shot_dir / "a.png")

    f = Funnel("e1")
    f.seed(["a.example.com", "b.example.com", "c.example.com"], [])
    a = f.nodes["a.example.com"]
    a.selected = True
    a.advance_to(Stage.VISUAL)
    a.data.update({"ip": "1.2.3.4", "http_status": 200, "server": "nginx",
                   "technologies": ["nginx"],
                   "fingerprints": [{"product": "Jenkins", "role": "dev/ops infrastructure",
                                     "source": "favicon"}],
                   "score": 72, "net_org": "ACME-AS",
                   "hosting": "on-prem", "operator_type": "Login Portal", "screenshot": "a.png",
                   "score_breakdown": [{"points": 20, "desc": "login panel"},
                                       {"points": -5, "desc": "behind CDN"}],
                   "open_ports": [{"port": 443, "banner": "nginx"}],
                   "shodan": {"vulns": ["CVE-2021-1", "CVE-2000-9"], "tags": ["cloud"],
                              "cvss": {"CVE-2000-9": 5.5},   # keyed-Shodan score, no NVD grade
                              "cve_meta": {"CVE-2021-1": {"cvss": 9.8, "severity": "critical",
                                                          "category": "rce", "kev": True}}},
                   "security": {"missing": ["CSP"], "grade": "C"}})
    f.nodes["b.example.com"].data.update({"http_status": 200})
    f.nodes["c.example.com"].eliminate(Stage.RESOLVE, "no DNS resolution")
    return f


def test_self_contained_and_interactive(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    assert doc.startswith("<!doctype html>")
    assert "const DATA = [" in doc and "function apply()" in doc            # interactive
    assert "data:image/png;base64," in doc                                  # embedded screenshot
    assert "<img" in doc and "src=\"http" not in doc                        # no remote image refs


def test_mirrors_active_columns(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    for header in ("Host / IP", "Stage", "Status", "Owner",
                   "Title / Server / Tech", "Type", "Priority"):
        assert header in doc
    # the live table's data surfaces: owner org, hosting tag, site type, priority bar
    assert "ACME-AS" in doc and "on-prem" in doc and "Login Portal" in doc and "prbar" in doc


def test_product_fingerprint_surfaces(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # The recognized product rides in the row payload and its search string, styled as an fp chip.
    assert '"fingerprints": ["Jenkins"]' in doc
    assert ".fp span" in doc                                    # dedicated chip style present


def test_status_is_colour_coded_with_scheme(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # rows render client-side, so assert the JS carries the scheme chip + green/yellow/red logic
    assert 'class="scheme"' in doc and "HTTPS" in doc
    assert "s<300" in doc and "s<400" in doc                     # stColor() thresholds
    assert "var(--grn)" in doc and "var(--yel)" in doc and "var(--red)" in doc


def test_per_port_screenshots_are_embedded(funnel, tmp_path):
    # A host answering on several ports, each with its own screenshot, embeds ALL of them and
    # gives each a picture button (data-pi) so the lightbox opens the right one — not just the primary.
    from PIL import Image
    shot_dir = tmp_path / "e1"
    Image.new("RGB", (20, 15), "green").save(shot_dir / "p443.png")
    Image.new("RGB", (20, 15), "red").save(shot_dir / "p80.png")
    a = funnel.nodes["a.example.com"]
    a.data["ports"] = [
        {"port": 443, "scheme": "https", "http_status": 404, "screenshot": "p443.png"},
        {"port": 80, "scheme": "http", "http_status": 200, "screenshot": "p80.png"},
    ]
    doc = he.build_html(funnel, "e1", scope="all")
    # primary (a.png) + the two per-port shots = at least 3 embedded images (in the row payload)
    assert doc.count("data:image/png;base64,") >= 3
    # each web_ports entry carries a "shot" data-URI, and the row JS renders a per-port picture
    # button (data-pi) that the lightbox resolves to that port's shot.
    assert '"shot":' in doc and 'data-pi="' in doc
    assert 'x.r.web_ports[+pi].shot' in doc


def test_multiple_web_ports_surface(funnel):
    # A host answering on more than one web port shows ALL responding ports (e.g. 404 on :443 but
    # 200 on :80), not just the primary — in the row payload, the status cell, and the expand.
    n = next(iter(funnel.nodes.values()))
    n.data["ports"] = [
        {"port": 443, "scheme": "https", "http_status": 404, "title": "Not Found"},
        {"port": 80, "scheme": "http", "http_status": 200, "title": "It works"},
    ]
    doc = he.build_html(funnel, "e1", scope="all")
    assert '"web_ports"' in doc                                   # per-port list embedded
    assert '"port": 80' in doc and '"status": 200' in doc         # the extra port + its code
    assert "function statusCell(r)" in doc                        # multi-port status renderer present
    assert "Responding ports:" in doc                             # expand-detail breakdown


def test_cves_link_to_nvd(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    assert "https://nvd.nist.gov/vuln/detail/" in doc and "cveChips(r.cves, r.cve_meta)" in doc


def test_priority_and_stage_have_tooltips_and_backgrounds(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # header tooltips are now short and point to the Codex (which holds the full key)
    assert 'data-k="score" title="Priority' in doc and "open the Codex" in doc
    assert 'data-k="stage" title="Stage in the recon funnel' in doc
    # the row expander still carries a plain-language background for both, plus a Funnel-stage section
    assert "Explainable EASM score" in doc
    assert "cat('Funnel stage'" in doc and "Furthest stage this host passed" in doc


def test_codex_legend_is_present_and_wired(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # a Codex button by the filter box, the modal it opens, and the open handler
    assert 'id="codexbtn"' in doc and 'id="codex"' in doc and ">Codex</button>" in doc
    assert "codexbtn').onclick" in doc and "Escape" in doc          # opens + Esc-to-close
    # comprehensive content: intro, the Priority model, the Stage pipeline, and colour keys
    assert "How to read this report" in doc
    assert "how the 0" in doc and "the funnel pipeline" in doc
    assert "CVE severity, by CVSS" in doc and "Known-Exploited" in doc
    assert "not graded" in doc                      # the ungraded state is documented


def test_cves_are_colour_coded_by_severity(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # the JS colours each chip by CVSS band, flags KEV, and labels the exploit category
    assert ".cvechip.sev-critical" in doc and ".cvechip.sev-medium" in doc
    assert 'class="kev"' in doc and "sevBucket" in doc and "CAT_LABEL" in doc
    # chips are ordered worst-first (highest CVSS leads) before rendering
    assert "arr.slice().sort" in doc and "ordered.map(chip)" in doc
    import json, re
    payload = re.search(r"const DATA = (\[.*?\]);", doc, re.S).group(1)
    rows = json.loads(payload)
    a = next(r for r in rows if r["host"] == "a.example.com")
    # NVD-graded CVE keeps its full metadata; the Shodan-only CVE still carries its CVSS
    assert a["cve_meta"]["CVE-2021-1"] == {"cvss": 9.8, "severity": "critical",
                                           "category": "rce", "kev": True, "epss": None,
                                           "exploited": False, "trending": False,
                                           "exploited_by": []}
    assert a["cve_meta"]["CVE-2000-9"]["cvss"] == 5.5


def test_hannibal_branding_present(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    assert "ĦΔΠΠΙΒΔŁ" in doc                       # wordmark
    assert "crest" in doc                            # crest logo class (embedded asset)
    # crest is tinted via a CSS mask so it renders in the accent, not its own colour
    assert "--m:url(data:image/png;base64," in doc


def test_score_breakdown_and_full_data_embedded(funnel):
    doc = he.build_html(funnel, "e1", scope="all")
    # the breakdown is a list of {points, desc}; it must render as text, not "[object Object]"
    assert "[object Object]" not in doc
    import json, re
    payload = re.search(r"const DATA = (\[.*?\]);", doc, re.S).group(1)
    rows = json.loads(payload)
    a = next(r for r in rows if r["host"] == "a.example.com")
    assert a["score_breakdown"] == [{"points": 20, "desc": "login panel"},
                                    {"points": -5, "desc": "behind CDN"}]
    # every category of data the funnel gathered is carried through
    assert a["open_ports"] == ["443 nginx"]
    assert a["cves"] == ["CVE-2021-1", "CVE-2000-9"] and a["tags"] == ["cloud"]
    assert a["security"]["missing"] == ["CSP"] and a["security"]["grade"] == "C"


def test_accent_is_applied_and_sanitized(funnel):
    assert "--acc:#12ab34" in he.build_html(funnel, "e1", scope="all", accent="#12ab34")
    # a non-hex value (injection attempt) is rejected to the bronze default
    doc = he.build_html(funnel, "e1", scope="all", accent="red; } body{display:none}")
    assert "--acc:#c8862b" in doc                 # fell back to default
    assert "body{display:none}" not in doc        # the injected CSS never lands


def test_selected_scope_excludes_others(funnel):
    doc = he.build_html(funnel, "e1", scope="selected")
    assert "a.example.com" in doc
    assert "b.example.com" not in doc and "c.example.com" not in doc


def test_shots_only_keeps_only_hosts_with_a_screenshot(funnel):
    doc = he.build_html(funnel, "e1", scope="all", shots_only=True)
    assert "a.example.com" in doc and "b.example.com" not in doc


def test_script_close_tag_is_neutralized_in_payload(funnel):
    funnel.nodes["b.example.com"].data.update({"title": "</script><b>x"})
    doc = he.build_html(funnel, "e1", scope="all")
    assert doc.count("</script>") == 1               # only the real closing tag survives


def test_cve_signals_reach_the_export_and_chip_hover():
    """EPSS, exploited, trending and the CIRCL catalogue names ride along to the chip tooltip."""
    import json, re
    f = Funnel("e1")
    f.seed(["s.example.com"], [])
    n = f.nodes["s.example.com"]
    for st in (Stage.RESOLVE, Stage.LIVENESS):
        n.advance_to(st)
    n.data.update({"scheme": "https", "shodan": {"vulns": ["CVE-2014-0160"], "cve_meta": {
        "CVE-2014-0160": {"cvss": 7.5, "severity": "high", "kev": True, "epss": 0.94,
                          "exploited": True, "trending": True,
                          "exploited_by": ["cisa-kev", "previdian"]}}}})
    doc = he.build_html(f, "e1", scope="all")
    rows = json.loads(re.search(r"const DATA = (\[.*?\]);", doc, re.S).group(1))
    m = rows[0]["cve_meta"]["CVE-2014-0160"]
    assert m["epss"] == 0.94 and m["exploited"] is True and m["trending"] is True
    assert m["exploited_by"] == ["cisa-kev", "previdian"]
    assert "'listed by '+m.exploited_by.join(', ')" in doc and "'EPSS '+" in doc
