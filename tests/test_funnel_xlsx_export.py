"""Excel export of the active-recon funnel: scope filters pick the right hosts, and a
host's gowitness screenshot is embedded IN the workbook (so the file is self-contained
and emailable), not merely referenced."""
from __future__ import annotations

import io
import zipfile

import pytest
from openpyxl import load_workbook

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel import xlsx_export as xe


@pytest.fixture
def funnel(tmp_path, monkeypatch):
    # Screenshots resolve under SHOT_ROOT/<engagement_id>/<file>; point it at a tmp dir.
    monkeypatch.setattr(xe, "SHOT_ROOT", tmp_path)
    shot_dir = tmp_path / "e1"
    shot_dir.mkdir()
    from PIL import Image
    Image.new("RGB", (24, 18), "red").save(shot_dir / "a.png")

    f = Funnel("e1")
    f.seed(["a.example.com", "b.example.com", "c.example.com"], [])
    a = f.nodes["a.example.com"]
    a.selected = True
    a.advance_to(Stage.VISUAL)
    a.data.update({"ip": "1.2.3.4", "http_status": 200, "server": "nginx",
                   "technologies": ["nginx", "React"], "score": 72,
                   "fingerprints": [{"product": "Jenkins", "role": "dev/ops infrastructure",
                                     "source": "favicon"}],
                   "score_breakdown": {"login": 20, "tls": -5}, "screenshot": "a.png"})
    b = f.nodes["b.example.com"]                 # alive, no screenshot
    b.data.update({"http_status": 200})
    f.nodes["c.example.com"].eliminate(Stage.RESOLVE, "no DNS resolution")
    return f


def _rows(data: bytes) -> int:
    wb = load_workbook(io.BytesIO(data))
    ws = wb.active
    return ws.max_row - 2                         # minus the title band + header row


def _media(data: bytes) -> int:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return sum(1 for n in z.namelist() if n.startswith("xl/media/"))


def test_products_column_lists_fingerprints(funnel):
    wb = load_workbook(io.BytesIO(xe.build_workbook(funnel, "e1", scope="selected")))
    ws = wb.active
    header = [c.value for c in ws[2]]                  # row 1 = title band, row 2 = headers
    assert "Products" in header
    col = header.index("Products") + 1
    assert ws.cell(row=3, column=col).value == "Jenkins"


def test_web_ports_column_lists_all_responding_ports(funnel):
    # A host answering on more than one web port lists them all (e.g. 404 on :443 but 200 on :80),
    # since the Scheme/HTTP-status columns only carry the primary.
    funnel.nodes["a.example.com"].data["ports"] = [
        {"port": 443, "scheme": "https", "http_status": 404},
        {"port": 80, "scheme": "http", "http_status": 200},
    ]
    wb = load_workbook(io.BytesIO(xe.build_workbook(funnel, "e1", scope="selected")))
    ws = wb.active
    header = [c.value for c in ws[2]]
    assert "Web ports" in header
    val = ws.cell(row=3, column=header.index("Web ports") + 1).value
    assert "https:443→404" in val and "http:80→200" in val


def test_cdn_column_shows_provider(funnel):
    funnel.nodes["a.example.com"].data["cdn_name"] = "cloudflare"
    wb = load_workbook(io.BytesIO(xe.build_workbook(funnel, "e1", scope="selected")))
    ws = wb.active
    header = [c.value for c in ws[2]]
    assert "CDN" in header
    col = header.index("CDN") + 1
    assert ws.cell(row=3, column=col).value == "cloudflare"


def test_scope_filters_select_the_right_hosts(funnel):
    assert [n.value for n in xe.filter_nodes(funnel, "selected")] == ["a.example.com"]
    assert [n.value for n in xe.filter_nodes(funnel, "live")] == ["a.example.com", "b.example.com"]
    assert [n.value for n in xe.filter_nodes(funnel, "eliminated")] == ["c.example.com"]
    assert len(xe.filter_nodes(funnel, "all")) == 3
    # unknown scope falls back to all
    assert len(xe.filter_nodes(funnel, "bogus")) == 3


def test_shots_only_keeps_only_hosts_with_a_screenshot(funnel):
    assert [n.value for n in xe.filter_nodes(funnel, "all", shots_only=True)] == ["a.example.com"]


def test_all_scope_rows_and_embedded_screenshot(funnel):
    data = xe.build_workbook(funnel, "e1", scope="all")
    assert _rows(data) == 3
    # exactly one host has a screenshot file → exactly one image embedded in the zip
    assert _media(data) == 1


def test_header_and_data_survive(funnel):
    data = xe.build_workbook(funnel, "e1", scope="selected")
    wb = load_workbook(io.BytesIO(data))
    ws = wb.active
    # row 1 is the branded title band; headers are on row 2, data from row 3.
    assert ws.cell(row=1, column=1).value.startswith("ĦΔΠΠΙΒΔŁ")
    headers = [c.value for c in ws[2]]
    assert headers[0] == "Host" and headers[-1] == "Screenshot"
    assert ws.cell(row=3, column=1).value == "a.example.com"
    assert _rows(data) == 1


def test_eliminated_scope_has_no_screenshot(funnel):
    data = xe.build_workbook(funnel, "e1", scope="eliminated")
    assert _rows(data) == 1                       # only c.example.com
    assert _media(data) == 0                       # it has no screenshot


def test_cells_are_colour_coded(funnel):
    data = xe.build_workbook(funnel, "e1", scope="all")
    wb = load_workbook(io.BytesIO(data))
    ws = wb.active
    headers = [c.value for c in ws[2]]
    sidx = headers.index("HTTP status") + 1
    status_cell = ws.cell(row=3, column=sidx)                 # a.example.com, HTTP 200
    assert "E9F5EA" in (status_cell.fill.fgColor.rgb or "")   # green fill for a 2xx
    # a priority colour-scale rule is applied over the score column
    assert len(list(ws.conditional_formatting)) >= 1
