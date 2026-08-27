"""Audit S11: report theme params flow into the rendered :root CSS. A crafted value
must not be able to inject an active/beaconing CSS token (url(), @import, expression(),
javascript:, …) that fires when the report HTML is opened. Legit color-shaped values
(hex, rgb/rgba) must still pass through unchanged."""
from src.api.routes.report_full import _report_root_css, _DEFAULT_THEME


def _css(**theme):
    return _report_root_css(theme)


def test_url_beacon_is_rejected():
    # Bare url(...) — protocol-relative, so it needs no ':' to beacon out.
    css = _css(bg="url(//evil/x)")
    assert "url(" not in css
    assert "evil" not in css
    assert f"--bg:{_DEFAULT_THEME['bg']}" in css   # falls back to the safe default


def test_chained_declaration_injection_is_rejected():
    css = _css(purple="red;background:url(http://evil/x)")
    assert "url(" not in css
    assert "evil" not in css
    assert "background" not in css
    assert f"--purple:{_DEFAULT_THEME['purple']}" in css


def test_import_and_expression_are_rejected():
    for payload in ("@import url(//evil/x)", "expression(alert(1))",
                    "javascript:alert(1)", "red\\3c/style\\3e"):
        css = _css(text=payload)
        assert "evil" not in css and "expression" not in css
        assert "javascript:" not in css
        assert f"--text:{_DEFAULT_THEME['text']}" in css


def test_legit_hex_color_renders_unchanged():
    css = _css(purple="#abc123")
    assert "--purple:#abc123" in css


def test_legit_rgba_renders_unchanged():
    css = _css(border="rgba(255,255,255,0.10)")
    assert "--border:rgba(255,255,255,0.10)" in css
