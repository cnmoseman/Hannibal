"""strip_emoji removes color/pictographic emoji but keeps monochrome symbols."""
from src.safeguards.emoji_filter import strip_emoji


def test_strips_high_plane_emoji():
    # target, fire, rocket, bulb
    assert strip_emoji("\U0001F3AF\U0001F525\U0001F680\U0001F4A1") == ""


def test_strips_common_bmp_emoji():
    # check, cross, sparkles, high voltage, star, heavy exclamation
    assert strip_emoji("✅❌✨⚡⭐❗") == ""


def test_strips_emoji_inline_but_keeps_words():
    # check mark and thumbs-up removed, words + spacing around them preserved
    assert strip_emoji("Done ✅ great work \U0001F44D") == "Done  great work "


def test_keeps_monochrome_ui_symbols():
    # arrow, warning sign, star, gear, diamond — all text-default, must survive
    s = "A → B ⚠ ★ ⚙ ◈"
    assert strip_emoji(s) == s


def test_demotes_emoji_variation_selector_to_monochrome():
    # warning + FE0F (colored emoji) -> plain warning sign (monochrome), symbol kept
    assert strip_emoji("⚠️ alert") == "⚠ alert"


def test_keeps_arrows_and_math_used_in_text():
    s = "if a -> b then x ≤ y and p → q"
    assert strip_emoji(s) == s


def test_strips_skin_tone_and_zwj_sequence():
    # thumbs-up + skin-tone modifier -> gone
    assert strip_emoji("\U0001F44D\U0001F3FB") == ""
    # ZWJ family sequence (man + ZWJ + woman + ZWJ + girl) -> gone
    assert strip_emoji("\U0001F468‍\U0001F469‍\U0001F467") == ""


def test_empty_and_none_and_plain_text_safe():
    assert strip_emoji("") == ""
    assert strip_emoji(None) is None
    assert strip_emoji("plain text, no emoji") == "plain text, no emoji"
