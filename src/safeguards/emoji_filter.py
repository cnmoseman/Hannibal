"""Strip color/pictographic emoji from model output.

Hannibal's interface is deliberately monochrome, and small local models in particular
sprinkle decorative emoji (checkmarks, targets, flames, ...) through their answers. We
remove them at the chat seam rather than asking the model not to -- a prompt instruction is
unreliable on a weak model and costs tokens we just trimmed for exactly those models.

We strip ONLY codepoints that render in COLOR by default (Unicode Emoji_Presentation=Yes)
plus the modifiers that force/compose emoji rendering. Text-default symbols the UI uses as
monochrome glyphs -- arrows (U+2190-21FF), warning sign (U+26A0), star (U+2605), gear
(U+2699), box drawing -- are left untouched. Stripping the emoji variation selector
(U+FE0F) also demotes a "symbol + emoji-selector" sequence back to its monochrome form.
"""
from __future__ import annotations

import re

# (start, end) inclusive codepoint ranges that render as COLOR emoji by default
# (Emoji_Presentation=Yes) plus emoji modifiers/selectors. Built from integer codepoints so
# the source stays pure ASCII and no invisible character can hide here. Text-default symbols
# the UI relies on (arrows, U+26A0 warning, U+2605 star, U+2699 gear, box drawing) are NOT
# listed, so they survive.
_EMOJI_RANGES = [
    (0x1F000, 0x1FAFF),   # emoji planes: emoticons, pictographs, transport, supplemental, ext-A
    (0x231A, 0x231B),     # watch, hourglass
    (0x23E9, 0x23EC),     # fast-forward / rewind
    (0x23F0, 0x23F0),     # alarm clock
    (0x23F3, 0x23F3),     # hourglass flowing
    (0x25FD, 0x25FE),     # small squares
    (0x2614, 0x2615),     # umbrella, hot beverage
    (0x2648, 0x2653),     # zodiac
    (0x267F, 0x267F),     # wheelchair
    (0x2693, 0x2693),     # anchor
    (0x26A1, 0x26A1),     # high voltage
    (0x26AA, 0x26AB),     # circles
    (0x26BD, 0x26BE),     # soccer, baseball
    (0x26C4, 0x26C5),     # snowman, sun
    (0x26CE, 0x26CE),     # ophiuchus
    (0x26D4, 0x26D4),     # no entry
    (0x26EA, 0x26EA),     # church
    (0x26F2, 0x26F3),     # fountain, golf
    (0x26F5, 0x26F5),     # sailboat
    (0x26FA, 0x26FA),     # tent
    (0x26FD, 0x26FD),     # fuel pump
    (0x2705, 0x2705),     # check mark
    (0x270A, 0x270B),     # raised fist / hand
    (0x2728, 0x2728),     # sparkles
    (0x274C, 0x274C),     # cross mark
    (0x274E, 0x274E),     # negative squared cross
    (0x2753, 0x2755),     # question / exclamation (emoji)
    (0x2757, 0x2757),     # heavy exclamation
    (0x2795, 0x2797),     # heavy plus / minus / division
    (0x27B0, 0x27B0),     # curly loop
    (0x27BF, 0x27BF),     # double curly loop
    (0x2B1B, 0x2B1C),     # large squares
    (0x2B50, 0x2B50),     # star
    (0x2B55, 0x2B55),     # heavy circle
    (0x200D, 0x200D),     # zero-width joiner (emoji sequences)
    (0x20E3, 0x20E3),     # combining enclosing keycap
    (0xFE0F, 0xFE0F),     # emoji variation selector-16
]

_EMOJI = re.compile(
    "[" + "".join(chr(a) if a == b else f"{chr(a)}-{chr(b)}" for a, b in _EMOJI_RANGES) + "]"
)


def strip_emoji(text: str) -> str:
    """Return `text` with color/pictographic emoji removed. Monochrome symbols are kept.

    Fail-open: any unexpected input just comes back unchanged."""
    if not text:
        return text
    try:
        return _EMOJI.sub("", text)
    except Exception:  # pragma: no cover - never let a filter break a reply
        return text
