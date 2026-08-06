"""Ingest-time sanitization of target-authored text (ADR 0010).

Everything the funnel/OSINT captures — HTTP titles, banners, TLS SANs, page content — is partly
attacker-controllable and later lands in the model's context via retrieval or the digest. This
neutralizes the sequences that could either (a) masquerade as our context-block delimiters
("---END DIGEST---") to fake a boundary, or (b) read as instructions/role turns ("SYSTEM:",
":::cmd", "</intel>"). It defangs the SHAPE while preserving the WORDS, so the intel stays
readable and retrievable — the words can't hurt us; the control sequences can.

This is one layer of the ADR-0010 defense-in-depth: the provenance envelope (render-time
framing) and the execution gates (scope_gate/command_lint) are the others. The load-bearing
guarantee is the gate backstop; this just reduces how often hostile text reaches the model intact.
"""
from __future__ import annotations

import re
from typing import Optional

_TRIPLE_DASH = re.compile(r"-{3,}")
# Role/turn markers the shape an injection uses to fake a new turn. Matched anywhere (not just
# line-start) because a hostile title flattens onto one line mid-chunk; the cost is cosmetic
# defanging of an incidental "user:"/"tool:" in a banner, which is an acceptable price.
_ROLE = re.compile(r"(?i)\b(system|assistant|user|tool|developer)[ \t]*:")


def sanitize_ingested(text: Optional[str]) -> Optional[str]:
    """Return `text` with delimiter/role/fence/closing-tag shapes defanged. Idempotent-ish and
    cheap; passes through None/empty unchanged."""
    if not text:
        return text
    t = text.replace(":::", ": : :")            # break :::cmd / ::: fences
    t = _TRIPLE_DASH.sub("- - -", t)            # break ---SECTION--- style delimiters
    t = _ROLE.sub(lambda m: m.group(0).replace(":", " :"), t)   # "SYSTEM:" -> "SYSTEM :"
    t = t.replace("</", "< /")                  # break </intel>, </context> closing tags
    return t
