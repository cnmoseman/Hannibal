"""Report-facing secrets redaction — the pre-export sweep that masks live credentials
before a generated report (or its offline .zip) leaves the box.

Reuses the established redaction contract rather than reinventing it:
  • ``src.webscan.secret_scan.SECRET_PATTERNS`` / ``redact_text`` — the curated pattern
    set (AWS/Google/Slack keys, private keys, JWTs, DB URIs, bearer tokens, …);
  • ``src.common.redact.redact`` — the single masking primitive (prefix…suffix + length).

Two layers, matching how secrets actually leak into a report:
  1. FIELD-LEVEL masking of KNOWN credential cells (breach plaintext passwords / hashes —
     arbitrary strings no pattern or entropy gate can reliably catch). Callers mask the RAW
     value via ``mask_value`` before HTML-escaping it. Threaded on a ``redact`` flag.
  2. A final sweep over the assembled page (``redact_html``) that catches distinctive-shape
     secrets (AKIA…, AIza…, ghp_…, sk-ant-…, sk_live_…, eyJ.…, -----BEGIN … PRIVATE KEY-----,
     xox…) embedded in free-text sections. It uses ``HTML_SAFE_PATTERNS`` — the subset whose
     shapes can't false-match markup/CSS/data-URIs (ssn/credit_card/generic_secret dropped).
     redact_html is PATTERNS-ONLY by design — it deliberately does NOT run a whole-page entropy
     sweep, which on an assembled page mangles legitimate long tokens (URLs, screenshot paths,
     UUID-ish ids). Entropy detection lives only at the data layer (below), never blind over HTML.

The data layer also runs entropy detection (``redact_free_text``) on specific high-risk
free-text values (command stdout, raw-findings text, AI-Recon detail) under the same tight
gate so it never fires on hex colors or short tokens.

Kept dependency-light (no http/network imports) so any report builder can import it freely.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from src.common.redact import redact
from src.webscan.secret_scan import SECRET_PATTERNS, redact_text

# Patterns whose shapes are HTML/CSS/JS-safe to run over a fully-assembled page. We drop
# ssn/credit_card (bare digit runs — could match ids/dimensions/dates in markup) and
# generic_secret (a broad key:value shape that could match inline JS/CSS assignments).
_HTML_UNSAFE = {"ssn", "credit_card", "generic_secret"}
HTML_SAFE_PATTERNS: list[tuple[str, "re.Pattern[str]"]] = [
    (c, p) for c, p in SECRET_PATTERNS if c not in _HTML_UNSAFE
]

# A standalone base64/hex/url-safe token; the entropy sweep only ever considers these.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
_ENTROPY_CHARSET = re.compile(r"^[A-Za-z0-9+/=_\-]+$")


def shannon_entropy(s: str) -> float:
    """Shannon entropy (bits/char) of ``s`` — 0.0 for empty. High for random key material,
    low for prose/hex-color/short tokens."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_high_entropy(token: str, min_len: int = 20, min_entropy: float = 4.0) -> bool:
    """True only for a long, dense, high-entropy token — a tight gate so short tokens, hex
    colors and ordinary words never trip it. Charset-gated to base64/hex/url-safe chars."""
    if not token or len(token) < min_len:
        return False
    if not _ENTROPY_CHARSET.match(token):
        return False
    return shannon_entropy(token) >= min_entropy


def redact_free_text(text: str) -> str:
    """Mask secrets in a data-layer free-text value BEFORE it is HTML-escaped.

    Runs the pattern redactor (``redact_text``) first, then an entropy sweep that masks any
    remaining standalone high-entropy token. For values that legitimately carry arbitrary
    tool output (command stdout, raw-findings text, AI-Recon detail lines). Idempotent —
    ``redact()`` output breaks token shape (embeds "…") so it never re-matches."""
    if not text:
        return text
    out = redact_text(text)

    def _sub(m: "re.Match[str]") -> str:
        tok = m.group(0)
        return redact(tok) if _looks_high_entropy(tok) else tok

    return _TOKEN_RE.sub(_sub, out)


def mask_value(v: str) -> str:
    """Mask a single KNOWN credential value (a breach password/hash cell). Thin wrapper over
    ``redact`` — mask the RAW value, then the caller HTML-escapes the (safe ascii+ellipsis)
    result. Empty/None collapse to a bare ellipsis."""
    return redact(v)


@dataclass
class RedactionSummary:
    """Tally of what the final ``redact_html`` sweep masked, per category."""
    total: int = 0
    by_category: dict[str, int] = field(default_factory=dict)


def redact_html(html: str) -> tuple[str, RedactionSummary]:
    """Final patterns-only sweep over a fully-assembled page. Masks every HTML-safe secret
    shape and returns (redacted_html, summary). Idempotent: ``redact()`` output can't
    re-match, so a page built from already-redacted HTML stays stable."""
    if not html:
        return html, RedactionSummary()
    # PATTERNS-ONLY, by design. A whole-page entropy sweep is deliberately NOT run here: on a
    # fully-assembled page it mangles legitimate long tokens (URLs, screenshot src/href paths,
    # UUID-ish engagement ids — all long, /+= dense, entropy>=4.0) and corrupts the deliverable.
    # Entropy detection stays at the DATA layer (redact_free_text), applied only to specific
    # high-risk free-text values BEFORE assembly — never blind over the page. The distinctive-
    # shape secrets that matter (AWS/Google/Slack/JWT/PEM/bearer/DB-URI + the added GitHub/OpenAI/
    # Anthropic/Stripe prefixes) are all covered by HTML_SAFE_PATTERNS above.
    out = html
    by_category: dict[str, int] = {}
    for category, pattern in HTML_SAFE_PATTERNS:
        out, n = pattern.subn(lambda m: redact(m.group(0)), out)
        if n:
            by_category[category] = by_category.get(category, 0) + n
    return out, RedactionSummary(total=sum(by_category.values()), by_category=by_category)


def redaction_banner(summary: RedactionSummary, masked_fields: int) -> str:
    """A report-chrome ``<div class='block'>`` honestly labelling what was masked for export,
    so the deliverable never silently hides that it was redacted. Returns '' when nothing was
    masked (no banner clutter on a clean report)."""
    total = (summary.total if summary else 0) + max(masked_fields, 0)
    if total <= 0:
        return ""
    parts: list[str] = []
    if masked_fields > 0:
        parts.append(f"{masked_fields} credential field(s)")
    if summary and summary.total > 0:
        cats = ", ".join(f"{c} ×{n}" for c, n in sorted(summary.by_category.items()))
        parts.append(f"{summary.total} embedded secret(s) [{cats}]")
    detail = " · ".join(parts)
    return (
        "<div class='block' style='border:1px solid var(--border);border-left:3px solid "
        "var(--yellow);border-radius:4px;padding:8px 12px;margin:10px 0;font-size:12px'>"
        f"<b style='color:var(--yellow)'>Redacted for export</b> — {total} secret(s) "
        f"masked ({detail}). Passwords, hashes and keys are shown only in their masked form; "
        "re-run the export with redaction off for the raw values.</div>"
    )
