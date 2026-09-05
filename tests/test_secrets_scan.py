"""Report-facing secrets redaction (src/secrets_scan.py) — the pre-export sweep that masks
live credentials before a generated report / offline bundle leaves the box.

Covers the entropy math, the data-layer free-text sweep (patterns + entropy), and the
patterns-only final HTML sweep with its false-positive guard (must NOT corrupt hex colors,
data: URIs or base64 CSS) and idempotency."""
from __future__ import annotations

from src import secrets_scan as ss


# ── entropy math ──────────────────────────────────────────────────────────────────────

def test_shannon_entropy_bounds():
    assert ss.shannon_entropy("") == 0.0
    assert ss.shannon_entropy("aaaaaaaa") == 0.0            # single symbol → 0 bits
    # A dense random-looking blob is high-entropy.
    assert ss.shannon_entropy(("wJalrXUtnFEMI" + "K7MDENGbPxRfiCYEXAMPLEKEY")) > 4.0


def test_looks_high_entropy_gate():
    # Long, dense, mixed → yes.
    assert ss._looks_high_entropy(("wJalrXUtnFEMI" + "K7MDENGbPxRfiCYEXAMPLEKEY")) is True
    # Too short → no (guards short tokens / ids).
    assert ss._looks_high_entropy("abc123") is False
    # A hex color is short and low-entropy → never trips.
    assert ss._looks_high_entropy("#c08a3e") is False
    # Long but low-entropy (repeated) → no.
    assert ss._looks_high_entropy("a" * 40) is False
    # Outside the base64/hex charset → no (has spaces / punctuation).
    assert ss._looks_high_entropy("the quick brown fox jumped over") is False


# ── data-layer free-text sweep ────────────────────────────────────────────────────────

def test_redact_free_text_masks_pattern_secrets():
    aws = ("AKIA" + "IOSFODNN7EXAMPLE")
    google = "AIza" + "0" * 35
    jwt = ("ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
           "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." +
           "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    pk = "-----BEGIN RSA PRIVATE" + " KEY-----"
    dburi = "postgres://user:" + "s3cr3t" + "@db.internal:5432/app"
    text = f"found {aws} and {google} and {jwt} and {pk} and {dburi} in the dump"
    out = ss.redact_free_text(text)
    for raw in (aws, google, jwt, pk, dburi):
        assert raw not in out, f"{raw!r} leaked through redact_free_text"
    # ordinary prose words survive.
    assert "found" in out and "in the dump" in out


def test_redact_free_text_masks_high_entropy_blob_but_leaves_prose():
    blob = ("wJalrXUtnFEMI" + "K7MDENGbPxRfiCYEXAMPLEKEY")   # no pattern matches — entropy catches it
    out = ss.redact_free_text(f"secret={blob}")
    assert blob not in out
    prose = "the quick brown fox jumps over the lazy dog"
    assert ss.redact_free_text(prose) == prose            # untouched


def test_redact_free_text_empty():
    assert ss.redact_free_text("") == ""


# ── final patterns-only HTML sweep ────────────────────────────────────────────────────

def test_redact_html_masks_and_counts_by_category():
    html = ("<div>aws AKIA" + "IOSFODNN7EXAMPLE</div>"
            "<p>google AIza" + "0" * 35 + "</p>")
    out, summ = ss.redact_html(html)
    assert ("AKIA" + "IOSFODNN7EXAMPLE") not in out
    assert ("AIza" + "0" * 35) not in out
    assert summ.by_category.get("aws_access_key") == 1
    assert summ.by_category.get("google_api_key") == 1
    assert summ.total == 2


def test_redact_html_is_idempotent():
    html = "<div>AKIA" + "IOSFODNN7EXAMPLE</div>"
    once, s1 = ss.redact_html(html)
    twice, s2 = ss.redact_html(once)
    assert once == twice          # a second pass changes nothing
    assert s2.total == 0          # masked output no longer matches any pattern


def test_redact_html_false_positive_guard():
    # Hex colors, a data: URI and a base64 CSS background are NOT secrets — the sweep must
    # leave them byte-for-byte intact (the whole point of the HTML-safe pattern subset).
    benign = (
        "<style>.a{color:#c08a3e;background:#1a1a1a;border-color:#3e5f8a}"
        ".b{background:url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk)}"
        "</style><img src='data:image/gif;base64,R0lGODlhAQABAIAAAAUEBA=='>"
    )
    out, summ = ss.redact_html(benign)
    assert out == benign
    assert summ.total == 0


def test_redact_html_empty():
    out, summ = ss.redact_html("")
    assert out == ""
    assert summ.total == 0


def test_redact_html_masks_modern_credential_formats():
    # Modern prefixed tokens (GitHub / Anthropic / Stripe) must be masked in report free-text.
    gh = "ghp_" + "0123456789abcdefghijABCDEFGHIJ012345"   # ghp_ + 36
    anthropic = "sk-ant-" + "api03aAbBcCdDeEfFgGhHiIjJ"     # sk-ant- + 24
    stripe = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zxcv"     # sk_live_ + 22
    html = (f"<p>token {gh}</p><li>anthropic: {anthropic}</li>"
            f"<code>{stripe}</code>")
    out, summ = ss.redact_html(html)
    for raw in (gh, anthropic, stripe):
        assert raw not in out, f"{raw!r} leaked through redact_html"
    assert summ.by_category.get("github_token") == 1
    assert summ.by_category.get("anthropic_key") == 1
    assert summ.by_category.get("stripe_key") == 1


def test_redact_html_does_not_mangle_urls_and_paths():
    # redact_html is PATTERNS-ONLY: it must NOT run a whole-page entropy sweep, because on an
    # assembled page long /+=-dense tokens are legitimate content (screenshot src/href, endpoint
    # paths, UUID-ish engagement ids) — masking them corrupts the deliverable. These all survive.
    page = (
        "<img src='/api/osint/screenshot/acme-external-2025/https---vpn-gateway-prod-1a2b3c.png'>"
        "<a href='https://api.example.com/v2/oauth/authorize-callback-endpoint?state=abcd1234'>x</a>"
        "<code>/wp-content/plugins/some-vulnerable-plugin-name/readme.txt</code>"
        "<span>engagement-a3f8b2c1d0e9/run-2025-09-05</span>"
    )
    out, summ = ss.redact_html(page)
    assert out == page          # nothing mangled
    assert summ.total == 0


def test_redact_html_leaves_ordinary_markup_intact():
    # Hex colors, hyphenated class names / ids, and a small base64 data URI must be untouched.
    benign = (
        "<div class='findings-table wrap-col' id='sec-attack-surface'>"
        "<span style='color:#1a2b3c;background:#0f0f0f'>x</span>"
        "<img src='data:image/gif;base64,R0lGODlhAQABAIAAAAUEBA=='></div>"
    )
    out, summ = ss.redact_html(benign)
    assert out == benign
    assert summ.total == 0


# ── banner + cell mask ────────────────────────────────────────────────────────────────

def test_mask_value_wraps_redact():
    assert ss.mask_value("hunter2plaintext") == "hunt…ext (16 chars)"
    assert ss.mask_value("") == "…"


def test_redaction_banner_present_when_masked_and_empty_when_clean():
    summ = ss.RedactionSummary(total=2, by_category={"aws_access_key": 2})
    banner = ss.redaction_banner(summ, masked_fields=3)
    assert "Redacted for export" in banner
    assert "5 secret(s)" in banner            # 2 embedded + 3 credential fields
    # Nothing masked → no banner at all.
    assert ss.redaction_banner(ss.RedactionSummary(), 0) == ""
