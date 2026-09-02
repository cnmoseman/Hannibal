"""W4 — whitelist-validating typed-output extractor.

Behavior under test (public surface): extract(kind, output) and extract_all(produces, output)
pull only strictly-validated tokens from real-shaped tool output, and — the load-bearing safety
property — target-controlled output can never yield a shell metacharacter or a malformed token.
"""
from __future__ import annotations

from src.autopilot.typed_output import extract, extract_all

_METACHARS = set(";|&$()`<>\\ \t\n'\"")


def _no_metachars(tokens):
    return all(not (_METACHARS & set(tok)) for tok in tokens)


# ── open_ports ────────────────────────────────────────────────────────────────
def test_open_ports_from_nmap_lines():
    out = ("PORT     STATE SERVICE\n"
           "22/tcp   open  ssh\n"
           "80/tcp   open  http\n"
           "443/tcp  open  https\n"
           "3306/tcp closed mysql\n")
    assert extract("open_ports", out) == ["22", "80", "443"]  # closed port excluded


def test_open_ports_dedup_preserves_order():
    out = "80/tcp open http\n80/tcp open http\n8080/tcp open http-proxy\n"
    assert extract("open_ports", out) == ["80", "8080"]


def test_open_ports_ignores_injected_shell_after_port():
    # A hostile banner appended to a port line must not smuggle anything — only the port survives.
    out = "80/tcp open http; rm -rf /\n"
    toks = extract("open_ports", out)
    assert toks == ["80"]
    assert _no_metachars(toks)


# ── http_urls ─────────────────────────────────────────────────────────────────
def test_http_urls_basic():
    out = "found http://target.local/ and https://target.local:8443/admin here"
    assert extract("http_urls", out) == ["http://target.local/", "https://target.local:8443/admin"]


def test_http_urls_truncates_at_shell_metachar_injection():
    # 'http://evil.test$(x)' must never come back with the substitution attached; the '$' ends
    # the token. The host may still be off-target (evil.test) — that's the scope gate's job, not
    # this module's — but the returned token is metacharacter-free.
    out = "visit http://evil.test$(rm -rf /) now, and http://a.target.local/`id`"
    toks = extract("http_urls", out)
    assert _no_metachars(toks)
    assert "http://evil.test" in toks
    assert all("$(" not in t and "`" not in t for t in toks)


def test_http_urls_rejects_bare_scheme_or_junk():
    assert extract("http_urls", "http:// not a url") == []
    assert extract("http_urls", "no urls here at all") == []


# ── cms ───────────────────────────────────────────────────────────────────────
def test_cms_from_whatweb_markers():
    out = "http://target.local/ [200 OK] WordPress, JQuery, MetaGenerator[WordPress 6.4]"
    assert extract("cms", out) == ["wordpress"]


def test_cms_is_closed_vocabulary_never_arbitrary():
    # Even if the target prints something that looks like a directive, only whitelist members
    # can ever be returned.
    out = "Powered by Drupal; also `evil` and $(payload) and Joomla!"
    toks = extract("cms", out)
    assert set(toks) == {"drupal", "joomla"}
    assert _no_metachars(toks)


def test_cms_none_present():
    assert extract("cms", "Apache/2.4.51 (Debian) Server") == []


# ── subdomains / hosts ──────────────────────────────────────────────────────────
def test_subdomains_hostname_charset_only():
    out = "api.target.local mail.target.local not_a_host evil$(x).test"
    toks = extract("subdomains", out)
    assert "api.target.local" in toks and "mail.target.local" in toks
    assert _no_metachars(toks)


# ── extract_all ─────────────────────────────────────────────────────────────────
def test_extract_all_only_declared_kinds_and_omits_empty():
    out = "80/tcp open http\nhttp://target.local/ WordPress"
    facts = extract_all(["open_ports", "http_urls", "cms"], out)
    assert facts["open_ports"] == ["80"]
    assert facts["http_urls"] == ["http://target.local/"]
    assert facts["cms"] == ["wordpress"]


def test_extract_all_omits_kinds_with_no_hits():
    facts = extract_all(["open_ports", "cms"], "nothing useful printed")
    assert facts == {}  # no empty buckets


def test_extract_all_ignores_undeclared_kinds():
    # A tool that does not declare http_urls never gets URLs folded in, even if present in output.
    out = "http://target.local/ 80/tcp open http"
    facts = extract_all(["open_ports"], out)
    assert set(facts.keys()) == {"open_ports"}


def test_unknown_kind_is_empty():
    assert extract("not_a_kind", "80/tcp open http") == []
