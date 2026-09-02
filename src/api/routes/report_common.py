"""Shared low-level helpers for server-rendered HTML reports (OSINT full, executive,
parser, engagement).

Leaf utilities used across every report builder, extracted so report modules can share
them without importing back into the large osint.py routes module (which would be a
circular import). This module has NO upward dependencies — keep it that way.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:                       # pragma: no cover
    ZoneInfo = None

# Brand wordmark in the ĦΔΠΠΙΒΔŁ Greek cipher (server-rendered reports aren't touched by
# the app's runtime greekify, so write the cipher form directly). Shared by every report.
_BRAND = "ĦΔΠΠΙΒΔŁ"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fmt_ts(value, tz: str = "UTC", hour: str = "24") -> str:
    """Format a UTC ISO-8601 string (or datetime) into the operator's chosen timezone and
    12/24-hour format for display in reports, e.g. '2026-07-08 14:32:05 CDT'. `tz` is an
    IANA name ('America/Chicago') or 'UTC'; the frontend resolves 'local' to a concrete
    zone before sending. Falls back to the raw value on any parse/zone error."""
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(
            str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        zone = (tz or "UTC").strip()
        if ZoneInfo is not None and zone and zone.upper() != "UTC":
            dt = dt.astimezone(ZoneInfo(zone))
        else:
            dt = dt.astimezone(timezone.utc)
        time_fmt = "%I:%M:%S %p" if str(hour) == "12" else "%H:%M:%S"
        return dt.strftime(f"%Y-%m-%d {time_fmt} %Z")
    except Exception:
        return str(value)


def _esc(v) -> str:
    return html.escape("" if v is None else str(v))


# Schemes allowed to survive into a rendered report link. Everything else (javascript:,
# data:, vbscript:, file:, …) is dropped so a hostile URL harvested during recon cannot
# fire when an analyst opens the report. AUDIT Medium #6.
_SAFE_HREF_SCHEMES = frozenset({"http", "https", "mailto"})


def _safe_href(url) -> str:
    """HTML-escaped href value for a report link, or '' (an inert link) when the URL could
    smuggle a scripting scheme.

    Route every externally-sourced href through this (visible link TEXT still uses _esc). The
    only real threat from a scraped/harvested link is an explicit scripting scheme
    (javascript:/data:/vbscript:/…) reaching an href that opens same-origin, so:
      - an explicit http/https/mailto scheme is allowed;
      - a scheme-LESS value (a relative path, or a protocol-relative //host/path) is allowed —
        it cannot name a scripting scheme, and dropping it would break legitimately harvested
        links that arrive without a scheme;
      - any OTHER explicit scheme (javascript, data, vbscript, ftp, file, …) is dropped.
    Internal whitespace / control chars are rejected outright — a real URL encodes them, and
    they are the classic `java\\nscript:` scheme-smuggling bypass."""
    from urllib.parse import urlparse
    raw = "" if url is None else str(url).strip()
    if not raw:
        return ""
    if any(c.isspace() or ord(c) < 0x20 for c in raw):
        return ""
    try:
        scheme = urlparse(raw).scheme.lower()
    except (ValueError, TypeError):
        return ""
    if scheme and scheme not in _SAFE_HREF_SCHEMES:
        return ""
    return html.escape(raw)


def _mitre_url(tid: str) -> str:
    """MITRE ATT&CK technique page URL: T1558.003 → …/techniques/T1558/003/."""
    t = str(tid or "").strip().upper().split(" ")[0].split("—")[0].strip()
    return f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/" if t.startswith("T") else "https://attack.mitre.org/techniques/"


def _norm_url(u: str) -> str:
    return (u or "").split("#")[0].rstrip("/").lower()


_TXT_PATTERNS: list[tuple[str, str]] = [
    ("v=spf1", "SPF — email sender policy"),
    ("v=dmarc1", "DMARC — email auth policy"),
    ("v=dkim1", "DKIM — email signing"),
    ("google-site-verification=", "Google Search Console"),
    ("ms=", "Microsoft 365"),
    ("facebook-domain-verification=", "Meta / Facebook"),
    ("docusign=", "DocuSign"),
    ("atlassian-domain-verification=", "Atlassian"),
    ("apple-domain-verification=", "Apple"),
    ("adobe-idp-site-verification=", "Adobe"),
    ("_github-challenge-", "GitHub"),
    ("globalsign-domain-verification=", "GlobalSign SSL"),
    ("hubspot-developer-verification=", "HubSpot"),
    ("miro-verification=", "Miro"),
    ("slack-domain-verification=", "Slack"),
    ("zoom-domain-verification=", "Zoom"),
    ("stripe-verification=", "Stripe"),
    ("cisco-ci-domain-verification=", "Cisco"),
    ("_amazonses=", "Amazon SES"),
    ("amazonses:", "Amazon SES"),
    ("postmark-verification=", "Postmark"),
    ("protonmail-verification=", "ProtonMail"),
    ("calendly-site-verification=", "Calendly"),
    ("onetrust-domain-verification=", "OneTrust"),
    ("knowbe4-site-verification=", "KnowBe4"),
    ("webex-domain-verification=", "Webex"),
    ("pardot", "Pardot / Salesforce"),
    ("segment-site-verification=", "Segment"),
    ("status-page-domain-verification=", "Statuspage"),
    ("brevo-code:", "Brevo / Sendinblue"),
    ("loaderio=", "Loader.io"),
    ("have-i-been-pwned-verification=", "Have I Been Pwned"),
    ("mandrill_verify", "Mandrill / Mailchimp"),
    ("blitz=", "Blitz"),
    ("dynatrace-site-verification=", "Dynatrace"),
    ("citrix-verification-code=", "Citrix"),
    ("dropbox-domain-verification=", "Dropbox"),
    ("duo_sso_verification=", "Duo Security"),
    ("logmein-verification-code=", "LogMeIn / GoTo"),
    ("sophos-domain-verification=", "Sophos"),
    ("twilio-domain-verification=", "Twilio"),
    ("mongodb-site-verification=", "MongoDB Atlas"),
    ("docker-verification=", "Docker"),
]


def annotate_txt(value: str) -> str:
    """Identify the service or protocol behind a DNS TXT record value."""
    low = value.lower().strip().strip('"')
    for prefix, label in _TXT_PATTERNS:
        if low.startswith(prefix):
            return label
    if "include:" in low and ("spf" in low or "~all" in low or "-all" in low):
        return "SPF — email sender policy"
    return ""


def annotate_txt_llm(unknowns: list[str]) -> dict[str, str]:
    """Ask the LLM to identify TXT records the word bank couldn't match.

    One batch call for all unknowns. Returns {value: annotation} for those the
    model could identify; empty string for unknowns it can't place. Best-effort:
    returns an empty dict on any LLM error so the report still renders."""
    if not unknowns:
        return {}
    import json as _json
    import logging
    try:
        from src.config import get_config
        from src.llm.provider import get_chat_model
        from langchain_core.messages import HumanMessage, SystemMessage
    except Exception:
        return {}

    log = logging.getLogger(__name__)
    try:
        cfg = get_config()
        model = get_chat_model(cfg)
    except Exception:
        return {}

    numbered = "\n".join(f"{i+1}. {v}" for i, v in enumerate(unknowns))
    prompt = (
        "Below are DNS TXT records from a domain. For each, identify the service, "
        "product, or protocol it belongs to (e.g. 'Anthropic domain verification', "
        "'Zendesk', 'Salesforce', 'AWS SES', 'Atlassian'). If you cannot identify "
        "it, write 'unknown'. Respond with ONLY a JSON array of strings, one per "
        "record in the same order, no other text.\n\n" + numbered
    )
    try:
        resp = model.invoke([
            SystemMessage(content="You are a DNS analyst. Identify services behind TXT records. JSON array only."),
            HumanMessage(content=prompt),
        ])
        text = (resp.content or "").strip()
        start, end = text.find("["), text.rfind("]")
        if start == -1 or end == -1:
            return {}
        labels = _json.loads(text[start:end + 1])
        if not isinstance(labels, list):
            return {}
        result: dict[str, str] = {}
        for val, label in zip(unknowns, labels):
            label = str(label).strip()
            if label.lower() not in ("unknown", "unknown.", "", "n/a", "?"):
                result[val] = label
        return result
    except Exception as exc:
        log.debug("TXT LLM annotation failed: %s", exc)
        return {}


def report_head_open(title_html: str, css: str) -> str:
    """Opening of a report HTML document: doctype, <head> (charset + viewport meta + title +
    the <style> block) and the opening <body>. Shared by the full and executive report builders
    so the skeleton lives in one place. `title_html` is the already-composed title markup (the
    caller escapes any dynamic parts); `css` is the fully-assembled stylesheet string."""
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{title_html}</title><style>{css}</style></head><body>")


# Closing tags for a report HTML document (mirror of report_head_open). Any per-report
# pre-close scripts are appended by the caller before this.
REPORT_HTML_CLOSE = "</body></html>"


def promoted_findings_enriched(engagement_id: str) -> list[dict]:
    """Operator-PROMOTED findings for a report, enriched and severity-sorted (most severe first).

    Shared fetch pipeline for every report's Findings section: load promoted findings from the
    unified store, fill gaps from the writeup library (non-mutating — the stored row's own text
    always wins), and sort by severity rank. Returns [] on any load error or when nothing is
    promoted, so callers can drop the section. Rendering (HTML block vs Markdown bullets) stays
    with each caller."""
    import logging
    log = logging.getLogger(__name__)
    try:
        from src import findings_store, findings_writeups
        from src.severity import rank as _rank
    except Exception:
        return []
    try:
        items = findings_store.list_findings(engagement_id, promoted_only=True)
    except Exception:
        log.warning("could not load promoted findings", exc_info=True)
        return []
    if not items:
        return []
    items = [findings_writeups.enrich(f) for f in items]
    return sorted(items, key=lambda x: _rank(x.get("severity")))


def flatten_breach_creds(breach_creds: list[dict]) -> tuple[list[dict], list[str], list[str], set]:
    """Flatten breach blocks into one row per record (carrying the breach year where known).

    Shared by the full and executive report builders so both deliverables render the same
    breach set. Returns (ordered_rows, sorted_sources, sorted_match_modes, emails_seen).
    Each row is {email, pw, hash, src, year}; rows are ordered plaintext-first, then by
    most-recent year, then email."""
    srcs: set[str] = set()
    modes: set[str] = set()
    seen: set[str] = set()
    flat: dict[tuple, dict] = {}
    for blk in breach_creds:
        srcs.update(blk.get("sources") or [])
        if blk.get("match"):
            modes.add(blk["match"])
        for e in (blk.get("results") or []):
            seen.add(str(e.get("email") or "").lower())
            for d in (e.get("dehashed") or []):
                em = str(d.get("email") or e.get("email") or "").lower()
                pw, hsh = str(d.get("password") or ""), str(d.get("hash") or "")
                src, yr = str(d.get("database") or ""), str(d.get("year") or "")
                flat.setdefault((em, pw, hsh, src), {"email": em, "pw": pw, "hash": hsh, "src": src, "year": yr})
            for hb in (e.get("hibp") or []):
                em = str(e.get("email") or "").lower()
                name, yr = (hb.get("name", ""), hb.get("year", "")) if isinstance(hb, dict) else (str(hb), "")
                flat.setdefault((em, "", "", str(name)), {"email": em, "pw": "", "hash": "", "src": str(name), "year": str(yr)})
    ordered = sorted(flat.values(), key=lambda r: (r["pw"] == "", r["year"] == "",
                                                   -(int(r["year"]) if r["year"].isdigit() else 0), r["email"]))
    return ordered, sorted(srcs), sorted(modes), seen


def _xtbl_cap(cap: str, headers: list[str], rows: str) -> str:
    """Caption table: a colspan title row over the column headers (template §-style)."""
    head = "".join(f"<th>{_esc(hh)}</th>" for hh in headers)
    return (f"<table><thead><tr class='tcap'><th colspan='{len(headers)}'>{_esc(cap)}</th></tr>"
            f"<tr>{head}</tr></thead><tbody>{rows}</tbody></table>")
