"""Mail-security posture — how well is a domain defended against spoofing?

Parses the DNS records that govern email authentication (SPF, DMARC, DKIM) plus
DNSSEC, and grades the domain A–F. The record parsers are pure and unit-tested;
``assess()`` takes injected ``resolve_txt`` / ``has_dnssec`` fns so tests skip DNS.

Feeds the attack-surface scorer's Hygiene bucket: ``to_scorer_mail()`` emits the
``{spf, dmarc_policy, dkim, dnssec}`` dict that ``src/scoring/extract.py`` reads to
raise ``spf_absent`` / ``dmarc_absent`` / ``dkim_absent`` / ``dnssec_off``.

Directly relevant to email-security engagement findings.

CLI: ``hannibal-mailcheck <domain>``.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

# Common DKIM selectors to probe when no selector is known.
DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
    "s1", "s2", "smtp", "mandrill", "mailjet", "sendgrid", "zoho",
)

# resolve_txt(name) -> list of TXT strings ; has_dnssec(domain) -> bool
ResolveTxt = Callable[[str], Awaitable[list[str]]]
HasDnssec = Callable[[str], Awaitable[bool]]


@dataclass(frozen=True)
class MailPosture:
    domain: str
    spf: Optional[str]            # the SPF record text, or None
    spf_policy: Optional[str]     # hardfail | softfail | neutral | passall | None
    dmarc: Optional[str]          # the DMARC record text, or None
    dmarc_policy: str             # reject | quarantine | none | absent
    dmarc_pct: Optional[int]
    dkim: bool
    dnssec: bool
    grade: str                    # A–F
    findings: tuple[str, ...]


# ── pure parsers ──────────────────────────────────────────────────────────────
_SPF_ALL = {"-all": "hardfail", "~all": "softfail", "?all": "neutral", "+all": "passall"}


def parse_spf(records: list[str]) -> tuple[Optional[str], Optional[str]]:
    """Return (spf_record, policy) from a domain's TXT records. policy reflects the
    'all' mechanism: hardfail (-all) is strict, passall (+all) is dangerous."""
    for r in records or []:
        rec = (r or "").strip()
        if rec.lower().startswith("v=spf1"):
            low = rec.lower()
            for token, policy in _SPF_ALL.items():
                if token in low:
                    return rec, policy
            return rec, None  # SPF present but no 'all' mechanism
    return None, None


def _dmarc_tags(rec: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def parse_dmarc(records: list[str]) -> tuple[Optional[str], str, Optional[int]]:
    """Return (dmarc_record, policy, pct). policy is 'absent' when no DMARC record
    exists, else the p= value (reject | quarantine | none)."""
    for r in records or []:
        rec = (r or "").strip()
        if rec.lower().startswith("v=dmarc1"):
            tags = _dmarc_tags(rec)
            policy = (tags.get("p") or "none").lower()
            if policy not in ("reject", "quarantine", "none"):
                policy = "none"
            try:
                pct = int(tags.get("pct", "100"))
            except ValueError:
                pct = 100
            return rec, policy, pct
    return None, "absent", None


def parse_dkim_record(txt: str) -> bool:
    """True if a TXT record is a DKIM key with a non-empty public key (p=…)."""
    rec = (txt or "").strip().lower()
    if "v=dkim1" not in rec and not rec.startswith("k="):
        # some selectors omit v= but still carry k=/p=; require a public key regardless
        if "p=" not in rec:
            return False
    m = re.search(r"(^|;)\s*p=([^;]*)", rec)
    return bool(m and m.group(2).strip())


# ── grading ───────────────────────────────────────────────────────────────────
_SPF_POINTS = {"hardfail": 25, "softfail": 18, "neutral": 5, "passall": 5}
_DMARC_POINTS = {"reject": 40, "quarantine": 25, "none": 10, "absent": 0}


def grade_posture(*, spf_policy: Optional[str], dmarc_policy: str,
                  dkim: bool, dnssec: bool) -> str:
    """Weight the four core controls into a 0–100 score, then a letter grade."""
    score = _SPF_POINTS.get(spf_policy or "", 0)
    score += _DMARC_POINTS.get(dmarc_policy, 0)
    score += 20 if dkim else 0
    score += 15 if dnssec else 0
    for cutoff, letter in ((85, "A"), (70, "B"), (55, "C"), (40, "D")):
        if score >= cutoff:
            return letter
    return "F"


# ── assess ────────────────────────────────────────────────────────────────────
async def _default_resolve_txt(name: str) -> list[str]:
    """Best-effort TXT lookup via the passive DoH resolver; degrades to []."""
    try:
        import httpx

        from src.osint.passive import _doh  # DoH TXT resolver (Cloudflare)
        async with httpx.AsyncClient(timeout=8) as client:
            return await _doh(client, name, "TXT")
    except Exception:
        return []


async def _default_has_dnssec(domain: str) -> bool:
    """Best-effort DNSSEC check: presence of a DS record at the domain."""
    try:
        import httpx

        from src.osint.passive import _doh
        async with httpx.AsyncClient(timeout=8) as client:
            return bool(await _doh(client, domain, "DS"))
    except Exception:
        return False


async def assess(domain: str, *, resolve_txt: Optional[ResolveTxt] = None,
                 has_dnssec: Optional[HasDnssec] = None,
                 dkim_selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> MailPosture:
    """Resolve and grade a domain's mail-authentication posture."""
    resolve_txt = resolve_txt or _default_resolve_txt
    has_dnssec = has_dnssec or _default_has_dnssec
    domain = (domain or "").strip().lower().rstrip(".")

    spf, spf_policy = parse_spf(await resolve_txt(domain))
    dmarc, dmarc_policy, dmarc_pct = parse_dmarc(await resolve_txt(f"_dmarc.{domain}"))

    dkim = False
    for sel in dkim_selectors:
        for rec in await resolve_txt(f"{sel}._domainkey.{domain}"):
            if parse_dkim_record(rec):
                dkim = True
                break
        if dkim:
            break

    dnssec = bool(await has_dnssec(domain))

    findings: list[str] = []
    if not spf:
        findings.append("SPF record absent")
    elif spf_policy == "passall":
        findings.append("SPF uses +all (permits any sender)")
    elif spf_policy in ("neutral", None):
        findings.append("SPF has no enforcing 'all' mechanism")
    if dmarc_policy in ("absent", "none"):
        findings.append(f"DMARC policy is {dmarc_policy} (not enforcing)")
    if not dkim:
        findings.append("No DKIM key found on common selectors")
    if not dnssec:
        findings.append("DNSSEC not enabled")

    grade = grade_posture(spf_policy=spf_policy, dmarc_policy=dmarc_policy,
                          dkim=dkim, dnssec=dnssec)
    return MailPosture(domain=domain, spf=spf, spf_policy=spf_policy, dmarc=dmarc,
                       dmarc_policy=dmarc_policy, dmarc_pct=dmarc_pct, dkim=dkim,
                       dnssec=dnssec, grade=grade, findings=tuple(findings))


def to_scorer_mail(p: MailPosture) -> dict:
    """The dict shape ``src/scoring/extract.py`` reads for the Hygiene bucket.
    'absent' is normalized to 'none' so the scorer's dmarc_absent check fires."""
    return {
        "spf": bool(p.spf),
        "dmarc_policy": "none" if p.dmarc_policy == "absent" else p.dmarc_policy,
        "dkim": p.dkim,
        "dnssec": p.dnssec,
    }


def render(p: MailPosture) -> str:
    out = [f"[MAILCHECK] {p.domain} — grade {p.grade}"]
    out.append(f"  SPF:    {p.spf_policy or 'absent'}")
    out.append(f"  DMARC:  {p.dmarc_policy}" + (f" (pct={p.dmarc_pct})" if p.dmarc_pct is not None else ""))
    out.append(f"  DKIM:   {'present' if p.dkim else 'not found'}")
    out.append(f"  DNSSEC: {'enabled' if p.dnssec else 'off'}")
    if p.findings:
        out.append("  Findings:")
        out.extend(f"    - {f}" for f in p.findings)
    return "\n".join(out)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-mailcheck",
        description="Grade a domain's mail-authentication posture (SPF/DMARC/DKIM/DNSSEC).")
    ap.add_argument("domain", help="the apex domain to assess, e.g. example.com")
    args = ap.parse_args(argv)
    posture = asyncio.run(assess(args.domain))
    print(render(posture))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
