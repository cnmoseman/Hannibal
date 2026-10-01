"""People / organization OSINT — named humans tied to a domain.

Pure passive: queries SEC EDGAR (executives/directors from public filings) and
the ARIN Whois REST API (network point-of-contact records). Both are public,
keyless services and never contact the target itself. This mirrors what
leebaird/discover surfaces via its sec_people.py parser and ARIN POC lookups —
turning a bare domain into a list of named people with titles/phones/emails for
the social-engineering surface.
"""
from __future__ import annotations

import asyncio
import logging
import re

import httpx

from src.osint import audit_exec

log = logging.getLogger(__name__)

# SEC's fair-access policy REQUIRES a User-Agent of the form "Name email@domain"
# with a plausible email domain — anything else (browser UAs, localhost emails)
# gets a 403. See https://www.sec.gov/os/webmaster-faq#developers
_SEC_HEADERS = {
    "User-Agent": "Hannibal OSINT Tool research@example.com",
    "Accept-Encoding": "gzip, deflate",
}
_DATA_SEC_HEADERS = _SEC_HEADERS
_ARIN_HEADERS = {"Accept": "application/json"}
_TIMEOUT = httpx.Timeout(20.0)


def _host_of(target: str) -> str:
    return target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()


def _company_guess(target: str) -> str:
    """Rough company name from a domain (the label before the TLD)."""
    host = _host_of(target)
    parts = host.split(".")
    return parts[-2] if len(parts) >= 2 else host


def _v(x) -> str:
    """ARIN/SEC JSON wraps scalar values as {'$': 'value'}; unwrap defensively."""
    if isinstance(x, dict):
        return str(x.get("$", "")).strip()
    if isinstance(x, str):
        return x.strip()
    return ""


def _as_list(v) -> list:
    if isinstance(v, list):
        return v
    if v is None:
        return []
    return [v]


# ── SEC EDGAR (executives / directors via Form 4 insider filings) ─────────────


async def _sec_cik(client: httpx.AsyncClient, company: str) -> tuple[str, str]:
    """Resolve a company name → (CIK, official title) via SEC's ticker index."""
    try:
        r = await client.get(
            "https://www.sec.gov/files/company_tickers.json",
            headers=_SEC_HEADERS, timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return ("", "")
        data = r.json()
    except Exception:
        return ("", "")
    company_l = company.lower()
    best: tuple[str, str] | None = None
    rows = data.values() if isinstance(data, dict) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title", "")).strip()
        if not title:
            continue
        # Require the domain word as a whole token in the company title — avoids
        # "apple" matching "Pineapple Inc".
        if re.search(rf"\b{re.escape(company_l)}\b", title.lower()):
            cik = str(row.get("cik_str", "")).strip()
            # Prefer the shortest title (closest to an exact company match).
            if best is None or len(title) < len(best[1]):
                best = (cik, title)
    return best or ("", "")


async def _sec_form4_people(client: httpx.AsyncClient, cik: str, limit: int = 12) -> list[dict]:
    """Extract insider names + titles from a company's recent Form 4 filings.

    Form 4 (statement of changes in beneficial ownership) is filed by officers,
    directors and 10% owners. Its XML carries the reporting person's name and
    role — a structured, reliable source of named leadership."""
    cik_padded = cik.zfill(10)
    try:
        r = await client.get(
            f"https://data.sec.gov/submissions/CIK{cik_padded}.json",
            headers=_DATA_SEC_HEADERS, timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return []
        recent = (r.json().get("filings") or {}).get("recent") or {}
    except Exception:
        return []

    forms = recent.get("form") or []
    accns = recent.get("accessionNumber") or []
    docs = recent.get("primaryDocument") or []
    dates = recent.get("filingDate") or []

    targets: list[tuple[str, str, str]] = []
    for i, form in enumerate(forms):
        if form in ("4", "4/A") and i < len(accns) and i < len(docs):
            targets.append((accns[i], docs[i], dates[i] if i < len(dates) else ""))
        if len(targets) >= limit:
            break
    if not targets:
        return []

    cik_int = str(int(cik))
    sem = asyncio.Semaphore(5)

    async def fetch(accn: str, doc: str, date: str):
        accn_nodash = accn.replace("-", "")
        # primaryDocument is usually the XSL-rendered HTML (e.g. "xslF345X06/form4.xml");
        # strip that prefix to fetch the raw XML, which carries the <rptOwner*> tags.
        doc = re.sub(r"^xsl[^/]*/", "", doc)
        url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{accn_nodash}/{doc}"
        async with sem:
            try:
                rr = await client.get(url, headers=_SEC_HEADERS, timeout=_TIMEOUT)
                if rr.status_code != 200:
                    return None
                xml = rr.text
            except Exception:
                return None
        m = re.search(r"<rptOwnerName>\s*(.*?)\s*</rptOwnerName>", xml, re.I | re.S)
        if not m:
            return None
        name = re.sub(r"\s+", " ", m.group(1)).strip()
        if not name:
            return None
        tm = re.search(r"<officerTitle>\s*(.*?)\s*</officerTitle>", xml, re.I | re.S)
        title = re.sub(r"\s+", " ", tm.group(1)).strip() if tm else ""
        if not title:
            roles = []
            if re.search(r"<isDirector>\s*(1|true)\s*</isDirector>", xml, re.I):
                roles.append("Director")
            if re.search(r"<isOfficer>\s*(1|true)\s*</isOfficer>", xml, re.I):
                roles.append("Officer")
            if re.search(r"<isTenPercentOwner>\s*(1|true)\s*</isTenPercentOwner>", xml, re.I):
                roles.append("10% owner")
            title = ", ".join(roles)
        return {"name": name, "title": title, "date": date}

    results = await asyncio.gather(*[fetch(a, d, dt) for a, d, dt in targets])
    people: dict[str, dict] = {}
    for p in results:
        if not p:
            continue
        key = p["name"].lower()
        # Keep the first occurrence, but upgrade if a later filing names a title.
        if key not in people or (not people[key]["title"] and p["title"]):
            people[key] = p
    return list(people.values())


# ── ARIN Whois REST API (network point-of-contact records) ────────────────────


_POC_FN = {"AD": "Admin", "AB": "Abuse", "T": "Tech", "N": "NOC", "DA": "DNS Admin"}


async def _arin_pocs(client: httpx.AsyncClient, ip: str) -> tuple[str, list[dict]]:
    """ARIN network POCs (name/title/company/phone/email) for an IP's org."""
    try:
        r = await client.get(
            f"https://whois.arin.net/rest/ip/{ip}.json",
            headers=_ARIN_HEADERS, timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return ("", [])
        net = (r.json() or {}).get("net") or {}
    except Exception:
        return ("", [])

    ref = net.get("orgRef") or net.get("customerRef") or {}
    handle = ref.get("@handle", "") if isinstance(ref, dict) else ""
    org_name = ref.get("@name", "") if isinstance(ref, dict) else ""
    if not handle:
        return (org_name, [])

    try:
        r2 = await client.get(
            f"https://whois.arin.net/rest/org/{handle}/pocs.json",
            headers=_ARIN_HEADERS, timeout=_TIMEOUT,
        )
        if r2.status_code != 200:
            return (org_name, [])
        pocs_blob = (r2.json() or {}).get("pocs") or {}
    except Exception:
        return (org_name, [])

    handles: list[tuple[str, str]] = []
    for ref in _as_list(pocs_blob.get("pocLinkRef")):
        if isinstance(ref, dict) and ref.get("@handle"):
            handles.append((ref["@handle"], ref.get("@function", "")))

    sem = asyncio.Semaphore(4)

    async def fetch(h: str, fn: str):
        async with sem:
            try:
                rr = await client.get(
                    f"https://whois.arin.net/rest/poc/{h}.json",
                    headers=_ARIN_HEADERS, timeout=_TIMEOUT,
                )
                if rr.status_code != 200:
                    return None
                poc = (rr.json() or {}).get("poc") or {}
            except Exception:
                return None
        first = _v(poc.get("firstName"))
        last = _v(poc.get("lastName"))
        company = _v(poc.get("companyName"))
        name = " ".join(x for x in (first, last) if x).strip()
        phones = [_v((p or {}).get("number")) for p in _as_list((poc.get("phones") or {}).get("phone"))]
        phones = [p for p in phones if p][:2]
        emails = [_v(e) for e in _as_list((poc.get("emails") or {}).get("email"))]
        emails = [e for e in emails if e][:2]
        # A people list is named individuals, not role mailboxes. Drop POCs with no real
        # person name (abuse@/noc@/tech@ role accounts) — matches leebaird/discover, which
        # filters generic-function contacts out of its names list. A named person serving
        # as the Tech/Admin contact is still kept (they have a name).
        if not name:
            return None
        return {
            "name": name,
            "title": _POC_FN.get(fn, fn),
            "company": company, "phones": phones, "emails": emails,
        }

    pocs = [p for p in await asyncio.gather(*[fetch(h, fn) for h, fn in handles[:8]]) if p]
    return (org_name, pocs)


# ── Public entry point ────────────────────────────────────────────────────────


# ── Employee enumeration: LinkedIn (Bing-scraped) + email permutation ─────────
# Mirrors what leebaird/discover gets from CrossLinked — scrape LinkedIn profile
# TITLES out of a search engine (no login, never touches LinkedIn auth), extract
# names, then permute likely corporate emails from the org's format.

import html as _html_mod

_TAG_RE = re.compile(r"<[^>]+>")
_H2_RE = re.compile(r"<h2[^>]*>(.*?)</h2>", re.I | re.S)
_A_RE = re.compile(r"<a[^>]*>(.*?)</a>", re.I | re.S)   # DuckDuckGo result links
_NAME_RE = re.compile(r"^[A-Z][A-Za-z'’.\-]+(?:\s+[A-Z][A-Za-z'’.\-]+){1,3}$")

# Common corporate email formats (label, builder(first, last) -> local-part).
_EMAIL_FORMATS: list[tuple[str, "callable"]] = [
    ("{first}.{last}", lambda f, l: f"{f}.{l}"),
    ("{f}{last}", lambda f, l: f"{f[0]}{l}"),
    ("{first}{last}", lambda f, l: f"{f}{l}"),
    ("{first}_{last}", lambda f, l: f"{f}_{l}"),
    ("{f}.{last}", lambda f, l: f"{f[0]}.{l}"),
    ("{last}{f}", lambda f, l: f"{l}{f[0]}"),
    ("{first}", lambda f, l: f"{f}"),
]


def _split_name(name: str) -> tuple[str, str]:
    parts = [p for p in re.split(r"\s+", (name or "").strip()) if p]
    if len(parts) < 2:
        return ("", "")
    clean = lambda s: re.sub(r"[^a-z]", "", s.lower())
    return (clean(parts[0]), clean(parts[-1]))


def _infer_email_format(harvested: list[str], people: list[dict], domain: str):
    """Pick the org's email format. Best: match a harvested email's local-part to a
    known person's name; else shape-heuristic; else the common default."""
    locals_ = {e.split("@")[0].lower() for e in harvested
               if "@" in e and e.split("@", 1)[1].lower() == domain.lower()}
    for p in people:
        f, l = _split_name(p.get("name", ""))
        if not (f and l):
            continue
        for label, fn in _EMAIL_FORMATS:
            if fn(f, l) in locals_:
                return fn, f"{label} (inferred from harvested emails)"
    for lp in locals_:
        if "." in lp and lp.replace(".", "").isalpha():
            return _EMAIL_FORMATS[0][1], f"{_EMAIL_FORMATS[0][0]} (from harvested email shape)"
    return _EMAIL_FORMATS[0][1], f"{_EMAIL_FORMATS[0][0]} (common-format guess)"


def _parse_serp_linkedin(html_text: str) -> list[tuple[str, str]]:
    """Pull (name, title) pairs out of search-result titles pointing at LinkedIn
    profiles. Works on both Bing (<h2>) and DuckDuckGo (<a> result links) markup."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in _H2_RE.findall(html_text) + _A_RE.findall(html_text):
        text = _html_mod.unescape(_TAG_RE.sub("", raw)).strip()
        if "linkedin" not in text.lower():   # only real LinkedIn profile results
            continue
        core = re.split(r"\s*[|\-–—]\s*LinkedIn", text, maxsplit=1, flags=re.I)[0].strip()
        if not core:
            continue
        parts = re.split(r"\s+[-–—]\s+", core, maxsplit=1)
        name = parts[0].strip()
        title = parts[1].strip()[:80] if len(parts) > 1 else ""
        if _NAME_RE.match(name) and 2 <= len(name.split()) <= 4 and name.lower() not in seen:
            seen.add(name.lower())
            out.append((name, title))
    return out


# Back-compat alias — older callers/tests reference the Bing-specific name.
_parse_bing_linkedin = _parse_serp_linkedin


async def linkedin_people(company: str, domain: str, harvested: list[str] | None = None,
                          max_pages: int = 5, *, verify_emails: bool = False,
                          smtp_probe: bool = False) -> dict:
    """Scrape LinkedIn profile titles across search engines (Bing + DuckDuckGo) for
    `company`, then permute candidate work emails from the inferred format. Search-
    engine scraping only (no LinkedIn login). Best-effort — brittle by nature.

    When *verify_emails* is set, the permuted ``candidate`` rows are run through
    ``verify_people_emails`` (opt-in *smtp_probe*) before returning, upgrading the
    ones whose domain has MX (and, in SMTP mode, a live RCPT) to ``verified``."""
    from src.osint.http_client import async_client, jitter
    query = f'site:linkedin.com/in "{company}"'
    people: list[dict] = []
    seen: set[str] = set()
    errors: list[str] = []

    def _add(pairs: list[tuple[str, str]]) -> int:
        n = 0
        for name, title in pairs:
            k = name.lower()
            if k in seen:
                continue
            seen.add(k); n += 1
            people.append({"name": name, "title": title, "source": "LinkedIn"})
        return n

    async with async_client(timeout=httpx.Timeout(15.0), follow_redirects=True) as client:
        # Bing — paginated (10/page); stop when a page adds nothing new.
        try:
            for page in range(max_pages):
                r = await client.get("https://www.bing.com/search",
                                     params={"q": query, "first": page * 10 + 1})
                if r.status_code != 200 or _add(_parse_serp_linkedin(r.text)) == 0:
                    break
                await jitter(0.8, 1.8)
        except Exception as exc:
            errors.append(f"bing: {str(exc)[:60]}")
        # DuckDuckGo HTML endpoint — a second engine with different index coverage.
        try:
            for page in range(max_pages):
                r = await client.get("https://html.duckduckgo.com/html/",
                                     params={"q": query, "s": str(page * 30)})
                if r.status_code != 200 or _add(_parse_serp_linkedin(r.text)) == 0:
                    break
                await jitter(0.8, 1.8)
        except Exception as exc:
            errors.append(f"ddg: {str(exc)[:60]}")

    error = "; ".join(errors)
    fmt_fn, fmt_label = _infer_email_format(harvested or [], people, domain)
    for p in people:
        f, l = _split_name(p["name"])
        if f and l:
            p["email"] = f"{fmt_fn(f, l)}@{domain}".lower()
            p["emails"] = [p["email"]]
            p["email_status"] = "candidate"
    if verify_emails:
        await verify_people_emails(people, smtp_probe=smtp_probe)
    return {"source": "LinkedIn", "people": people, "count": len(people),
            "email_format": fmt_label, "error": error}


async def hunter_people(domain: str) -> dict:
    """Hunter.io domain-search — the reliable source (name+title+email). Key-gated:
    a no-op unless a `hunter_api_key` is configured. This is the clean hook."""
    from src.osint.breach import _load_creds
    import os
    key = _load_creds().get("hunter_api_key") or os.environ.get("HUNTER_API_KEY", "")
    if not key:
        return {"source": "Hunter.io", "configured": False, "people": []}
    try:
        await audit_exec.record_api_call("hunter", "https://api.hunter.io/v2/domain-search", target=domain)
        async with httpx.AsyncClient() as client:
            r = await client.get("https://api.hunter.io/v2/domain-search",
                                 params={"domain": domain, "api_key": key, "limit": 100},
                                 timeout=_TIMEOUT)
        if r.status_code != 200:
            return {"source": "Hunter.io", "configured": True, "people": [], "error": f"HTTP {r.status_code}"}
        data = r.json().get("data", {}) or {}
        people = []
        for e in data.get("emails", []) or []:
            name = f"{e.get('first_name') or ''} {e.get('last_name') or ''}".strip()
            if not name:
                continue
            people.append({"name": name, "title": e.get("position") or "",
                           "email": e.get("value"), "emails": [e.get("value")],
                           "email_status": "confirmed", "source": "Hunter.io"})
        return {"source": "Hunter.io", "configured": True, "people": people,
                "count": len(people), "pattern": data.get("pattern")}
    except Exception as exc:
        return {"source": "Hunter.io", "configured": True, "people": [], "error": str(exc)[:100]}


async def _resolve_mx(domain: str) -> list[str]:
    """Best-effort MX host list for *domain* (preference order) via dnspython.
    Returns [] on any failure — mirrors takeover._default_resolve_cname."""
    try:
        import dns.resolver  # type: ignore

        def _q() -> list[str]:
            try:
                ans = dns.resolver.resolve(domain, "MX")
                recs = sorted(ans, key=lambda r: getattr(r, "preference", 0))
                return [str(r.exchange).rstrip(".") for r in recs if str(r.exchange).strip()]
            except Exception:
                return []

        return await asyncio.to_thread(_q)
    except Exception:
        return []


def _smtp_rcpt_probe(mx_hosts: list[str], email: str) -> bool:
    """Best-effort SMTP RCPT-TO probe against the first reachable MX. Active-ish:
    it opens TCP/25 and issues MAIL/RCPT but never DATA, so it is opt-in only.
    True only on a 2xx RCPT reply; False on any failure/rejection."""
    import smtplib
    for host in mx_hosts[:2]:
        try:
            srv = smtplib.SMTP(host, 25, timeout=8)
            try:
                srv.ehlo_or_helo_if_needed()
                srv.mail("verify@example.com")
                code, _ = srv.rcpt(email)
                return 200 <= int(code) < 300
            finally:
                try:
                    srv.quit()
                except Exception:
                    pass
        except Exception:
            continue
    return False


async def verify_people_emails(people: list[dict], *, smtp_probe: bool = False,
                               resolve_mx=None, smtp_rcpt=None) -> dict:
    """Passive-by-default MX (opt-in SMTP RCPT) verifier for candidate emails.

    For each row whose ``email_status == 'candidate'`` (permuted by
    ``linkedin_people``) this resolves the email domain's MX records; on success it
    attaches ``mx_ok`` and UPGRADES the status to the new ``'verified'`` state. When
    *smtp_probe* is set it additionally attempts a best-effort SMTP RCPT-TO against
    the domain's MX and attaches ``smtp_ok`` — and then requires that probe to pass
    before upgrading (a stricter, active-ish check).

    Authoritative ``'confirmed'`` rows (Hunter.io) and rows with no ``email_status``
    (SEC/ARIN POCs) are left untouched. Passive by default because MX is a plain DNS
    lookup that never contacts the target; the SMTP RCPT probe makes real TCP/25
    contact, hence it is opt-in. Audited like the other network calls and, like the
    rest of this module, never raises. *resolve_mx*/*smtp_rcpt* are injectable for
    testing (default to dnspython / smtplib)."""
    resolve_mx = resolve_mx or _resolve_mx
    upgraded = 0
    checked = 0
    mx_cache: dict[str, list[str]] = {}
    try:
        for p in people or []:
            try:
                if (p.get("email_status") or "") != "candidate":
                    continue  # 'confirmed' (Hunter) + no-status (SEC/ARIN): untouched
                email = (p.get("email") or (p.get("emails") or [""])[0] or "").strip().lower()
                domain = email.split("@", 1)[1] if "@" in email else ""
                if not domain:
                    continue
                checked += 1
                if domain not in mx_cache:
                    try:
                        await audit_exec.record_api_call("mxverify", f"dns:MX/{domain}", target=domain)
                        mx_cache[domain] = list(await resolve_mx(domain) or [])
                    except Exception:
                        mx_cache[domain] = []
                mx = mx_cache[domain]
                mx_ok = bool(mx)
                p["mx_ok"] = mx_ok

                smtp_ok = None
                if smtp_probe and mx_ok:
                    try:
                        await audit_exec.record_api_call("smtpverify", f"smtp:RCPT/{domain}", target=domain)
                        if smtp_rcpt is not None:
                            smtp_ok = bool(smtp_rcpt(mx, email))
                        else:
                            smtp_ok = bool(await asyncio.to_thread(_smtp_rcpt_probe, mx, email))
                    except Exception:
                        smtp_ok = None
                    p["smtp_ok"] = smtp_ok

                # Upgrade rule: MX must resolve; when the SMTP probe ran it must also
                # pass. Anything short of that leaves the row a 'candidate'.
                verified = mx_ok and (smtp_ok is True if smtp_probe else True)
                if verified:
                    p["email_status"] = "verified"
                    upgraded += 1
            except Exception:
                log.debug("email verify failed for a row", exc_info=True)
                continue
    except Exception:
        log.debug("verify_people_emails aborted", exc_info=True)
    return {"checked": checked, "verified": upgraded}


async def people_osint(target: str, *, ip: str | None = None,
                       verify_emails: bool = False,
                       smtp_probe: bool = False) -> dict:
    """Aggregate named people tied to a domain from SEC EDGAR + ARIN. Passive.

    ``ip`` lets a caller pass a pre-resolved IP (run_passive resolves the target
    once and threads it into every check) to avoid re-resolving; when None the
    target is resolved here for standalone use.

    When *verify_emails* is set, run ``verify_people_emails`` over the aggregated
    rows before returning (SEC/ARIN rows carry no ``email_status`` so they are left
    untouched; the flag exists so a caller merging candidate rows in can opt in)."""
    company = _company_guess(target)
    people: list[dict] = []
    sources: dict[str, str] = {}
    matched_company = ""
    cik = ""
    org_name = ""

    async with httpx.AsyncClient(follow_redirects=True) as client:
        # SEC EDGAR — executives / directors via Form 4 filings.
        try:
            cik, matched_company = await _sec_cik(client, company)
            if cik:
                insiders = await _sec_form4_people(client, cik)
                for p in insiders:
                    people.append({**p, "source": "SEC EDGAR"})
                sources["sec"] = "ok" if insiders else "company matched, no insiders parsed"
            else:
                sources["sec"] = "no SEC company match"
        except Exception as exc:
            log.warning("SEC EDGAR lookup failed: %s", exc)
            sources["sec"] = f"error: {str(exc)[:60]}"

        # ARIN — network point-of-contact records for the org owning the IP.
        # Resolve here only for standalone callers; run_passive threads a
        # pre-resolved IP in to avoid re-resolving the same target. Use the one
        # shared bounded/off-loop resolver so this path gets the same timeout +
        # dedicated DNS pool (no unbounded blocking on the shared executor).
        if ip is None:
            from src.osint.passive import _resolve_ip_async
            ip = await _resolve_ip_async(target)
        if ip:
            try:
                org_name, pocs = await _arin_pocs(client, ip)
                for p in pocs:
                    people.append({**p, "source": "ARIN"})
                sources["arin"] = "ok" if pocs else "no public POCs"
            except Exception as exc:
                log.warning("ARIN POC lookup failed: %s", exc)
                sources["arin"] = f"error: {str(exc)[:60]}"
        else:
            sources["arin"] = "target did not resolve to an IP"

    # Dedupe by (name, source); drop anonymous rows.
    seen: set[tuple[str, str]] = set()
    deduped: list[dict] = []
    for p in people:
        name = (p.get("name") or "").strip()
        if not name or name == "(role account)" and not p.get("emails"):
            continue
        key = (name.lower(), p.get("source", ""))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(p)

    if verify_emails:
        await verify_people_emails(deduped, smtp_probe=smtp_probe)

    return {
        "company": matched_company, "cik": cik, "org": org_name,
        "people": deduped, "count": len(deduped), "sources": sources,
    }
