# Advanced pivots — deeper attribution techniques

Use these when the basic WHOIS/RDAP + DNS + ASN pass is inconclusive (usually because
the registrant is redacted) or when the task is to map a whole portfolio. Each entry
notes whether it is **passive** (safe, no contact with the target) or **active /
third-party** (needs a scanning dataset, or a fetch that touches the target and thus
requires user authorization under Rule 1).

## 1. Certificate Transparency (CT) logs — PASSIVE, highest value — RUN EVERY TIME
Every publicly-trusted TLS cert is logged to public CT logs (RFC 9162). This is
independent of WHOIS, gives the subdomain inventory, and frequently cracks a redacted
domain. **Run it on every attribution, not just redacted ones.**

Endpoints:
- All certs for a name (+ its subdomains): `https://crt.sh/?q=<domain>&output=json`
- Subdomains via wildcard: `https://crt.sh/?q=%25.<domain>&output=json`
- **Reverse by organization:** `https://crt.sh/?O=<org+name>&output=json` — every cert
  whose **subject** Organization matches. Portfolio pivot.
- **Fallback (crt.sh 503s often):** Cert Spotter (free, no key) —
  `https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names&expand=issuer`.
  Other options: Censys, Google CT search, Certificate Search on SecurityTrails (keys).

What to read — and a critical distinction:
- **SANs (`name_value` / Cert Spotter `dns_names`):** all covered hostnames → subdomains
  that may never have been in public DNS (staging, internal, dev). Fingerprint each
  (resolve → ASN). A subdomain that contains the company name is itself an owner signal.
- **Cross-domain SAN pivots:** one cert covering the target **and** another domain links
  them (e.g. a `novacore.com.de` cert also carrying `www.novacore.se`). Record each.
- **Issuer vs Subject organization — do not confuse them:**
  - `issuer_name` (crt.sh) / `expand=issuer` (Cert Spotter) = the **CA**
    (Sectigo/DigiCert/Entrust/Let's Encrypt). **This is NOT the owner.** Never report the
    issuer org as the owner.
  - The **subject** `O=` (subscriber's verified org) is the owner signal, on **OV/EV**
    certs only. **crt.sh's list JSON does not include subject O=** — open the specific
    cert to read it: `https://crt.sh/?id=<id>` (append `&output=json`) and inspect the
    subject. The `?O=<org>` search is the way to query *by* subject org.
  - **DV certs** (Let's Encrypt, ZeroSSL, Google Trust `WE1`/`WR3`) carry **no** subject
    O= — absence proves nothing. Practical rule: if OV/EV certs exist in the history,
    open one to try to recover a CA-verified owner (Tier 2, near Tier 1); if all-DV, CT
    still gives subdomains + pivots, just no owner name.
- **Issuance timing:** a cert issued before WHOIS redaction can preserve the old
  identity; CT is a historical archive, so old OV certs are worth opening.
- Caveats: crt.sh is slow/503s (retry, then Cert Spotter); CT only sees names that ever
  got a public cert; wildcard certs (`*.domain`) hide the specific subdomains behind them.

## 2. DMARC / DKIM / BIMI — PASSIVE, strong mail-operator signal
- **DMARC:** `dns.google/resolve?name=_dmarc.<domain>&type=TXT`. Read
  `rua=mailto:<addr>` (aggregate reports) and `ruf=mailto:<addr>` (forensic). The domain
  those addresses live on is usually the **operator** — either the company itself
  (`rua=mailto:dmarc@company.com`) or its DMARC vendor's per-tenant address. Tier 2/3.
  `p=`/`sp=` policy is context (quarantine/reject ⇒ a managed, real domain).
- **DKIM:** `<selector>._domainkey.<domain>` TXT. Selectors are guessy — try `default`,
  `google` (Workspace), `selector1`/`selector2` (Microsoft 365), `s1`/`s2`, `k1`
  (Mailchimp/Mandrill), `mte`/`smtp`. Confirms the mail platform; the key's presence
  ties the domain to that platform's tenant.
- **BIMI:** `default._bimi.<domain>` TXT → a logo URL and often a **VMC** (Verified Mark
  Certificate) that carries a legally-verified organization — redaction-proof owner
  signal when present (rare but decisive).

## 3. Reverse-WHOIS — find the portfolio from a confirmed identity — PASSIVE/third-party
Given a **confirmed** registrant org or email, enumerate every other domain that entity
registered:
- `https://viewdns.info/reversewhois/?q=<org-or-email>` (free tier limited; HTML — parse
  it; the API needs a key).
- WhoisXML / WhoisFreaks Reverse WHOIS APIs (paid keys) for completeness + history.
- crt.sh `?O=<org>` (section 1) is a free reverse-by-organization pivot via certs.
- Guardrail: reverse-WHOIS keys on a string; a generic org name ("IT Services") yields
  false matches. Confirm each returned domain back through the evidence tiers.

## 4. Historical / passive DNS — PASSIVE/third-party (usually needs a key)
State changes over time; the current record may hide what history reveals.
- **Historical WHOIS** can show the registrant **before** GDPR/agent redaction was
  applied — sometimes the single best owner evidence for an old domain.
- **Passive DNS** (SecurityTrails, DNSDB/Farsight, Validin, Silent Push) shows every IP a
  name ever resolved to and every name that ever pointed at an IP — the backbone of
  infrastructure pivoting and reverse-IP. Most require an API key/free tier.
- Use to: catch pre-redaction identity, see registrar/NS changes (acquisition trails),
  and map co-hosted domains that current DNS no longer shows.

## 5. Reverse-IP / co-hosted domains — third-party dataset
"What else is on this IP?" needs a passive reverse-IP source (SecurityTrails, ViewDNS
reverse-IP, Validin, Shodan). **Only meaningful on a company-owned IP/ASN** — on shared
cloud/CDN IPs the co-hosted list is unrelated tenants (false positives). Never port-scan
the IP to derive this.

## 6. Favicon hash (MMH3) & web-tech pivots — ACTIVE to seed, PASSIVE to search
- A site's favicon MurmurHash3 hash is indexed by internet scanners. Given a hash, you
  can list **every host serving the same favicon** via `Shodan http.favicon.hash:<hash>`,
  `FOFA icon_hash="<hash>"`, or Censys — powerful for finding a company's other assets
  and for catching **phishing/impersonation** clones that copied the favicon.
- Getting the hash from the target's favicon is an **active fetch** (touches the target)
  → requires user authorization under Rule 1. Searching existing scan data by a known
  hash is passive.
- Similar logic for HTML **tracking IDs** (Google Analytics `UA-`/`G-`, AdSense,
  New Relic, Hotjar) and response-header/JARM/JA4 TLS fingerprints: these are sticky
  across a single owner's properties. Reading them off the target is active; searching
  a third-party index (PublicWWW `publicwww.com`, BuiltWith, Shodan) for a known ID is
  passive. Prefer the passive index route unless the user authorizes an active fetch.

## 7. Registrar abuse contact — always present, even when registrant is redacted
RDAP/WHOIS always exposes the registrar's **abuse email/phone** (ICANN requirement).
It doesn't identify the owner, but for high-stakes real-world attribution it's the
documented, legitimate escalation path (abuse/legal request). Note it; don't rely on it
for the automated verdict.

## Where each technique fits the evidence tiers
- **CT O= (OV/EV), BIMI VMC org** → Tier 2, approaching Tier 1 (CA/authority-verified).
- **DMARC rua to a company domain, MX/DKIM on company infra** → Tier 2/3.
- **Reverse-WHOIS match on a confirmed org/email** → Tier 1-supporting (portfolio).
- **Historical WHOIS pre-redaction registrant** → Tier 1 (but timestamp it; ownership
  may have changed since).
- **Passive-DNS / reverse-IP co-hosting on company ASN** → Tier 2; on shared cloud → noise.
- **Favicon/tracking-ID matches** → Tier 3/4 (strong for *impersonation* clustering,
  weaker for legal ownership).

## Reminder
All of the above still obey the core rules: label observed vs inferred, don't call a
registrar or a cloud/CDN host the owner, corroborate before asserting, and prefer the
passive route — flag anything active and get authorization first.
