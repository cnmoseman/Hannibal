# Registry endpoints & per-TLD quirks

All fetched passively via `WebFetch`. Replace `<D>` with the domain, `<IP>` with the IP.
When a TLD isn't listed, get its RDAP base from the IANA bootstrap:
`https://data.iana.org/rdap/dns.json` (JSON mapping every TLD → its RDAP server URL).

## Finding the authoritative WHOIS server of record (for manual re-verification)
Always tell the user *which server* a fact came from so they can re-check it themselves.
- Every **RDAP** response has a **`port43`** field = the WHOIS server of record for that
  object (e.g. `whois.verisign-grs.com`, `whois.centralnic.com`, `whois.nic.cz`). Capture
  it. The RDAP response also has `links[]` (self/related) and often a **registrar RDAP**
  referral — the registrar holds the fullest record.
- Manual verification the user can run:
  - `whois <domain>` from any shell (uses the registry→registrar WHOIS chain), or
  - the registry RDAP URL in a browser (the exact URLs in the tables below), or
  - `whois -h <port43-server> <domain>` to hit the exact server of record.
- The order of authority: **registry RDAP/WHOIS** (definitive for existence + registrar +
  status) → **registrar RDAP/WHOIS** (fullest registrant, when not redacted) →
  third-party mirrors (`api.whois.vu`, `ipinfo.io`) = convenience, **not** authoritative.
- For IPs, the server of record is the **RIR** (ARIN/RIPE/APNIC/LACNIC/AFRINIC) RDAP/whois,
  not ipinfo.

## DNS over HTTPS (any name, any type)
- `https://dns.google/resolve?name=<D>&type=A`  (also AAAA, NS, MX, TXT, SOA, CNAME, PTR)
- Alt resolver (cross-check): `https://cloudflare-dns.com/dns-query?name=<D>&type=A`
  (Cloudflare requires the header `accept: application/dns-json`; dns.google needs no header).
- Read `Status`: **0** = NOERROR (name exists), **3** = NXDOMAIN (name not in zone).
- `Answer[]` = the records. `Authority[]` with an SOA = referral/NODATA; check whether
  the SOA name is the **TLD** (→ likely unregistered) or the **domain itself** (→ exists,
  no record of that type here).

## gTLD registry RDAP (authoritative)
| TLD | RDAP domain URL | Notes |
|-----|-----------------|-------|
| .com / .net | `https://rdap.verisign.com/com/v1/domain/<D>` (`/net/v1/` for .net) | Registry = Verisign. **404 = unregistered.** Thin registry: registrant may come from the registrar's RDAP referral. |
| .org | `https://rdap.publicinterestregistry.org/rdap/domain/<D>` | |
| .info | `https://rdap.identitydigital.services/rdap/domain/<D>` | (Identity Digital / Donuts) |
| CentralNic pseudo-TLDs (`.com.de`, `.us.com`, `.eu.com`, `.uk.com`, `.de.com`, `.gb.net`, `.us.org`, ...) | `https://rdap.centralnic.com/<zone>/domain/<D>` e.g. `.../com.de/domain/example.com.de` | `.com.de` etc. are **private second-level namespaces sold by CentralNic**, NOT official ccTLDs. Registrant often GDPR-redacted. |
| Generic new gTLDs (.app, .dev, .cloud, ...) | look up in IANA bootstrap | Most redact registrant (GDPR). |

## ccTLD registry RDAP (confirmed working / quirks)
| ccTLD | RDAP domain URL | Registry | Quirk |
|-------|-----------------|----------|-------|
| .cz | `https://rdap.nic.cz/domain/<D>` | CZ.NIC | Shows contact **handles** (e.g. `PETRNOVAK`); may show registrant person + admin org. Look up a handle: `https://rdap.nic.cz/entity/<HANDLE>`. |
| .no | `https://rdap.norid.no/domain/<D>` | Norid | **Redacts holder name** (esp. private holders). Shows registrar, dates, NS. Pivot to infra fingerprint. |
| .fi | RDAP unreliable via `rdap.fi` (may 404) | Traficom | Restrictive WHOIS; `api.whois.vu` often returns empty. **Lean on DNS + ASN fingerprint.** Get base from IANA bootstrap if needed. |
| .se / .nu | `https://rdap.iis.se/domain/<D>` | IIS | Swedish registry. |
| .uk | (no open RDAP; use `https://www.nominet.uk` WHOIS) | Nominet | Individuals redacted; orgs shown if opted in. |
| .de | very limited (DENIC shows almost nothing) | DENIC | Use DNS + ASN; registrant essentially never public. |

**Rule for any ccTLD:** if the registry redacts the holder, that is expected — switch
to the **infrastructure fingerprint** (NS ASN, hosting/mail ASN, SPF includes, rDNS).
Redaction never means "no owner".

## WHOIS mirror / enrichment (second source + parsing)
- `https://api.whois.vu/?q=<D>` — JSON with parsed fields + raw `whois` text.
  - `.com/.net`: full data incl. registrant when the registrar publishes it.
  - `.cz`: enriches with `admin_org` / `admin_name` (useful — RDAP may omit).
  - `.no`: partial (handles only).
  - `.fi`: often empty `whois` → rely on DNS/ASN.
  - **Middleman caveat:** third-party service; always note it and cross-check the
    authoritative registry RDAP. If it and RDAP disagree, trust the registry RDAP.
- `https://www.whois.com/whois/<D>` — human page; frequently behind a bot/CAPTCHA when
  fetched → don't depend on it.
- `https://rdap.org/domain/<D>` — RDAP bootstrap redirector; often **403** via WebFetch.
  Prefer the direct registry RDAP URLs above.

## IP / ASN ownership
- `https://ipinfo.io/<IP>/json` → `org` = `"AS#### <name>"`, `hostname` = PTR, geo.
  Unauthenticated: rate-limited, and `org` is ipinfo's interpretation (good but not the
  RIR record of record).
- Authoritative RIR: `https://rdap.arin.net/registry/ip/<IP>` — ARIN answers or
  **redirects** to the owning RIR (RIPE `rdap.db.ripe.net`, APNIC, LACNIC, AFRINIC).
  Cross-host redirects are returned to you; call again with the redirect URL. Read
  `name` (netname), `entities[]` (org), and the CIDR (`startAddress`/`endAddress`).
- ASN detail (passive): `https://bgp.he.net/AS<number>` (Hurricane Electric).
- Reverse DNS explicitly: reverse the octets + `.in-addr.arpa`, query `type=PTR`, e.g.
  `https://dns.google/resolve?name=63.2.0.192.in-addr.arpa&type=PTR` for 192.0.2.63.

## Distinguishing owner-ASN from host-ASN (critical)
- **Owner ASN**: the ASN `name`/`org` literally contains the company
  (e.g. `AS64496 Nordwave Technologies Inc`, `AS64499 Nordwave Finland GTO Data center
  services`, `AS64498` in Nordwave Sweden's 198.51.100.0/24). → company-owned infra (Tier 2).
- **Host ASN**: AWS (`AS16509`), Cloudflare (`AS13335`), Akamai, Google, Microsoft,
  OVH, a national telco (e.g. `AS64510 Examplenet Telecom`), shared hosters.
  → tells you the **host**, not the domain owner. Never attribute ownership to these.
