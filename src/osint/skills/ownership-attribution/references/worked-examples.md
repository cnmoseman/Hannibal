# Worked examples — full reasoning chains

Eight illustrative attributions (fictional company and domains used throughout; IP
ranges are RFC-5737 documentation ranges and ASNs are RFC-5398 documentation ASNs, so
nothing here points at a real entity). Each shows the evidence, the tier it maps to, and
the verdict. Study the **differences** between them — they cover every verdict type and
the traps.

First, a **reference profile** built from domains known-certain to belong to the company,
so the target can be compared against it. This is Step 0 of Procedure A in practice.

## Reference profile: Nordwave Technologies Inc (built from confirmed-owned domains)
- **Legal entities seen as registrants:** `Nordwave Technologies Inc` (HQ, Ottawa), and
  subsidiaries `Nordwave Sverige AB` (Sweden), `Nordwave IT Czech Republic s.r.o.`,
  `Nordwave Finland`, `Nordwave Suomi Oy`.
- **HQ address:** 200 Kanata Tech Park, Ottawa, Ontario, K2K 3E3, CA.
- **Role email / DNS-ops:** `dnsadmin@nordwave.com`, SOA responsible `dnsops.gto.nordwave.com`.
- **Brand-protection registrars:** MarkMonitor Inc. (IANA 292) for the HQ-managed
  portfolio; CSC Corporate Domains (IANA 299) for the Swedish entity. (Any large
  brand-protection registrar — MarkMonitor, CSC, and similar — is a corroborating
  signal, not proof; many firms use them.)
- **Nameservers:** `ns.nordwave.com`, `ns.nordwave.ca`, `ns1.skylinedns.com/.net/.org`
  (SkylineDNS vendor) for HQ; **`ns.novacore.net` / `ns1.novacore.net` / `ns2.novacore.net`**
  (legacy NovaCore) for the Nordic portfolio.
- **ASNs (company-owned IP space):** `AS64496 Nordwave Technologies Inc` (Ottawa,
  192.0.2.0/24), `AS64497` (US), `AS64498` (Sweden, 198.51.100.0/24),
  `AS64499 Nordwave Finland GTO Data center services`, `AS64500` (Netherlands),
  `AS64501` (France).
- **Company SPF-include domain:** `_spf-a.nordwave.com` (a.k.a. `spf-a.nordwave.com`).
- **Shared mail /24 seen across domains:** `203.0.113.0/24` (Nordwave Finland mail).
- **rDNS suffixes for Nordwave infra:** `*.novacore.net`, `*.novacorefi.net`, `*.novaplat.fi`.

Anything matching several of these is Nordwave infrastructure. Now the examples.

> Background used below: Nordwave acquired the Nordic IT firm **NovaCore** in 2012;
> NovaCore's legacy DNS (`novacore.net`) and mail (`novacorefi.net`) still run the
> Nordic portfolio. This mirrors how any acquirer inherits an acquired firm's infra.

---

## 1. nordwave365.com — VERDICT: Owned by Nordwave Technologies Inc — CONFIRMED (Tier 1)
- **Registrant (RDAP + whois mirror, agreeing):** org `Nordwave Technologies Inc`,
  address = the Ottawa HQ, email `dnsadmin@nordwave.com`. → **Tier 1, two sources.**
- Registrar MarkMonitor; NS `ns.nordwave.com`/`ns.nordwave.ca`/SkylineDNS; SOA
  `dnsops.gto.nordwave.com`; locked (clientDelete/Transfer/UpdateProhibited); DNSSEC on.
  → Tier 2/3 corroboration.
- SPF `v=spf1 include:spf.protection.outlook.com ip4:203.0.113.240 ... -all` → actively
  used for Microsoft 365 mail (the `203.0.113.x` = Nordwave Finland mail range).
- CT: certs are wildcard/apex only (`*.nordwave365.com`, `nordwave365.com`); OV history
  from Entrust/DigiCert — opening one would show subject O = `Nordwave Technologies Inc`.
- **Why confirmed:** named registrant, corroborated. Everything else agrees.
- Inferred (labeled): "365" + Outlook SPF ⇒ tied to a Microsoft 365 deployment;
  "actively used, not parked." (Inference from the SPF string, not proven.)

## 2. carevance.com — VERDICT: Owned by Nordwave (subsidiary Nordwave Sverige AB) — CONFIRMED (Tier 1)
- **Registrant:** org `Nordwave Sverige AB`, country SE. Named → **Tier 1.** Say the
  **subsidiary**, not just "Nordwave".
- Registrar **CSC Corporate Domains** (the Swedish-entity brand-protection registrar in
  the profile — note it differs from MarkMonitor; both are the company's, for different
  entities). NS `*.novacore.net`; DNS answered from `198.51.100.x` (Nordwave Sweden
  AS64498). → Tier 2/3.
- MX `carevancemail.carevance.com` (self-hosted mail); TXT `HEALTHID-validation_...`
  (a national healthcare eID/PKI token) + SPF. CT: wildcard-only certs. → actively used;
  **the health-PKI token ⇒ health/social-sector context** (context, not ownership).
- Inferred (labeled): "Carevance is the company's social-care case-management product" —
  a plausible read of the name + health token, **not** proven by the lookup. The lookup
  proves ownership + health-sector context only.

## 3. nordwave.com.de — VERDICT: Owned by Nordwave Technologies Inc — STRONG (Tier 2; registrant redacted)
- Registrant **redacted** (CentralNic/GDPR) → cannot quote a holder. **Not a dead end.**
- NS = `ns.nordwave.com`, `ns.nordwave.ca`, SkylineDNS; SOA `ns.nordwave.com` /
  `dnsops.gto.nordwave.com`; A record `192.0.2.63` → **`AS64496 Nordwave Technologies
  Inc`, Ottawa**; registrar MarkMonitor; SPF `v=spf1 -all` (no mail). → multiple Tier-2
  signals. CT shows a `control-m.nordwave.com.de` host (Entrust OV) — so **lightly used,
  not purely parked**.
- **Why strong not confirmed:** ownership is by infrastructure fingerprint (company's own
  NS + company's ASN + company's registrar), since the registrant name is hidden.
- Inferred (labeled): a **defensive brand-protection** registration (lookalike of
  nordwave.com). `.com.de` is a CentralNic private namespace, not an official German ccTLD.

## 4. novacore.com.de — VERDICT: Owned by Nordwave — STRONG (Tier 2) + acquisition lineage
- Same fingerprint as #3 (company NS, company ASN `192.0.2.63`, MarkMonitor, redacted
  holder).
- **Reasoning extra:** NovaCore was the firm **Nordwave acquired in 2012**; the domain
  was registered pre-acquisition and shows a **later ownership transfer** into Nordwave's
  portfolio → originally NovaCore's own defensive reg, consolidated after the deal. The
  registration timeline + transfer record supports the acquisition story (observed dates;
  the "why" is inference).
- **CT pivot (decisive corroboration):** an Entrust cert on `novacore.com.de` also
  carries the SAN **`www.novacore.se`** — one certificate covering both the lookalike and
  the acquired firm's real Swedish domain. Shared-SAN certs directly link domains.

## 5. datasynergi.no — VERDICT: Operated by Nordwave (Nordic) — STRONG (Tier 2; holder redacted)
- Norid **redacts the holder** → no quotable registrant. Registrar = a Norwegian hosting
  registrar = registrar, **not** owner.
- NS `ns.novacore.net`/`ns1`/`ns2.novacore.net` (company's NovaCore Nordic NS); DNS
  answered from `198.51.100.x` (Nordwave Sweden AS64498); SOA `dnsmaster.novacore.net`.
  → Tier 2.
- **Decisive signal — SPF:** `v=spf1 include:_spf.examplehost.no include:sendgrid.net
  include:_spf-a.nordwave.com ~all`. The embedded **`_spf-a.nordwave.com`** is the
  company's own SPF host → Nordwave's mail infrastructure is authorized to send as this
  domain. A third party can't do that. → strong Tier 2.
- CT: SANs reveal service hosts (`esb`, `webfiles`, `backend`, `portal`) — fingerprint
  each (they resolve into company ASN). Verdict is "operated by / runs on Nordwave infra"
  (not "owned by, confirmed") because the holder name is hidden — attribution by
  fingerprint, which here is very direct.
- Inferred (labeled): an old registration predating Nordwave's Nordic footprint ⇒ likely
  came in via the NovaCore acquisition. Name is a Norwegian product/entity.

## 6. novaplat.fi — VERDICT: Operated by Nordwave Finland — STRONG (Tier 2; registry hides holder)
- `.fi` WHOIS empty via the mirror; registry RDAP unavailable → **no registration data.**
  Pivot fully to infra.
- Apex A = **`127.0.0.1`** (loopback) → deliberate "no public apex website"; used for
  mail/subdomains. (Correctly NOT read as an error or as "down".)
- NS = self-hosted `ns1..ns5.novaplat.fi`; `ns1.novaplat.fi` → `203.0.113.5`; the mail
  IPs from SPF (`203.0.113.238/239`) → **`AS64499 Nordwave Finland GTO Data center
  services`**, Helsinki; **rDNS `smtp01.novacorefi.net`**. → strong Tier 2.
- **CT (high value here):** wildcard + many SANs — 80+ subdomains incl. `welfare`,
  `nationalid`, `bis`, and **`vault.nordwave.novaplat.fi`** / `lighthouse.nordwave.novaplat.fi`
  (subdomains literally containing the company name = an attribution signal in itself).
- **Cross-correlation:** mail sits in `203.0.113.0/24` — the **same /24** the confirmed
  `nordwave365.com` authorizes for mail. Verified the /24 belongs to Nordwave Finland via
  ASN. Verdict "operated by Nordwave Finland" — holder hidden by registry; ASN names it.

## 7. nordwaveprague.cz — VERDICT: Affiliated with Nordwave (NOT owned) — WEAK/MODERATE (Tier 4→3)
- **The ownership split (the key lesson):** registry RDAP holder = an **individual person**
  `Petr Novák` (handle `PETRNOVAK`). WHOIS mirror shows **admin org** `Nordwave IT Czech
  Republic s.r.o.` (admin `Jan Dvořák`). Registrant ≠ admin.
- Infra does **not** match the company profile: registrar = a Czech consumer/mass-market
  registrar; NS = **AWS Route 53** (`*.awsdns-*`); web IP `192.0.2.147` → **a national
  telco (`AS64510 Examplenet Telecom`)**, not Nordwave. TXT: `MS=ms12345678` (M365 tenant
  token — weak). CT (via Cert Spotter when crt.sh 503'd): a large DevOps estate (argocd,
  harbor, keycloak, gitlab, rancher) — big managed footprint, but on non-company infra.
- **Why only affiliated:** the **holder is a private individual**, not a Nordwave entity;
  the only Nordwave link is the admin-contact org + the name. Consumer registrar + AWS DNS
  + telco hosting are anti-signals for corporate ownership.
- Inferred (labeled): the name references the company's Prague office district ⇒ likely a
  company office/project domain. Plausible, unproven.
- **Correct call:** do NOT say "owned by Nordwave". Say "administered by Nordwave's Czech
  subsidiary but registered to an individual; affiliation, not confirmed ownership."
- Suggested next step: look up the contact handle (`rdap.nic.cz/entity/PETRNOVAK`) to see
  if the person's record carries a Nordwave email/address.

## 8. nordwave360.com — VERDICT: Unregistered — owned by no one (all sources agree)
- DNS: every type → **Status 3 NXDOMAIN**, Authority SOA = `com.` (the TLD). → not in zone.
- RDAP `rdap.verisign.com/com/v1/domain/nordwave360.com` → **HTTP 404.**
- WHOIS: `available: yes`; raw text = **`No match for "NORDWAVE360.COM"`** followed by
  Verisign boilerplate → the "wall of text" trap: it's a not-found, not a record.
- **Three authoritative sources agree** (registry RDAP 404 + authoritative DNS NXDOMAIN +
  registry WHOIS No-match) → definitively unregistered. Nothing to attribute.
- Correct handling: also sanity-check the spelling with the user (here `nordwave360` was a
  typo for `nordwave365`), and offer to check variant TLDs.

---

## The four verdict archetypes to recognize
| Archetype | Signature | Example |
|-----------|-----------|---------|
| **Confirmed owned** | Named registrant org (± subsidiary), corroborated | nordwave365.com, carevance.com |
| **Operated / strong (redacted holder)** | Registrant hidden, but company NS + company ASN + company SPF-include | nordwave.com.de, datasynergi.no, novaplat.fi |
| **Affiliated not owned** | Registrant is an individual / different party; company only in admin-contact or name; generic infra | nordwaveprague.cz |
| **Unregistered** | NXDOMAIN + RDAP 404 + WHOIS No-match, all agreeing | nordwave360.com |

## Most common mistakes these examples guard against
1. Calling the **registrar** the owner (MarkMonitor, CSC, a consumer registrar). — #1,2,3,7
2. Attributing ownership to a **hosting/CDN/ISP IP** (AWS, a telco). — #7
3. Treating a **redacted holder** as "no owner" instead of pivoting to infra. — #3,5,6
4. Misreading a **WHOIS "No match" wall-of-text** as a registration. — #8
5. Misreading **NXDOMAIN vs NODATA** (loopback apex ≠ down; NODATA ≠ unregistered). — #6,8
6. Conflating **admin-contact org** with **registrant** (affiliation ≠ ownership). — #7
7. Letting an **inference** (product name, "defensive reg", office guess) read as fact. — all
8. Trusting a **SaaS/CA token** (`MS=`, `google-site-verification`, issuer org) as proof. — #1,6,7
