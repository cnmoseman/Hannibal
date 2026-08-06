---
name: hunt-auth-bypass
description: 'Hunts authentication bypass on web apps, SSO/federated logins, and APIs — any
  control that decides "who are you" and "are you allowed in." Covers SAML signature stripping
  and XML signature wrapping (XSW)/parser-differential assertion forgery, SAML comment/namespace
  NameID confusion and domain-enforcement bypass, JWT alg confusion (RS256→HS256) and alg:none,
  JWT signature-skip and audience (aud) confusion, OAuth/OIDC state and redirect_uri abuse,
  cross-portal token/cookie reuse, legacy-protocol bypass (WordPress XMLRPC, SharePoint
  Authentication.asmx, OWA/EWS, Atlassian, Tomcat) that outlives the branded login, and
  function-level access-control gaps on sibling admin routes. Use when hunting auth bypass,
  account takeover, SSO/SAML/JWT flaws, or forced-browsing to privileged functions. Activates
  for /xmlrpc.php, /saml/, /sso/, SAMLResponse, RelayState, alg:none, Bearer tokens, and
  partner/admin subdomains.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- authentication-bypass
- SAML
- JWT
- SSO
- OAuth
- XMLRPC
- privilege-escalation
- account-takeover
- bug-bounty
- ATT&CK-T1190
- ATT&CK-T1078
- OWASP-A07
- CWE-287
- CWE-288
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
- T1078
owasp:
- A07:2021-Identification-and-Authentication-Failures
related_skills:
- hunt-idor
- hunt-cors
- hunt-jwt
---
# Hunt: Authentication Bypass

## When to Use

Use this skill when the target has any authentication boundary — a login form, SSO/SAML/OIDC
federation, JWT/bearer-token API auth, or a privileged portal. Auth bypass directly violates the
most fundamental access control: it lets you authenticate as another user, authenticate with no
valid credentials, or elevate to an admin/privileged role. It is consistently one of the
highest-paying classes because the impact is account takeover.

Value is highest where federated identity connects to a large user population, and on
partner/reseller/admin portals that carry elevated permissions with less security scrutiny than
the main product. Priority targets:

- **SSO/SAML implementations** at enterprise SaaS (Okta/OneLogin/Shibboleth integrations)
- **Partner/admin subdomains** (`partners.target.com`, `admin.target.com`) sharing session cookies
- **Legacy protocol endpoints** behind a modern branded login (WordPress XMLRPC, SharePoint
  `Authentication.asmx`, OWA/EWS) — they frequently retain native-credential auth with no rate
  limit, MFA, or CAPTCHA
- **JWT/bearer API layers**, especially auth bolted on after the fact
- **OAuth callback flows** — `state` mishandling, `redirect_uri` mismatch

**Authorization:** only test targets covered by an explicit, written engagement scope. Auth-bypass
testing means attempting to access accounts and functions that are not yours — confirm the portal,
the federated org, and any synthetic test accounts are in scope before authenticating.

## Prerequisites

- A captured valid `SAMLResponse` (via Burp) for any SAML testing — you manipulate a real assertion.
- `python3` with `base64`/`json` for JWT and SAML payload crafting; `jwt_tool` if available.
- An understanding of the target's tech stack (drives the Legacy-Protocol Matrix row to probe).
- Synthetic credentials / a low-privilege account to prove cross-portal reuse and privilege escalation.
- `subfinder`/`httpx` for enumerating partner/admin/sso subdomains.

## The Privilege Proof (read first — non-negotiable)

**A 200 on a login endpoint is not a finding. Authenticated access to something that is not yours
is.** This is the grounding discipline: an auth bypass is real only when you can demonstrate access
to a protected resource, another user's data, or a privileged function — not merely a differential
response or a username-enumeration oracle.

**NOT a finding:** a 401-vs-403 differential; username enumeration without lockout amplification; a
reflected error; "the signature check looks weak." **IS a finding:** you authenticate as another
user / with no valid credentials, OR an already-authenticated low-privilege session reaches an
admin function the UI never offered. Always escalate past login to a concrete privileged action and
screenshot it.

## Workflow

### Step 1 — Map every authentication entry point
Spider for every login surface: main login, admin login, API login, partner portal, mobile API.
Check `robots.txt`, JS bundles, and the wayback machine for forgotten endpoints. For each, identify
the mechanism (forms, SAML, OAuth, API key, session token).

### Step 2 — Probe legacy protocol endpoints in parallel (the WordPress-XMLRPC pattern, generalized)
On any custom-branded login, probe the platform's legacy endpoint with native credentials. These
outlive the UI's protections and often have NO rate limit / MFA / CAPTCHA. See the Legacy-Protocol
Matrix below. WordPress example:
```bash
# Is XMLRPC enabled?
curl -s -X POST https://target.com/xmlrpc.php -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>
<params></params></methodCall>'

# If 200 with a method list, test native-credential auth (bypasses SSO/MFA on wp-login.php):
curl -s -X POST https://target.com/xmlrpc.php -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName>
<params><param><value><string>admin</string></value></param>
<param><value><string>password</string></value></param></params></methodCall>'
```
`system.multicall` batches hundreds of credential pairs per request — confirm there is no rate
limit/lockout before reporting it as a credential-stuffing primitive.

### Step 3 — Enumerate and attack the SAML implementation
Capture a valid `SAMLResponse`, Base64-decode it, inspect the XML, then test, in order:
1. **Signature stripping** — remove the `<Signature>` element entirely; does the SP accept an
   unsigned assertion (`wantAssertionsSigned: false`)?
2. **XML signature wrapping (XSW) / parser differential** — inject a sibling `<Assertion>` so the
   signature-verifier and the business-logic reader resolve different nodes for the same XPath
   (the GitHub Enterprise CVE-2025-25291/25292 class). The signature validates a benign node; the
   SP consumes your attacker-controlled `<NameID>`.
3. **Comment/namespace NameID confusion** — `<NameID>victim@company.com<!---->.attacker</NameID>`
   and namespace-prefix tricks split what is signed from what is read.
4. **Domain-enforcement bypass** — append a trailing control char (`\r`, space) to an email so the
   domain check normalizes it away but the identity write keeps it.
```python
import base64, re
saml = base64.b64decode("BASE64_FROM_BURP").decode()
stripped = re.sub(r'<ds:Signature.*?</ds:Signature>', '', saml, flags=re.DOTALL)  # strip signature
print(base64.b64encode(stripped.encode()).decode())                               # re-submit this
```

### Step 4 — Attack the JWT
Decode the token; test alg confusion and signature handling:
```python
import base64, json
def b64u(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip('=')
# alg:none — server skips signature verification entirely
print(b64u({"alg":"none","typ":"JWT"}) + "." + b64u({"sub":1,"role":"admin"}) + ".")
```
- **RS256→HS256 key confusion:** if the server publishes its RS256 *public* key, sign a `{"alg":"HS256"}`
  token using that public key as the HMAC secret — a verifier that does not pin `alg` accepts it.
- **`aud` confusion:** a token correctly signed by the issuer but minted for a different audience
  (e.g. `kubernetes`) is accepted because the server checks the signature but not `aud`
  (Argo CD CVE-2023-22482 class).

### Step 5 — Test cross-portal session/token reuse
Log into a low-trust portal (`partners.target.com`), then replay the issued cookie/token against
the admin portal. Look for a wildcard cookie domain (`.target.com`) or a shared JWT secret:
```bash
TOKEN=$(curl -s -X POST https://partners.target.com/login \
  -d 'email=attacker@test.com&password=pass' -c cookies.txt | grep -o 'token=[^;]*')
curl -s https://admin.target.com/dashboard -H "Authorization: Bearer $TOKEN" -H "Cookie: $TOKEN"
```

### Step 6 — Test function-level access control (broken authorization)
Authentication bypass gets you in; missing function-level checks let an already-authenticated
low-priv user reach privileged functions. The **sibling-function rule**: if 9 routes under
`/api/admin/*` enforce middleware and the 10th does not, that 10th is your bug. Replay every
privileged endpoint (export/delete/reset/impersonate, GraphQL admin queries) from a regular
session and again with no session — a 200 (or a differential vs the 403 its siblings return) is
broken access control.

### Step 7 — Check OAuth redirect/state and escalate
Does removing `state` break the flow (CSRF on the callback)? Can `redirect_uri` point at an open
redirect to steal the code/token? Then **prove impact**: don't stop at login — access admin
functions, another user's data, or sensitive config, and screenshot the highest-privilege action.

## Bypass Reference

### Legacy-Protocol Matrix — probe these first on any custom-branded login
| Target tech | Legacy endpoint(s) | Native-cred bypass surface |
|---|---|---|
| **WordPress** | `/xmlrpc.php` (`system.listMethods`, `wp.getUsersBlogs`, `system.multicall`) | Native WP creds; bypasses SSO/MFA/IP-allow on `/wp-login.php` |
| **WordPress (REST)** | `/wp-json/wp/v2/users`, `/?rest_route=/wp/v2/users` | Anonymous user enumeration even when login is hardened |
| **SharePoint** | `/_vti_bin/Authentication.asmx` (SOAP `Login`), `/_api/contextinfo` (POST) | Native Forms-auth credential; FedAuth cookie; often no rate limit — the SP equivalent of XMLRPC |
| **Exchange / OWA** | `/EWS/Exchange.asmx`, `/Autodiscover/Autodiscover.xml`, `/Microsoft-Server-ActiveSync` | NTLM/Basic; bypasses OWA UI MFA/IP rules (CVE-2020-0688 / CVE-2021-26855 surface) |
| **Atlassian (Jira/Confluence)** | `/rest/auth/1/session` (basic-auth), `/rest/api/2/myself` | Native creds accepted even when Atlassian Access SSO is enforced on the UI |
| **Drupal** | `/user/login?_format=json`, `/jsonapi/` | JSON POST accepts native passwords; separate from SSO middleware |
| **Apache Tomcat** | `/manager/html`, `/host-manager/html` | Native Tomcat realm creds independent of any front auth |
| **Spring Boot** | `/actuator/*`, `/api/v1/auth/login` | Actuator endpoints sometimes anonymously enumerable |
| **Generic ASP.NET** | `*.asmx?WSDL`, `*.svc?WSDL`, `elmah.axd`, `trace.axd` | Web services that take credentials independently of the WebForms login |

Probe anonymously to confirm reachability (not 403/404), then test with synthetic credentials for a
success-vs-failure differential; confirm no rate limit/lockout/CAPTCHA before reporting.

### Defense → bypass
| Defense | Bypass |
|---|---|
| SSO enforced on the login page | Probe XMLRPC / REST / mobile / legacy endpoints with native creds |
| SAML signature validation | Strip the signature, XSW/parser-differential, comment/namespace NameID confusion |
| IP allowlist on admin portal | Reuse a partner-portal token if it shares the auth backend |
| Rate limiting on login | XMLRPC `system.multicall` batches hundreds of credential attempts per request |
| JWT signature validation | `alg:none`, RS256→HS256 key confusion, brute-force weak secret, skip-`aud` |
| Separate session stores per portal | Wildcard cookie domain `.target.com` bleeds the cookie across subdomains |
| MFA on the primary login | SP that accepts pre-auth assertions and does not enforce MFA at assertion level |

## Validation Gate (before reporting)

Confirm all three — this is the grounding gate (Gate 0) that separates a finding from noise:

1. **What can the attacker do now?** Must be: authenticate as another user, OR authenticate with no
   valid credentials, OR elevate to a privileged role. "Partial info disclosure" / username
   enumeration is not auth bypass.
2. **What does the victim lose?** A concrete asset: ATO of a specific user, access to all admin
   functions, cross-tenant data read/modify, or privileged-API access. Abstract "control bypass"
   without impact is insufficient.
3. **Reproducible in 10 minutes from scratch?** Start from a fresh browser/session, follow your
   exact steps, and arrive at authenticated access to a protected resource. If it needs a specific
   victim's live session or a timing window you can't recreate, the report needs more work.

## Key Concepts

| Term | Definition |
|------|-----------|
| **XSW** | XML Signature Wrapping — inject a node so the signed element differs from the one the SP consumes |
| **Parser differential** | Two XML parsers (verifier vs reader) resolve the same XPath to different nodes |
| **alg confusion** | Forcing a JWT verifier to use a symmetric alg (HS256) keyed with the RS256 *public* key |
| **alg:none** | JWT header claiming no signature; a lax verifier accepts an unsigned token |
| **aud confusion** | A validly-signed token minted for a different audience accepted because `aud` is unchecked |
| **Legacy-protocol bypass** | Native-credential endpoint (XMLRPC, Authentication.asmx) that outlives the branded login |

## Tools & Systems

- **Burp Suite** — capture/replay `SAMLResponse`, decode assertions, drive OPTIONS/legacy probes
- **python3 (base64/json) / jwt_tool** — craft alg:none, key-confusion, and signature-stripped payloads
- **subfinder + httpx** — enumerate partner/admin/sso subdomains and probe legacy endpoints at scale
- **SAML Raider (Burp ext)** — automate XSW permutations and signature manipulation

## Common Pitfalls

- **Reporting a 200 / a 401-vs-403 differential as auth bypass.** Prove access to something not
  yours and escalate to a privileged action (the Privilege Proof).
- **Username enumeration alone.** Without lockout amplification it is consistently Info/N/A on H1.
- **Stopping at login.** Severity comes from the privileged action you reach afterward — screenshot it.
- **Testing only the branded UI.** The legacy protocol endpoint (XMLRPC / Authentication.asmx) is
  where SSO/MFA is silently not enforced — walk the matrix on the first pass.
- **Crafting the wrong SAML attack for the parser.** Signature-strip vs XSW vs comment-injection are
  different bugs — identify whether the SP validates signatures at all before choosing.

## Related Skills & Chains

- **hunt-idor** — auth bypass + a missing object-level ownership check on a legacy `/v1/users/{id}`
  route = unauthenticated cross-tenant data read; pair them for a full PII dump from a "nobody" start.
- **hunt-cors** — a CORS reflect-any-origin read of `/api/me` or a JWT in a response feeds the token
  material this skill replays; conversely cross-portal token reuse confirms shared trust.
- **hunt-jwt** — deep JWT attack surface (kid path traversal, JWK injection, weak-secret brute force)
  when JWT validation is the auth wall.
- Pairs with Hannibal's subdomain recon: partner/admin subdomains sharing a wildcard cookie domain
  are the cross-portal-reuse primitive; a dangling trusted subdomain enables session fixation.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*
