---
name: hunt-csrf
description: 'Hunts cross-site request forgery (CSRF) on web apps and APIs — any
  state-changing request a logged-in user''s browser can be made to send cross-origin:
  account/email/password changes, social-account linking, OAuth callbacks, API
  mutations, and file operations. Covers missing or unvalidated anti-CSRF tokens,
  static/session-wide/non-user-bound tokens, token-omission and token-substitution,
  GET-based state change, JSON CSRF via text/plain and missing Content-Type
  enforcement, SameSite=None/Lax gaps and sibling-subdomain bypass (Argo CD
  CVE-2024-22424), Origin/Referer omission and weak-match bypass, double-submit
  cookie-injection, method-override, WebSocket CSRF (CSWSH), and chain-to-account-
  takeover via OAuth state and social linking. Use when testing a state-changing
  endpoint, building a cross-origin PoC, checking SameSite/token validation, or
  hunting CSRF that escalates to ATO. Activates for POST/PUT/DELETE forms, Set-Cookie
  SameSite review, authenticity_token/csrfmiddlewaretoken checks, and enctype=text/plain.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- CSRF
- XSRF
- SameSite
- anti-CSRF-token
- JSON-CSRF
- CSWSH
- account-takeover
- origin-validation
- bug-bounty
- ATT&CK-T1190
- OWASP-A01
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
owasp:
- A01:2021-Broken-Access-Control
related_skills:
- hunt-xss
- hunt-auth-bypass
- hunt-oauth
---
# Hunt: Cross-Site Request Forgery (CSRF)

## When to Use

Use this skill when the target has any state-changing endpoint a logged-in user can trigger —
`POST`/`PUT`/`DELETE`/`PATCH` on account settings, email/password changes, social-account
linking, OAuth callbacks, API mutations, or file operations. CSRF abuses the trust a site
places in the victim's browser: the attacker forges a cross-origin request that rides the
victim's ambient cookies. Every form, AJAX call, OAuth callback, and API mutation is a
candidate.

Value is highest when the forced action has account-level or financial consequence. Priority
targets:

- Account-takeover vectors: OAuth/SSO `state`/`RelayState`, social account linking/unlinking
- Authentication infrastructure: login CSRF, session fixation via CSRF, forced association
- JSON APIs that accept cross-origin POST (skipping Content-Type enforcement)
- Third-party integrations on subdomains (Grafana, Kibana, monitoring dashboards) that lag on
  CSRF protections

**Authorization:** only test in-scope targets under a written engagement. A CSRF PoC executes a
real state change in the victim's account — use only test accounts you provisioned as both
attacker and victim, host the PoC where only your test victim will load it, and never trigger
the action against a real user. Avoid destructive actions (deletion) beyond what proves the bug.

## Prerequisites

- Two accounts (attacker + victim) and two browser sessions/jars.
- Burp (Proxy + Repeater) to capture requests and strip/replace tokens and headers.
- A web host for the PoC page on a different origin (and a sibling subdomain if testing SameSite
  bypass).
- `curl` for token-omission/substitution and Content-Type tests.

## The State-Change Gate (read first — non-negotiable)

**A missing token is not a finding. CSRF is proven only when a cross-origin request actually
performs the state change in the victim's account, with the victim's cookies and no token the
attacker couldn't supply.**

**NOT confirmation:**
- "No CSRF token in the form" / "`SameSite` is missing" — a configuration observation, not impact.
- The request succeeds when you replay it *with* your own valid token from the same session —
  that's not cross-origin forgery.
- A 200 on a logout or other action with no state-change consequence (the classic N/A trap).

**IS confirmation:**
- A PoC hosted on a different origin, loaded by the logged-in victim, executes the action and
  you confirm the changed state in the victim's account.
- A `curl` with the victim's cookie but **no token** (or another session's token) is accepted on
  a meaningful endpoint, and the effect is verified.

**Workflow:** identify a consequential state-change → reproduce it cross-origin (PoC page or
token-stripped request) → confirm the effect landed in the victim's account → only then claim.
Tie the finding to what the victim *loses*, not to a missing header.

## Workflow

### Step 1 — Map state-changing endpoints
Spider the authenticated session; filter Burp history to POST/PUT/DELETE/PATCH. Note every form
and AJAX mutation, especially account/email/password, linking, and OAuth callbacks.

### Step 2 — Inspect cookies and token presence
```bash
curl -sI https://target.com/login | grep -i "set-cookie"
# Flag session cookies with no SameSite, or SameSite=None.
```
In DevTools → Application → Cookies, flag any session cookie without `SameSite=Strict`/`Lax`.

### Step 3 — Test token staticness, omission, substitution
```bash
# Token reuse across sessions: take session A's token, use it in session B's request
TOKEN_A=$(curl -s https://target.com/settings -H "Cookie: session=SESSION_A" \
  | grep -oP 'authenticity_token[^"]*value="\K[^"]+')
curl -s -X POST https://target.com/settings/update -H "Cookie: session=SESSION_B" \
  -d "authenticity_token=$TOKEN_A&email=test@test.com" -v
# Token omission: drop the token entirely
curl -s -X POST https://target.com/settings/email -H "Cookie: session=YOUR_SESSION" \
  -d "email=attacker@evil.test" -v 2>&1 | grep -E "HTTP|location|error"
```
A `200`/success on omission or cross-session substitution = broken validation.

### Step 4 — JSON endpoints via text/plain
If a JSON endpoint doesn't enforce `Content-Type: application/json`, an HTML form can reach it
cross-origin (no preflight):
```html
<form method="POST" action="https://target.com/api/heartbeat" enctype="text/plain">
  <input name='{"status":"ok","x":"' value='padding"}'>
</form>
<script>document.forms[0].submit()</script>
```

### Step 5 — Build and fire the PoC
```html
<html><body onload="document.forms[0].submit()">
  <form method="POST" action="https://target.com/api/v1/account/link">
    <input type="hidden" name="provider" value="attacker_account_id">
    <input type="hidden" name="token" value="oauth_token_here">
  </form>
</body></html>
```
Host on a different origin, load it as the logged-in victim, confirm cookies attach and the
action executes.

### Step 6 — OAuth/SSO state & social linking
Intercept SAML/OIDC flows; test whether `RelayState`/`state` is validated and cryptographically
bound to the session. Every "connect your X account" callback that lacks state binding is
account-link CSRF — attacker initiates the link, victim's browser completes it, attacker's
identity now controls the victim's account.

### Step 7 — Third-party dashboards on subdomains
```bash
curl -s https://monitoring.target.com/api/health | jq '.version'   # Grafana CVE-2022-21703: < 8.3.5 / 8.4.3 / 7.5.15
```
Check versions and default CSRF posture on Grafana/Kibana/Jenkins.

## Bypass Reference

```
# SameSite=Lax           top-level-navigation GET still sent; POST→GET redirect chains; sibling-subdomain (CVE-2024-22424)
# Token present           static-per-session (steal via XSS/Referer) · not validated (omit) · format-only check (fake value)
# Content-Type: json      enctype=text/plain producing valid JSON → no preflight
# Origin/Referer check     null origin via <iframe sandbox> · subdomain XSS · HTTPS→HTTP Referer strip · target.com.evil.com
# Double-submit cookie     attacker sets both cookie + field via subdomain takeover / cookie injection
# Custom header (X-Req-With) presence-only check; simple requests omit it
# WebSocket (CSWSH)        upgrade can't carry custom CSRF header → open ws with ambient cookie
```

## Validation Gate (before reporting)

Confirm all three — the grounding gate:

1. **What can the attacker do now?** Trigger a specific consequential state change (account
   linking, email change, data deletion) on the victim's behalf with no interaction beyond
   loading a page. "A token is missing" is not it.
2. **What does the victim lose?** Concrete harm — account access (ATO), data exposure, financial
   loss. "Attacker links their Google account to the victim's, gaining a login path" is impact;
   a missing header is not.
3. **Reproducible in 10 minutes from scratch?** Create attacker + victim accounts, host a static
   PoC, have the victim load it, and confirm the action executed in the victim's account — all
   within 10 minutes, no extra prerequisites.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Anti-CSRF token** | Per-session/per-user unpredictable value that must accompany a state-change request |
| **SameSite** | Cookie attribute gating cross-site sends; `Lax` still allows top-level-nav GETs, `None` allows all |
| **JSON CSRF** | Reaching a JSON endpoint cross-origin via `text/plain` form, dodging the CORS preflight |
| **Login CSRF** | Forcing the victim to authenticate as the attacker, then capturing their activity |
| **CSWSH** | Cross-Site WebSocket Hijacking — CSRF on a WS upgrade that can't carry a custom header |
| **State binding** | OAuth `state`/`RelayState` cryptographically tied to the session; its absence = link CSRF |

## Tools & Systems

- **Burp Suite (Repeater/Proxy)** — strip/replace tokens and Origin/Referer; capture flows
- **A different-origin web host** — serve the PoC page (plus a sibling subdomain for SameSite tests)
- **curl** — token omission/substitution and Content-Type enforcement checks
- **Browser DevTools** — inspect `SameSite`/`HttpOnly`/`Secure` and confirm cookie attachment

## Common Pitfalls

- **Reporting a missing token/header as the bug.** It's a precondition — demonstrate the
  cross-origin state change (see the State-Change Gate).
- **CSRF on logout or no-op actions.** No state-change consequence ⇒ N/A; target consequential
  endpoints.
- **Assuming JSON is safe.** `application/json` is only safe if the server *enforces* it — test
  `text/plain` and form encodings.
- **Trusting SameSite=Lax.** Top-level-nav GETs and sibling subdomains bypass it — test redirect
  chains and any controllable subdomain.
- **Stopping at "a request executed."** Push to concrete victim loss (ATO/data/money) for severity.

## Related Skills & Chains

- **hunt-xss** — any XSS on a trusted origin neutralizes token/SameSite/Origin defenses at once;
  XSS reads the `meta[name=csrf-token]` and same-origin-fetches the state change → one-click ATO.
- **hunt-auth-bypass** — CSRF reaching an endpoint that skips a re-auth/step-up check executes a
  password change without the current password → ATO.
- **hunt-oauth** — OAuth/SAML `state`/`RelayState` is structurally a CSRF token; missing
  validation there is account-linking CSRF that hands the attacker a login path.
- This is endpoint-driven testing — map state-changing routes from the authenticated session
  rather than from search-engine dorks.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures (incl. Argo CD CVE-2024-22424, GitHub Enterprise CVE-2022-23732, H1 #1122408,
#1483327); see the source repo for the full report citations.*
