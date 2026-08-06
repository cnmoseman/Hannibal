---
name: hunt-session
description: 'Hunts session-management vulnerabilities on web apps and APIs — how login
  state is issued, stored, and destroyed. Covers session fixation (no session-ID
  regeneration on login), insufficient invalidation on logout / password-change /
  email-change (the persistent-ATO class — a stolen cookie that survives the victim''s
  reset), predictable or low-entropy session IDs (sequential, timestamp- or userId-
  derived), JWT-as-session with no exp/jti/revocation, refresh-token rotation and
  reuse-detection gaps, OAuth/SSO single-logout linkage, Device-Bound-Session-
  Credentials (DBSC) downgrade, and cookie-attribute hardening (HttpOnly/Secure/
  SameSite/__Host- prefix). Validate with TWO real sessions (attacker A + victim B),
  body-diff every 200, and a garbage-cookie negative control. Use when testing session
  cookies, checking logout/password-change invalidation, measuring session-ID entropy,
  or auditing refresh-token rotation. Activates for Set-Cookie review, /logout and
  /change-password replay tests, JESSIONID/connect.sid/PHPSESSID, and JWT exp/jti checks.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- session-management
- session-fixation
- session-invalidation
- predictable-session-id
- refresh-token
- JWT-session
- cookie-attributes
- persistent-ATO
- bug-bounty
- ATT&CK-T1190
- ATT&CK-T1539
- OWASP-A07
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
- T1539
owasp:
- A07:2021-Identification-and-Authentication-Failures
related_skills:
- hunt-xss
- hunt-jwt
- hunt-csrf
- hunt-oauth
- hunt-mfa-bypass
---
# Hunt: Session Management Vulnerabilities

## When to Use

Use this skill to test how a target issues, stores, and destroys authenticated session state —
cookies, JWTs, and refresh tokens. The high-value bugs are session fixation (server reuses a
client-set ID across the auth boundary → admin hijack), failure to invalidate a session on
logout / password-change / email-change (a stolen cookie outlives the victim's "I think I was
hacked, let me reset" → persistent ATO), predictable session IDs, and refresh-token reuse without
family-revocation.

Value is highest where a surviving or fixated session yields persistent access an admin/victim
believes they revoked. Priority chains:

- **Session fixation** — no regeneration on login; attacker pre-plants an ID, victim
  authenticates, attacker rides the now-authenticated session.
- **No invalidation on password/email change** — the single highest-paid session class
  (persistent ATO past the victim's reset).
- **Refresh-token reuse without rotation-detection** — a leaked token mints access tokens forever.
- **Predictable / low-entropy IDs** — compute or brute another user's session.
- **JWT-as-session with no `exp`/`jti`/revocation** — logout is cosmetic; a stolen token is permanent.

**Authorization:** only test in-scope targets under a written engagement. Use sessions you
**legitimately captured for test accounts you control** as both A and B — never a real third
party's session. Don't brute real users' IDs or exfiltrate real session data; demonstrate the
class on your own accounts and describe the blast radius.

## Prerequisites

- `curl` (with cookie jars), `jq`, and base64/hex tools for JWT and entropy work.
- Two test accounts/sessions: attacker **A** and victim **B**.
- An OOB listener (Collaborator/interactsh) when impact depends on exfiltrating a cookie/token.
- For entropy: a large sample (200+) of freshly issued IDs and `ent`/`dieharder` (or equivalent).

## The Two-Session / Body-Diff Gate (read first — non-negotiable)

**Every fixation/invalidation claim is proven with two real sessions and a body diff — never a
status code, never a placeholder string.**

**NOT confirmation:**
- A `200` after logout/password-change — edge caches and SPA shells return 200 with the homepage
  for everyone.
- A long random-*looking* token treated as "high entropy" without a measured estimate.
- A missing `HttpOnly`/`SameSite` attribute on its own — a policy observation, not an exploit.

**IS confirmation:**
- The *old* session (A), replayed after the event, still returns the account's **unique identity
  marker** (email/user-id/account name) — diffed against the authenticated baseline.
- A **garbage-cookie negative control** FAILS where the surviving cookie succeeds (proving the
  endpoint is genuinely session-gated).
- A fixated/forced ID authenticates and returns *your* identity at `/api/me`.

**Workflow:** capture A and B by real login flows → perform the event as B → replay A's *old*
value explicitly (don't reuse the jar — logout may overwrite it) → body-diff vs baseline → run
the garbage-cookie control → re-test after a delay and from a second IP to rule out edge-cache/
IP-pinning.

## Workflow

A robust cookie extractor used throughout (handles `#HttpOnly_` jar lines and any cookie name):
```bash
get_cookie () {  # $1=jar  $2=name-regex
  local jar="$1" re="${2:-session|sid|sess|JSESSIONID|connect\.sid|PHPSESSID|laravel_session}"
  awk -v re="$re" '/^#HttpOnly_/{sub(/^#HttpOnly_/,"")} /^#/{next}
    NF>=7 && $6 ~ re { print $6"="$7 }' "$jar" | tail -1
}
TARGET=target.com; JAR_A=$(mktemp); JAR_B=$(mktemp)
```

### Phase 1 — Session fixation (regeneration on login)
```bash
curl -s -L -c "$JAR_A" "https://$TARGET/login" -o /dev/null
PRE=$(get_cookie "$JAR_A")
curl -s -L -c "$JAR_A" -b "$JAR_A" -X POST "https://$TARGET/login" \
  -d "username=attacker@example.com&password=CorrectHorse1" -o /dev/null
POST=$(get_cookie "$JAR_A")
# If POST == PRE and that value now returns authenticated data → FIXATION.
# If an attacker-FORCED value (session=AAAAdeadbeefAAAA) authenticates → CRITICAL fixation.
curl -s -L -b "$JAR_A" "https://$TARGET/api/me" | head -c 200
```
FP guard: a value *change* isn't automatically safe (a second cookie may key the real session);
confirm the old value is genuinely dead (Phase 2) and `/api/me` returns *your* identity.

### Phase 2 — Invalidation on logout
```bash
curl -s -L -c "$JAR_A" -X POST "https://$TARGET/api/login" -H 'Content-Type: application/json' \
  -d '{"email":"attacker@example.com","password":"CorrectHorse1"}' -o /dev/null
A=$(get_cookie "$JAR_A")
BEFORE=$(curl -s -L -b "$JAR_A" "https://$TARGET/api/me")
curl -s -L -b "$JAR_A" -X POST "https://$TARGET/api/logout" -o /dev/null
# Replay A's OLD value explicitly; body-diff against BEFORE.
AFTER=$(curl -s -L -H "Cookie: $A" "https://$TARGET/api/me" -w '\n[%{http_code}]')
```
Finding only if `AFTER` still carries A's unique marker AND a garbage cookie does not.

### Phase 3 — Invalidation on password / email change (persistent-ATO core)
```bash
# A = old session you captured; B = the victim browser that changes the password.
curl -s -L -c "$JAR_A" -X POST "https://$TARGET/api/login" -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null
SESSION_A=$(get_cookie "$JAR_A")
BEFORE=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/api/profile")
curl -s -L -c "$JAR_B" -X POST "https://$TARGET/api/login" -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null
curl -s -L -b "$JAR_B" -X POST "https://$TARGET/api/change-password" -H 'Content-Type: application/json' \
  -d '{"old_password":"OldPass!1","new_password":"BrandNew!2"}' -o /dev/null
AFTER=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/api/profile" -w '\n[%{http_code}]')
```
Repeat for email-change and "log out all devices" — apps often invalidate the acting session (B)
but not siblings (A); that sibling survival is the persistent-ATO primitive. Escalate if the
change-password endpoint also lacks a current-password/MFA step-up (see hunt-mfa-bypass).

### Phase 4 — Cookie attribute analysis
```bash
curl -sI -L "https://$TARGET/" | grep -i '^set-cookie'
```
- **HttpOnly** missing → reachable via `document.cookie`; only High when chained to a real XSS sink.
- **Secure** missing → sent over cleartext; pair with a network-MITM chain.
- **SameSite** missing/`None` → CSRF reachability; `Lax` is bypassable via sibling subdomain
  (CVE-2024-22424 class) → hand to hunt-csrf.
- **`__Host-`/`__Secure-` absent** → session can be overwritten/fixated from a subdomain — the
  precondition for Phase 1.

### Phase 5 — Session-ID entropy
```bash
N=200; SAMP=$(mktemp)
for i in $(seq 1 $N); do J=$(mktemp)
  curl -s -L -c "$J" "https://$TARGET/login" -o /dev/null
  get_cookie "$J" | cut -d= -f2- >> "$SAMP"; rm -f "$J"; done
sort "$SAMP" | uniq -d | head                          # duplicates = catastrophic
awk '{print length($0)}' "$SAMP" | sort -n | uniq -c    # length distribution
```
Analyze, don't eyeball: `sort -n` for monotonic deltas; `base64 -d`/hex-decode for embedded
`userId`/timestamps/PIDs; feed raw bytes to `ent` for a bit estimate (NIST SP 800-63B wants ≥64
bits). A long random-looking token is not proof — measure with a large sample.

### Phase 6 — JWT-as-session
```bash
b64url(){ local s="${1//-/+}"; s="${s//_//}"; printf '%s' "$s===" | base64 -d 2>/dev/null; }
b64url "$(cut -d. -f1 <<<"$JWT")" | jq .   # header: alg, kid
b64url "$(cut -d. -f2 <<<"$JWT")" | jq .   # claims: exp, iat, sub, jti
```
Missing `exp`/`jti` → no expiry and no server-side revocation list. Revocation test: logout, then
replay the same JWT against `/api/me`; if it still returns the user, tokens aren't revocable.
Hand alg/kid/key-confusion tampering to hunt-jwt rather than duplicating it here.

### Phase 7 — Refresh-token rotation & reuse-detection
```bash
RT1=$(curl -s -L -X POST "https://$TARGET/api/login" -H 'Content-Type: application/json' \
  -d '{"email":"victim@example.com","password":"OldPass!1"}' | jq -r '.refresh_token')
RT2=$(curl -s -L -X POST "https://$TARGET/auth/refresh" -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$RT1\"}" | jq -r '.refresh_token')   # RT1==RT2 → NO ROTATION
# Reuse-detection: replay the OLD RT1; correct BCP behaviour kills the whole family.
curl -s -L -X POST "https://$TARGET/auth/refresh" -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$RT1\"}" -w '\n[%{http_code}]'
# Then confirm RT2 was invalidated by the replay:
curl -s -L -X POST "https://$TARGET/auth/refresh" -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$RT2\"}" -w '\n[%{http_code}]'
```
No rotation = long-lived stealable credential; rotation *without* reuse-detection = the
leaked-token-persistence bug (OAuth Security BCP).

### Phase 8 — OAuth/SSO linkage & DBSC downgrade
Log out at the IdP only, then replay the app session cookie — still authenticated = single-logout
gap. If responses carry `Sec-Session-Registration`/`Sec-Session-Id` (DBSC), strip the device-bound
proof and replay the plain cookie; acceptance = device-binding is advisory, not enforced. Hand
OAuth `state`/`redirect_uri`/code flaws to hunt-oauth.

## Chain Reference

| Session finding | Chain to | Impact |
|----------------|----------|--------|
| Fixation (no `__Host-`) | trick admin/SSO user into authenticating on planted ID | Admin takeover (Critical) |
| No password/email-change invalidation | hunt-xss cookie theft → replay surviving session | Persistent ATO past reset |
| Refresh token, no reuse-detection | leaked RT → infinite access-token minting | Persistent ATO |
| `SameSite=Lax` only | sibling-subdomain top-level nav (CVE-2024-22424) → CSRF | State change / login-CSRF |
| JWT no `exp`/`jti` | stolen token, no revocation | Permanent access |
| Predictable ID | compute/brute another user's session | Cross-user ATO |

## Validation Gate (before reporting)

Confirm all three — the grounding gate:

1. **What can the attacker do now?** A captured/fixated session ID grants authenticated access —
   the old or forced cookie returns the account's data after the event. "An attribute is missing"
   is not it.
2. **What does the victim lose?** Session control they believed they had revoked (persistent ATO),
   admin access (fixation), or cross-user account access (predictable ID).
3. **Reproducible in 10 minutes from scratch?** Two real sessions, the exact capture/replay flow,
   a body diff showing the unique marker survived, and a passing garbage-cookie negative control —
   not a bare 200.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Session fixation** | Server reuses a client-set/anon session ID across login → attacker rides the authenticated session |
| **Invalidation gap** | Session/token still valid after logout/password-change → theft window never closes |
| **Body-diff** | Comparing response *bodies* (not status) for the account's unique marker — the core proof |
| **Negative control** | A garbage cookie that must FAIL, proving the endpoint is session-gated |
| **Refresh-token reuse-detection** | Replaying a rotated token must revoke the whole token family (OAuth BCP) |
| **DBSC** | Device-Bound Session Credentials — binds a session to a device key; test the downgrade |

## Tools & Systems

- **curl + cookie jars** — capture/replay two real sessions across the auth boundary
- **jq + base64/hex** — decode JWT claims and inspect session-ID structure
- **ent / dieharder** — large-sample entropy estimate for session IDs
- **Burp Collaborator / interactsh** — OOB confirmation for cookie/token-theft chains

## Common Pitfalls

- **Status-only claims.** A 200 after logout proves nothing — body-diff for the unique marker
  (see the Two-Session Gate).
- **One session, placeholder strings.** Fixation/invalidation needs two real captured sessions.
- **No negative control.** Without a failing garbage cookie you can't tell a surviving session
  from an ungated endpoint.
- **Eyeballing entropy.** Measure with hundreds of samples and a decode/bit estimate, not by
  counting characters.
- **Reporting attribute gaps as High.** `HttpOnly`/`SameSite` absence is Low/Informational until
  chained to XSS/MITM/CSRF.

## Related Skills & Chains

- **hunt-xss** — the cookie-theft front end: XSS exfiltrates a session that this skill proves
  survives logout/password-change → persistent ATO.
- **hunt-jwt** — JWT alg/kid/key-confusion tampering lives there; this skill covers the
  session-layer `exp`/`jti`/revocation behavior.
- **hunt-csrf** — `SameSite=Lax`-only cookies hand off to CSRF (sibling-subdomain bypass);
  login-CSRF feeds fixation.
- **hunt-oauth** / **hunt-mfa-bypass** — OAuth `state`/`redirect_uri`/code flaws and missing
  step-up on password change escalate a surviving session to full takeover.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology grounded in OWASP WSTG-SESS, NIST SP
800-63B, the OAuth Security BCP, and the Argo CD CVE-2024-22424 SameSite class; see the source
repo for the original references.*
