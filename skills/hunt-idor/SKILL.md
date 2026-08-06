---
name: hunt-idor
description: 'Hunts insecure direct object references (IDOR) and broken object-level
  authorization (BOLA) on web apps, REST/GraphQL APIs, and multi-tenant SaaS — any
  feature that references a user-owned resource by identifier: /users/{id}, /orders/{id},
  /invoices/download?id=, /messages/{thread_id}, /api/orgs/{org_id}/members, GraphQL
  node(id:) and id-argument queries/mutations, file-download endpoints, and account
  management. Covers horizontal and vertical access (cross-user, cross-tenant, cross-org),
  sequential integer enumeration, predictable/leaked UUID-GUID enumeration, mass
  assignment in request bodies, HTTP verb tampering, parameter pollution, and read→write
  IDOR chains to account takeover, privilege escalation, and refund/financial fraud.
  Use when testing an endpoint that takes an id/uuid/org_id, hunting IDOR or BOLA,
  enumerating object references, or validating cross-tenant access. Activates for
  id=/uuid=/account_id=/org_id= parameters, /api/*/{id} paths, GraphQL id arguments,
  two-account access testing, and Burp Intruder ID fuzzing.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- IDOR
- BOLA
- broken-access-control
- multi-tenant
- horizontal-privilege-escalation
- mass-assignment
- GraphQL
- UUID-enumeration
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
- hunt-sqli
- hunt-xss
- hunt-ssrf
---
# Hunt: Insecure Direct Object Reference (IDOR / BOLA)

## When to Use

Use this skill when the target exposes any endpoint that references a user-owned resource by
identifier — API paths carrying user/order/invoice/message IDs, GraphQL queries with `id`
arguments, file-download endpoints, and multi-tenant SaaS features. IDOR (the access-control
flavor OWASP calls Broken Object-Level Authorization, BOLA) is high-impact because it exposes
**other users' data and actions** without compromising authentication — the attacker is a
legitimately logged-in user who simply references an object that isn't theirs.

Every feature that displays or acts on a resource by identifier is a candidate. Value is
highest when the reference points at sensitive or money-moving data, and when the same
identifier unlocks a *write* primitive. Priority targets:

- Financial documents / billing APIs (PII + payment data)
- Private repositories, source-code, and developer-tool org/repo isolation
- User messages / DMs (privacy at scale, plus tokens leaked in message bodies)
- Account-management endpoints (add/remove members, change email, change role)
- Business/org administration in B2B SaaS (cross-tenant escalation, employee PII)
- Mobile-app backends (mobile APIs frequently skip object-level checks)

**Authorization:** only test resources inside an explicit, written engagement scope. IDOR
testing means accessing identifiers that belong to other accounts — use **only** test
accounts and victim objects you provisioned, never a real customer's data. Confirm the
target, its API versions, and any second tenant/org are in scope before substituting IDs.

## Prerequisites

- **Two accounts at the same privilege level** — User A (resource owner) and User B
  (attacker). For cross-tenant work, two separate orgs/tenants as well.
- Burp Suite (Proxy + Repeater + Intruder) to capture and replay requests with swapped auth.
- `ffuf` for ID enumeration; `curl` for scripted verb/ID substitution.
- For GraphQL targets: introspection access or a captured schema.

## The Differential Gate (read first — non-negotiable)

**An IDOR is proven only by a differential: User B obtains User A's resource (or changes its
state) when User B has no legitimate relationship to it.** A 200 OK alone is not proof — the
body must contain the victim's data, or the state change must be observable.

**NOT confirmation** (the top N/A drivers):
- A `200 OK` with an **empty array, `null`, or redacted fields** — the route returned but
  authorization still filtered the object.
- A `200 OK` whose body says `"access denied"` / `"not found"` — soft-fail with a 200 status.
- Reaching *your own* object via a different path — you owned it already; that's not cross-user.

**IS confirmation:**
- User B's request returns User A's **actual private fields** (name, email, amount, file bytes)
  that User B has no way to see legitimately.
- A write/delete by User B is reflected when you re-read the object as User A (or A is locked out).
- For enumeration: distinct victim records returned across a sequential/UUID range.

**Workflow:** log every ID while authenticated as A → swap to B's session → replay → diff B's
response against A's known-good response. Claim IDOR **only** when B sees A's data or mutates
A's state. If the body is empty/redacted, retract the claim regardless of status code.

## Workflow

### Step 1 — Map every object reference
Browse the full app authenticated as User A through Burp. Filter the proxy history for
`id=`, `_id=`, `uuid=`, `/v*/{noun}/{id}`, and any numeric/UUID query values. Spider JS
bundles for interpolated IDs and foreign references leaked in state stores. High-signal shapes:

```
/api/v1/users/{id}/            /api/v*/orders/{order_id}
/invoices/download?id=         /reports/{uuid}/
/messages/{thread_id}          /admin/orgs/{org_id}/members
/api/business/{business_id}/   /vouchers/{voucher_id}/policy
/graphql                       (query/mutation args with IDs)
```

### Step 2 — Classify the identifier
- **Sequential integers** — most vulnerable; enumerate `±1`, `±100`, around a known value.
- **UUID/GUID** — check whether they leak in other responses, emails, webhooks, JS bundles,
  `Location` headers, or GraphQL introspection (predictable/leaked UUIDs are still IDOR-able).
- **Hashed/encoded** — try to decode (often base64): `echo "dXNlcl8xMjM0NQ==" | base64 -d`.

### Step 3 — Replay User A's IDs as User B
Capture an ID belonging to A, then send the identical request with **B's** session cookie or
bearer token. Test **every verb** on each endpoint — read protection often omits write verbs:

```bash
for m in GET POST PUT PATCH DELETE OPTIONS; do
  echo "=== $m ==="
  curl -s -o /dev/null -w "%{http_code}\n" -X "$m" \
    -H "Authorization: Bearer USER_B_TOKEN" \
    https://target.com/api/v1/users/USER_A_ID/profile
done
```

### Step 4 — Cross-tenant / cross-org
Provision accounts in two separate orgs. Test whether Org B's session can reference Org A's
`org_id`/`business_id`/`tenant_id`. Concentrate on admin/management endpoints, where a missing
tenant check yields the highest-severity cross-tenant escalation.

### Step 5 — GraphQL specifically
Introspect, then substitute IDs on every id-taking field — including Relay `node(id:)`:

```bash
# Enumerate query/mutation fields
curl -s -X POST https://target.com/graphql \
  -H "Authorization: Bearer USER_B_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { fields { name } } mutationType { fields { name } } } }"}'

# Substitute a victim's document/global ID
curl -s -X POST https://target.com/graphql \
  -H "Authorization: Bearer USER_B_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"{ billingDocument(id:\"USER_A_DOC_ID\"){ id amount pdfUrl } }"}'
```
Watch nested relations: a `node(id:)` resolver may auth the top-level object but never
re-check ownership on its child relations (orders, payment methods) — mass extraction follows.

### Step 6 — Enumerate at scale
Generate an ID range and fuzz with `ffuf`, filtering on the victim-data signature:

```python
# ids.txt — window around a known order ID
known = 48291
open("ids.txt","w").write("\n".join(str(i) for i in range(known-500, known+500)))
```
```bash
ffuf -u "https://target.com/api/v1/orders/FUZZ" -w ids.txt \
  -H "Authorization: Bearer USER_B_TOKEN" -mc 200 -o idor_results.json
# Then filter for bodies that actually contain foreign data, not 200-empty responses.
```

### Step 7 — Mass assignment on the write half
When a write endpoint is IDOR-able, also send fields the API didn't intend to expose — role,
permissions, owner. Mass assignment turns a horizontal add into a privilege escalation:

```bash
curl -s -X POST https://target.com/api/teams/VICTIM_TEAM_ID/members \
  -H "Authorization: Bearer USER_B_TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"attacker@evil.test","role":"OWNER","permissions":["*"]}'
```

### Step 8 — Chain
When a read-IDOR is confirmed, immediately ask *what state-change accepts the same ID?* The
high-value chains: (1) email-change / password-reset at the terminal step → account takeover;
(2) refund / transfer / withdraw → financial impact; (3) role-change / membership-add →
privilege escalation. Document each hop with evidence before reporting.

## Bypass Reference

When a direct substitution returns 403/404:
```
# Encoded/indirect refs   base64-decode the token, harvest the real ID elsewhere
# Parameter pollution     ?id=OWN_ID&id=VICTIM_ID   (last-wins / first-wins parser split)
# Nested JSON wrapper      {"data":{"id":"VICTIM_ID"}}
# Param-name variations    user_id / userId / uid / account / accountId
# API-version drift         /v1/ vs /v2/ — authz logic is often version-specific
# Leaked-ID harvesting      pull foreign IDs from Location headers, errors, JS, GraphQL
# Method/route pairing      GET protected but POST/DELETE on the same path is not
```

Parameter discovery for hidden ID inputs:
```bash
ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -u "https://target.com/api/endpoint?FUZZ=VICTIM_ID" -mc all -fs 0
```

## Validation Gate (before reporting)

Confirm all three — the grounding gate that separates a finding from a guess:

1. **What can the attacker do now?** Be concrete: "A user with a valid account sends
   `GET /api/v1/invoices/{victim_invoice_id}` and receives the victim's full billing document
   (name, address, amount) with no relationship to that account." A bare 200 is not enough.
2. **What does the victim lose?** Map to the CIA triad — confidentiality (data read),
   integrity (data modified), availability (data deleted). "Victim loses confidentiality of
   private financial records" passes; "the endpoint returns 200" does not.
3. **Reproducible in 10 minutes from scratch?** Two fresh accounts, the exact request with the
   victim's ID, a response showing the victim's data (or a confirmed state change), and no
   reliance on pre-existing state or timing. If you can't demo it reproducibly, don't file it.

## Key Concepts

| Term | Definition |
|------|-----------|
| **IDOR** | Accessing another user's object by supplying its identifier when authorization isn't checked |
| **BOLA** | OWASP's name for object-level authorization failure — the API-centric framing of IDOR |
| **Horizontal vs vertical** | Same-privilege cross-user access vs escalation to higher privilege |
| **Mass assignment** | Extra body fields (role/permissions) bound by the server, escalating a write IDOR |
| **Relay global ID** | GraphQL `node(id:)` opaque/base64 ID; nested relations often skip re-auth |

## Tools & Systems

- **Burp Suite (Repeater + Intruder)** — capture as A, replay as B; Intruder for ID ranges
- **ffuf** — sequential/UUID enumeration and hidden ID-parameter discovery
- **curl** — scripted verb tampering and two-session diffing
- **GraphQL introspection** — enumerate every id-taking query/mutation in one request

## Common Pitfalls

- **Calling a 200 OK an IDOR.** Empty arrays, redacted fields, and `"access denied"` bodies
  returned with status 200 are the #1 N/A driver — require the victim's actual data (see the
  Differential Gate).
- **Testing only reads.** The money is in write/delete IDOR — always test POST/PUT/PATCH/DELETE.
- **Forgetting cross-tenant.** Per-user checks frequently pass while `org_id`/`tenant_id`
  checks are absent — test a second org explicitly.
- **Stopping at a single read.** A standalone cross-tenant read pays low; chain to ATO,
  financial, or privilege escalation to demonstrate real impact.
- **Ignoring leaked IDs.** UUIDs are not a defense when they leak in other responses — harvest
  before assuming enumeration is infeasible.

## Related Skills & Chains

- **hunt-sqli** — SQLi that reads the users table hands you the IDs/UUIDs to drive IDOR at
  scale; blind extraction of `users.uuid` → mass IDOR-with-PII rather than a theoretical bug.
- **hunt-xss** — a filename-controlled download IDOR can feed response-header XSS; stored XSS
  viewed by a privileged user composes with membership/role IDOR for takeover.
- **hunt-ssrf** — internal-only object endpoints exposed by ID become reachable via SSRF egress;
  the two access-control gaps reinforce each other.
- Pairs with IDOR/BOLA recon during scope mapping: enumerate object-referencing routes first,
  then apply this skill's differential to confirm and exploit them. (No dedicated dork
  category — drive it from API/route discovery rather than search-engine dorks.)

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*
