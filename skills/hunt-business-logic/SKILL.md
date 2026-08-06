---
name: hunt-business-logic
description: 'Hunts business-logic / insecure-design flaws on web applications and APIs — abuses
  of intended functionality the code never validates: negative or overflow quantity in cart
  (qty=-3 floors a total to ~$0), decimal/fraction price-field overflow, price / currency /
  order-id tampering before or in-flight to a payment provider, client-trusted checkout amounts,
  price-per-unit mass-assignment (server reads price from the request body), coupon stacking and
  coupon/credit race-redemption, archived-price mid-flow swap (cart TOCTOU), workflow-step
  skipping (hit the post-verification endpoint directly), email/phone/payment verification bypass,
  IP rate-limit bypass via X-Forwarded-For/X-Real-IP header rotation, unsigned payment-webhook
  forgery, and unprotected employee/internal storefronts. Use when testing checkout/subscribe/
  verify/callback/webhook flows or any endpoint that trusts client-supplied data for pricing,
  entitlement, or authorization. Heavy emphasis on financial-impact-demonstrated cases. Activates
  for negative quantity, price tampering, currency swap, coupon stacking, verification bypass,
  webhook HMAC, and step-skip.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- business-logic
- insecure-design
- price-tampering
- negative-quantity
- coupon-abuse
- verification-bypass
- webhook-forgery
- rate-limit-bypass
- bug-bounty
- ATT&CK-T1190
- OWASP-A04
- CWE-840
- CWE-841
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
- T1565.001
owasp:
- A04:2021-Insecure-Design
related_skills:
- hunt-race-condition
- hunt-idor
- hunt-mfa-bypass
---
# Hunt: Business Logic / Insecure Design

## When to Use

Use this skill when the target exposes a flow whose **rules** can be abused even though every
individual request is well-formed — checkout, subscription, verification, payment callback, or
any endpoint that trusts client-supplied data to set a price, grant an entitlement, or make an
authorization decision. Business-logic bugs are not malformed input; they are the application
faithfully doing something it should never allow (a negative quantity, a $0.01 payment honoured,
a verification step skipped).

Highest-value targets:

- **E-commerce & payment** (checkout, payment callbacks) — free goods, price/currency tampering.
- **Marketplaces & gig apps** — identity/verification bypass enabling fraud.
- **Tiered SaaS** — unlocking entitlements without paying or verifying.
- **High-traffic consumer apps** — rate-limit bypass enabling spam, enumeration, abuse at scale.

Asset types that pay: checkout flows, subscription endpoints, callback/verification systems,
webhook handlers, internet-exposed employee/internal portals, and anything that trusts client
data for an authorization decision.

**Authorization:** only test targets covered by an explicit, written engagement scope. Payment
and verification testing touches money and other people's identities — use your **own** accounts
and test cards, never charge or verify a real victim, never complete fraudulent orders that ship
real goods, and refund/cancel any test transaction you create.

## Prerequisites

- Burp Suite (Proxy + Repeater) to intercept and tamper with every request in a flow, including
  redirects to third-party payment providers.
- Test accounts, sandbox/test payment cards, and a disposable coupon or two.
- The full captured flow: cart → checkout → payment → webhook/callback → fulfilment.
- `curl` for header-rotation and direct-API tests; a JS reader for client-side price logic.

## The Proof Gate (read first — non-negotiable)

The finding is **a concrete unintended outcome** — a free/discounted purchase, an entitlement
gained without paying, a verification bypassed, an abuse performed at scale — proven end-to-end,
not "the flow looks weird."

**NOT confirmation:**
- A request that *accepts* a tampered price/amount but the order is later corrected or rejected
  at capture — no loss occurred.
- A negative quantity reflected in the cart UI but recomputed server-side at payment.
- A webhook that returns 200 to a forged payload without the order actually being credited.

**IS confirmation:**
- An order **completes** at a price you tampered to (e.g. goods provisioned for $0.01), shown in
  the account/order state.
- A feature/entitlement is **enabled** without the required payment or verification (the action
  succeeds and the side effect persists).
- A rate-limited action runs unlimited times via header rotation, with the downstream effect
  (emails sent, accounts enumerated) observed.

**Workflow:** capture the legitimate flow as a baseline → tamper one variable (price, quantity,
currency, step, header) → confirm the **outcome** changed (order placed, entitlement granted),
not just that the request was accepted. An accepted-but-corrected request is retracted.

## Workflow

### Step 1 — Map authorization boundaries
Spider the target; identify pages/endpoints serving authenticated or privileged content (employee
portals, premium features, order pages) and test each unauthenticated. Mine JS bundles,
`robots.txt`, and `sitemap.xml` for internal paths.

### Step 2 — Negative / overflow quantity and price tampering
```http
POST /api/order HTTP/1.1
Host: target.com
Content-Type: application/json

{"items":[{"id":1,"qty":1,"price":50},{"id":2,"qty":-3,"price":50}]}
```
A missing `qty >= 1` guard lets `qty*price` drive the total negative → floors to ~$0 at capture
while goods still fulfil. Also test decimal/fraction overflow and `price` sent in the body
(mass-assignment): set `price=1` on a `PUT /seats` and see if billing trusts it.

### Step 3 — In-flight payment tampering
```http
POST /payment/initiate HTTP/1.1
Host: target.com

amount=0.01&currency=USD&order_id=12345&product_id=99
```
Intercept the redirect to the payment provider and modify `amount`, or swap `currency` to a
low-value one. Then test the confirmation/webhook:
```bash
# Forge a "success" webhook — only a bug if signature validation is absent/not enforced
curl -X POST https://target.com/payment/callback -H "Content-Type: application/json" \
  -d '{"status":"success","amount":"0.01","order_id":"12345","transaction_id":"fake-txn"}'
```

### Step 4 — Coupon stacking / archived-price swap
Apply multiple coupons or re-apply one; start checkout on a new price-link then mid-flow swap
`price_id` back to an archived cheaper price (the join "price.active AND price ∈ link.allowed" is
often missing). Confirm the cheaper charge actually provisions the higher tier.

### Step 5 — Workflow-step skipping / verification bypass
```bash
# Hit the post-verification endpoint directly with an UNVERIFIED session
curl -s -X POST https://target.com/api/monitoring/enable \
  -H "Cookie: session=<unverified_session>" -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com"}'
# Replay a valid verification token on a different account
curl -X POST https://target.com/verify -d 'token=VALID_TOKEN_FROM_A&email=b@example.com'
```
If it succeeds, the gate is UI-only. Also check if `verified=true` is a client-set cookie/param.

### Step 6 — Rate-limit bypass via header rotation
```bash
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" -H "X-Real-IP: 10.0.0.$i" \
    -H "Content-Type: application/json" -d '{"email":"victim+'"$i"'@example.com"}' \
    -o /dev/null -w "%{http_code}\n"
done
```
All 200s = the server trusts a spoofable header instead of the connection IP.

### Step 7 — Unprotected internal / employee surfaces
```bash
curl -s https://target.com/robots.txt  | grep -iE "disallow|allow"
curl -s https://target.com/sitemap.xml | grep -iE "employee|internal|staff|summit|admin"
curl -s https://target.com/assets/app.js | grep -oE '"/(employee|internal|staff|admin|summit)[^"]*"' | sort -u
```
Test discovered paths unauthenticated — draft/channel storefronts often retain full order
functionality.

### Step 8 — Phone/callback verification
Whenever a flow accepts a callback number, set it to a number you don't own and check whether the
platform grants trust on **submission** versus **OTP confirmation**.

### Step 9 — Validate business impact and chain
For each finding, name the financial/privacy/access loss and document the end-to-end chain
(e.g. negative-quantity → $0 order → goods shipped). Compose with race-condition (coupon
overrun), IDOR (tamper a beneficiary/order id), or verification-skip + mass-assignment
(`verified:true, role:admin`) → ATO.

## Payload / Bypass Reference

| Defense | Bypass |
|---------|--------|
| IP-based rate limiting | rotate `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP`/`CF-Connecting-IP` per request |
| CAPTCHA on a web form | call the underlying API endpoint directly (CAPTCHA only on the page) |
| Email-verification gate | hit the post-verify API directly; replay a valid token; check client-set `verified` |
| Server price validation | swap to a lower-value currency; try `$0.00`/negative; point order_id at a cheaper product |
| Webhook HMAC | send no/empty signature (is it enforced at all?); replay an unmodified webhook (anti-replay?) |
| Auth on internal pages | try unauthenticated; try a low-priv account; try `/employee/../employee/` |
| Phone OTP | submit someone else's number; trust granted on submission vs OTP confirmation? |

Grounding (disclosed): Upserve/OLO negative-quantity (H1 #364843); Krisp price-per-unit
mass-assignment `PUT /v2/seats` (H1 #1446090); Stripe archived-price mid-flow swap (H1 #1328278);
Stripe fee-discount race (H1 #1849626) and Reverb gift-card race (H1 #759247) — coupon/credit
overruns that pair with hunt-race-condition.

## Validation Gate (before reporting)

Confirm all three — the grounding gate that separates a finding from "the flow looks weird":

1. **What can the attacker do now?** Be specific and concrete: "an unauthenticated user places an
   order for physical goods at $0," "an attacker enables monitoring for an email they don't own,"
   "unlimited subscription emails to any address." A tampered request that gets corrected before
   capture fails this gate.
2. **What does the victim lose?** Name an attributable loss: financial (free goods, fraudulent
   payment), privacy (number spoofed, unauthorized monitoring), service abuse (spam at scale), or
   trust degradation (unverified identity honoured). Purely theoretical loss → re-evaluate severity.
3. **Reproducible in 10 minutes from scratch?** From a fresh (or no) account, follow your written
   steps to the impact in under 10 minutes; if you can't, the methodology is incomplete — refine
   before reporting.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Business-logic flaw** | Abuse of intended functionality the code never validates (not malformed input) |
| **Negative-quantity** | `qty*price` with no `qty>=1` guard drives a total to ~$0 while goods fulfil |
| **Mass-assignment** | Server reads a trusted field (`price`, `verified`, `role`) from the request body |
| **Step-skip** | Reaching a post-verification endpoint directly when the gate is UI-only |
| **Webhook forgery** | Posting a fake "success" callback because HMAC/signature isn't enforced |
| **Header-spoof rate-limit bypass** | Rate limit keyed on a spoofable `X-Forwarded-For` instead of connection IP |

## Tools & Systems

- **Burp Suite (Proxy + Repeater)** — intercept and tamper price/quantity/currency/step across the flow
- **curl** — header-rotation rate-limit tests and direct post-verification API calls
- **JS bundle / robots / sitemap recon** — discover unprotected internal storefronts and endpoints
- **Sandbox payment cards + test accounts** — exercise checkout without real fraud

## Common Pitfalls

- **Calling an accepted tamper a bug.** If the price/quantity is corrected at capture, no loss
  occurred — confirm the order completes at the tampered value.
- **Stopping at the UI.** A negative quantity in the cart UI is nothing if the server recomputes —
  follow it through payment capture.
- **Forging a webhook without checking enforcement.** A modified payload only "passes" if
  signatures aren't validated — also test an unmodified replay for anti-replay gaps.
- **Filing self-inflicted bugs.** Use your own accounts and test cards; never complete fraudulent
  orders shipping real goods.
- **Vague impact.** "The flow looks weird" is not a finding — name the dollar/PII/access loss.

## Related Skills & Chains

- **hunt-race-condition** — coupon/credit/quota checks in a logic flow are race candidates;
  business-logic + race → coupon or gift-card redeemed N times in one packet.
- **hunt-idor** — flows that trust a client-supplied id (order_id, beneficiary_id, tenant_id)
  overlap directly with IDOR; step-skip + IDOR → act on a victim's object.
- **hunt-mfa-bypass** — verification-skip and email/phone-change flows that don't re-challenge
  feed directly into MFA bypass and ATO.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*
