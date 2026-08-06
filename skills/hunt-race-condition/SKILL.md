---
name: hunt-race-condition
description: 'Hunts race-condition / TOCTOU vulnerabilities on web applications and APIs — any
  one-time or limited-quantity action where a read→validate→write sequence has a gap: coupon /
  gift-card / store-credit multi-redemption, wallet double-spend and balance over-withdraw,
  vote / like / follow inflation, one-per-user and free-tier quota bypass, racing role/permission
  assignment, and exfiltration in the delete-mark-to-removal window. Centers the HTTP/2
  single-packet attack (James Kettle, DEF CON 31 2023) — Turbo Intruder engine=BURP2 with
  engine.queue + gate to land N requests in the kernel simultaneously, collapsing the window to
  microseconds — plus curl backgrounding and Python asyncio for limit-overrun, multi-endpoint
  races, and PIN brute inside a rate-limit window (Flatt single-sequence-sync). Includes
  defense bypasses (per-user rate limit, idempotency keys, unique constraints, app-layer mutex
  across distributed backends) and a measured proof gate (median of repeated runs). Use when
  testing /redeem /purchase /transfer /withdraw /vote /upgrade /delete or any single-use limit.
  Activates for race condition, TOCTOU, single-packet attack, Turbo Intruder, double-spend, and
  coupon reuse.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- race-condition
- TOCTOU
- single-packet-attack
- turbo-intruder
- double-spend
- limit-overrun
- coupon-reuse
- concurrency
- bug-bounty
- ATT&CK-T1190
- OWASP-A04
- CWE-362
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
- T1499
owasp:
- A04:2021-Insecure-Design
related_skills:
- hunt-business-logic
- hunt-idor
- hunt-mfa-bypass
---
# Hunt: Race Condition (TOCTOU)

## When to Use

Use this skill when the target enforces a **one-time or limited-quantity** constraint — a coupon
redeemable once, a balance that must not go negative, a one-vote-per-user rule, a free-tier quota
— and you suspect the check and the update are not atomic. A race condition exploits the gap
between *time-of-check* and *time-of-use* (TOCTOU): fire many identical requests so they all pass
the check before any of them commits the update.

Highest-value targets:

- **Financial** — gift-card/coupon multi-redemption, wallet double-spend, over-withdraw.
- **Reputation** — vote/like/follow inflation, leaderboard manipulation.
- **Account limits** — one-per-user enforcement and free-tier quota bypass.
- **Privilege flows** — racing a role/permission assignment during an account transition.
- **Deletion windows** — reading records between the delete-mark and the actual removal.

**Authorization:** only test targets covered by an explicit, written engagement scope. Races
mutate real state (credits, balances, votes) and the high-concurrency burst resembles a flood —
use your own test accounts and the **minimum** parallelism that proves the bug, then revert any
state you changed (refund credits, delete inflated votes). Coordinate before high-volume runs.

## Prerequisites

- **Burp Suite + Turbo Intruder** with the HTTP/2 single-packet engine (`Engine.BURP2`).
- A baseline of the legitimate single-use behaviour (do the action once, normally, first).
- Test accounts and disposable resources (a coupon, a small balance) you can race and reset.
- Optionally `tcpdump`/Wireshark to confirm all N `END_STREAM` frames land in one TCP segment.

## The Proof Gate (read first — non-negotiable)

The finding is **the limit actually overrun, with business value**, proven by the resulting
state — not by seeing two HTTP 200s. Races are noisy and intermittent; assert the bug only on a
measured, repeatable outcome.

**NOT confirmation:**
- Two `200 OK` responses with no proven state change — the second may have been a no-op.
- "The counter incremented twice" for a counter with no business meaning.
- A single lucky run — race reliability must be measured, not assumed.

**IS confirmation:**
- The one-time action took effect N>1 times: a coupon applied N times, a balance credited N×, a
  vote counted multiple times, a quota exceeded — shown in the account/ledger state afterward.
- A negative/over-drawn balance, a double-provisioned entitlement, or data read after a deletion
  mark.

**Workflow:** establish the single-use baseline → fire the burst → read the resulting state →
re-run 5+ times and report the success rate (e.g. 3/5). One-off "two 200s" is retracted.

## Workflow

### Step 1 — Map one-time / limited actions
Enumerate endpoints enforcing single-use or quantity limits — high-signal paths:
`/vote  /redeem  /purchase  /transfer  /withdraw  /upgrade  /delete  /apply-coupon  /faucet`.

### Step 2 — Trace the state machine
Find the read→validate→write sequence with a gap: an ORM `find`/`filter` (no
`SELECT ... FOR UPDATE`), an async chain without a transaction, a `votes++; save()` instead of an
atomic `UPDATE`, or a check and a debit in separate transactions/services.

### Step 3 — Establish the baseline
Perform the action once, legitimately. Record the normal single-use response and the resulting
state — this is what an overrun must visibly exceed.

### Step 4 — Single-packet attack (the modern primitive)
Pre-stage N requests on one HTTP/2 connection, withhold each stream's final byte, release them
together so they hit the kernel simultaneously (window ≈ server dispatch latency, microseconds):
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=1,
        requestsPerConnection=100,
        engine=Engine.BURP2,   # HTTP/2 single-packet engine — the key line
        pipeline=False,
    )
    for i in range(30):
        engine.queue(target.req, gate='race1')   # stage 30 identical requests
    engine.openGate('race1')                      # release all final bytes at once
    engine.complete(timeout=10)

def handleResponse(req, interesting):
    if req.status in ('200', '201', '202'):
        table.add(req)
```
For HTTP/1.1-only targets, fall back to last-byte sync or a curl/asyncio burst (Step 5).

### Step 5 — Fallback concurrency (HTTP/1.1)
```bash
# Background curl burst — coarse but works when HTTP/2 single-packet isn't available
REQ='-s -o /dev/null -w "%{http_code}\n" -X POST https://target/redeem
      -H "Cookie: $S" -H "Content-Type: application/json" -d {"code":"SAVE10"}'
for i in $(seq 1 30); do curl $REQ & done; wait
```
```python
# Python asyncio variant — fire N coroutines that all await the same prepared request
import asyncio, aiohttp
async def hit(s): 
    async with s.post(URL, json={"code":"SAVE10"}, cookies=CK) as r: return r.status
async def main():
    async with aiohttp.ClientSession() as s:
        print(await asyncio.gather(*[hit(s) for _ in range(30)]))
asyncio.run(main())
```

### Step 6 — Analyse and verify impact
Track multiple success responses, duplicate "redeemed" messages, or constraint-violation errors —
then **read the resulting state** to confirm doubled credits / multiple votes / multi-redemption.
The response is a hint; the state is the proof.

### Step 7 — Measure reliability
Re-run with decreasing parallelism (50 → 5 → 2) to gauge how tight the window is, and repeat the
full attack 5+ times. Report the success rate and the parallelism needed.

### Step 8 — Test variations
Try different account types/tiers, multi-endpoint races (two different endpoints that share
state), and server-load conditions. Distributed backends often don't share an app-layer lock.

### Step 9 — Chain
Compose with business logic (coupon/credit overrun) or IDOR (race a transfer on a victim's
beneficiary id). Document exact timing, parallelism, and success rate across runs.

## Payload / Bypass Reference

| Defense | Bypass |
|---------|--------|
| Per-user rate limiting | all requests pass the check before any increments the counter |
| Idempotency keys | send requests without a key, or race the key-generation itself |
| DB unique constraint | partial fulfilment before the constraint fires — both requests honoured |
| Expiring tokens | pre-stage requests with valid tokens, release simultaneously |
| App-layer mutex | distributed backends don't share locks — spread requests across servers |
| "Already used" check | check and update are separate — both pass before either commits |

Verification of the single-packet land: `tcpdump`/Wireshark should show all N `END_STREAM`
frames in one TCP segment within a single TLS record.

Disclosed grounding (accurate references): GitLab CVE-2022-4037; nopCommerce CVE-2024-58248
(two concurrent checkouts redeem one gift card via non-atomic balance check-then-debit);
Cosmos/Starport faucet double-mint (2022); Worldcoin World ID ~20-parallel verification bypass
(2023); Flatt Security "single-sequence sync" PIN brute inside the rate-limit window (2024);
James Kettle, "Smashing the State Machine," DEF CON 31 (2023) — the HTTP/2 single-packet primitive.

## Validation Gate (before reporting)

Confirm all three — the grounding gate that separates a finding from "two 200s":

1. **What can the attacker do now?** Show the one-time action succeeding N>1 times in the
   resulting **state** (screenshot/log of doubled credits, multi-redeemed coupon, exceeded quota),
   not just multiple success responses.
2. **What does the victim lose?** Quantify it: financial loss (doubled credits / double-spend),
   integrity damage (vote inflation), or access bypass (quota/one-per-user exceeded). A counter
   with no business value is not a finding.
3. **Reproducible in 10 minutes from scratch?** A ~20-line script runs against a fresh account,
   succeeds ≥3/5 attempts, and completes in under 10 minutes — with the parallelism and timing
   documented.

## Key Concepts

| Term | Definition |
|------|-----------|
| **TOCTOU** | Time-of-check to time-of-use — the gap between validating state and committing the change |
| **Single-packet attack** | HTTP/2 technique landing N requests in the kernel simultaneously (window ≈ µs) |
| **Limit overrun** | The exploit outcome: a one-time/limited action applied more times than allowed |
| **SELECT ... FOR UPDATE** | The row lock whose absence is the most common root cause |
| **Idempotency key** | A token making a repeated request a no-op; missing/raceable keys enable overrun |

## Tools & Systems

- **Burp Suite + Turbo Intruder (`Engine.BURP2`)** — the HTTP/2 single-packet engine; the primary tool
- **curl backgrounding / Python asyncio** — HTTP/1.1 fallback concurrency
- **tcpdump / Wireshark** — confirm all final bytes landed in one TCP segment
- **Test accounts + disposable resources** — coupons/balances to race and reset

## Common Pitfalls

- **Calling two 200s a bug.** Without a proven state change the second request may be a no-op —
  read the ledger/state.
- **Reporting a value-less counter.** Prove the counter has business meaning before filing.
- **One lucky run.** Race reliability must be measured — report success rate over 5+ runs.
- **Wrong transport.** `Engine.BURP2` single-packet needs HTTP/2; on HTTP/1.1 use last-byte sync
  or a tight burst, or the window is too wide.
- **Leaving state dirty.** Revert credits/votes you created during testing — don't leave the
  account inflated.

## Related Skills & Chains

- **hunt-business-logic** — every uniqueness/quota/coupon check in a logic flow is a race
  candidate; business-logic + race → coupon redeemed N times in one packet.
- **hunt-idor** — race a state-changing action on a client-supplied id (beneficiary/order) to
  combine TOCTOU with cross-object access.
- **hunt-mfa-bypass** — the OTP-submission race (concurrent valid codes before consumption) is a
  direct application of this primitive to a 2FA verify step.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures and James Kettle's single-packet research; see the source repo for the full
report citations.*
