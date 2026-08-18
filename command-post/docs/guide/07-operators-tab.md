# Operators tab

> [Documentation](README.md) / Operators tab

**What it is.** The lead's management console: invite operators onto the Command Post, grant and revoke their engagement access, assign them targets, and see the deconfliction map of who's on what. Everything here is behind the lead door. Operators can never reach it. It is organized as four cards.

## Invite an operator

The **Invite** card issues a one-time **join token** for a new operator. You enter the operator id and the engagement(s) to grant, and the CP returns a token shown **once**. Hand that token to the operator; they redeem it from their Hannibal Client, which generates a keypair and CSR locally and self-enrolls over mTLS. The private key never leaves their machine.

> [!IMPORTANT]
> The join token is displayed one time and only its hash is stored. If it scrolls away before you copy it, you can't recover it. Reissue a new one. Tokens are single-use and short-lived (24h by default).

The full mechanics of the token + CSR flow, and the `mint-operator.sh` helper that scripts it on the box, are in [Enrolling operators](12-enrolling-operators.md).

## The roster

The **Roster** card lists every operator with their status and engagements. Per row:

- **Grant**: add the operator to another engagement. This is a pure enrollment grant: no re-enrollment, no new cert. It takes effect on the operator's next request.
- **Revoke**: fully revoke the operator: tombstone **every** cert they hold and drop all their engagement grants. Their pushes stop being accepted on the very next request: no restart, no waiting for cert expiry.

Revocation is a tombstone, not a delete: the operator's history stays auditable, and re-inviting them later reactivates the record.

## Assign work

The **Assign** card directs an operator to a target. You pick the operator, the engagement, a **target type** (`host` / `ip` / `cve` / `asset`) and value, and an optional note. The assignment shows up as annotation across the board: the operator's initials badge on the matching assets, a row in Coverage, an entry in the deconfliction map.

> [!NOTE]
> You can only assign to an operator **enrolled** in that engagement. Assigning to an un-enrolled operator returns a conflict asking you to grant the engagement first. This prevents phantom assignments to operators who could never act on them.

Assignments are advisory: they never gate a push. When the operator later pushes a finding touching that target, the assignment auto-advances from `assigned` to `in_progress`.

## Deconfliction

The **Deconfliction** card is the anti-collision view: every target with more than one operator on it, **collisions first**, each tagged so nobody unknowingly double-works `8.8.8.8`. You can export the full map as CSV for the report. This is important enough to get its own page. See [Deconfliction](10-deconfliction.md).

## Tips & gotchas

- **Grant ≠ invite.** Grant adds an *existing* operator to another engagement. Invite onboards a *new* one with a token. Grant issues no cert.
- **Revoke is instant and total.** It kills every cert the operator holds at once. To rotate a single compromised key without offboarding, tombstone that one fingerprint in the database directly (see the [AWS runbook](../deploy-aws.md) §10).
- **Assign needs enrollment first.** A 409 on assign means the operator isn't in that engagement yet: grant it, then assign.

---
**Related:** [12. Enrolling operators](12-enrolling-operators.md), [08. Coverage tab](08-coverage-tab.md), [10. Deconfliction](10-deconfliction.md)
