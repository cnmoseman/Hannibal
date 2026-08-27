# Security model

> [Documentation](README.md) / Security model

**What it is.** The whole enforcement story in one place: the two doors, how mTLS identity is established and why it can't be forged, the fail-closed guards, and the RBAC invariants that keep an operator from ever acting as a lead. The reconciliation logic is pure and separately tested; this page is about who is allowed to call it.

## The two doors

Everything follows from the split introduced in [Overview](01-overview.md):

- **The lead door**: the app's own port. HTTP Basic against **named lead accounts** (PBKDF2-hashed, per-account salt). All `/admin/*` management lives here.
- **The operator door**: nginx on `:8443`, terminating **mTLS**. Identity is the client cert. All `/v1/*` operator actions live here, RBAC-scoped to the operator.

nginx also **blocks `/admin` on the operator door** (returns 404 there), so even a valid operator cert can't reach management. And the lead door is never exposed publicly. It's reached locally or via SSH tunnel.

## Establishing mTLS identity

nginx terminates TLS with `ssl_verify_client optional` (so the pre-cert `/v1/enroll` route stays reachable) pinned to TLS 1.2 (TLS 1.3's post-handshake client auth breaks valid clients). On a verified request it passes the app exactly **three** identity headers:

- `X-SSL-Client-Verify` (the handshake result),
- `X-SSL-Client-S-DN` (the subject),
- `X-SSL-Client-Cert` (the **whole** escaped peer PEM).

The app derives its **own** SHA-256 over the leaf's DER from that PEM (matching the fingerprint in the trust store) rather than trusting any precomputed hash. The subject maps to an operator id (`CN=operator:<id>` or `SAN=<id>@team`), re-validated against a strict charset; a malformed subject maps to the empty string and is rejected. Default-deny throughout.

## Why headers can't be forged

Two mechanisms close header spoofing:

1. **nginx strips every identity header it does not itself set** (`X-SSL-Client-Fingerprint`, `-Sha256`, `-San`, `-Subject`, `-Escaped-Cert`, and the rest), so a client cannot inject a spoofed fingerprint or SAN through the proxy.
2. **The `X-CP-Proxy-Auth` shared secret.** nginx injects a secret header on proxied requests. The app trusts client-cert headers **only** when that secret is present and matches (constant-time compare). A request hitting the plain-HTTP app port directly (bypassing nginx) carries no valid secret, so it yields **no identity** no matter what `X-SSL-Client-*` headers it forges.

> [!IMPORTANT]
> This is the fix for a real impersonation vector: without the proxy secret, anyone who could reach the app's `:8000` door directly could forge `X-SSL-Client-*` headers and act as any operator. Keeping `:8000` private and requiring the proxy secret is what closes it, which is why the deployment guidance is adamant that only the mTLS port is ever exposed.

## Fail-closed guards

Default-deny is the consistent posture, and several boot/runtime guards make it fail closed:

- **Production secret hygiene.** In `COMMAND_POST_ENV=production` the app **refuses to boot** if any secret (proxy secret, lead password, signer token) is blank or a known dev default. See [Configuration](03-configuration.md).
- **The signer fails closed** on an unset bearer token, an unparseable CSR, or any CSR carrying a SAN. It signs only a CN-only `operator:<id>` request.
- **Enrollment tokens default-deny**: a bad, used, or expired token (or one with an unparseable expiry) is rejected; the redeem check never fails open.
- **Constant-time comparison** (`hmac.compare_digest`) guards every secret check: passwords, tokens, the proxy secret.

## The signer sidecar

The signer is the **only** process holding a CA signing credential, and it has no public port. A CP compromise can only *ask* the signer to sign, and the signer re-enforces its own CN/SAN policy and bearer secret before it does. That keeps the blast radius of an app compromise away from the CA.

## The RBAC invariants

These must always hold:

- **Management is lead-auth only** and unreachable through the operator door.
- **Operators are scoped to themselves**: they read and patch **only their own** assignments, may set status only (`in_progress`/`done`, never `assigned`), and can never assign work to anyone.
- **Push is engagement-scoped**: an operator may push only to engagements it is enrolled in, checked live per request.
- **Every add / revoke / grant / assign / push is audited** into the hash-chained log. This management chain is **keyless and self-anchored** by design (accepted, tracked): the hash linkage alone catches only an in-place edit/reorder/splice of a store you already hold — real tamper-evidence against a wholesale rewrite or tail truncation comes from the **off-box mirror + reconciliation**, which must be configured in production. See [15. Audit chain](15-audit-chain.md).

## Trust is live

The app reads trust and enrollment **per request** from the database, never from a boot snapshot, so a lead's grant or revoke takes effect on the operator's very next request, with no restart. Revocation tombstones certs (auditable), it doesn't delete them.

## Tips & gotchas

- **Never expose the app port.** The proxy-auth fix depends on `:8000` (and step-ca, Postgres, the signer) staying on the private network.
- **A revoked operator still passes nginx.** Their cert is CA-valid, so the handshake succeeds. The app rejects the untrusted fingerprint. A `403` after revoke is the system working.
- **Malformed identity = no identity.** A tampered CN doesn't fall through to the SAN; the whole subject is rejected. The server treats "not clearly a valid operator" as "not an operator."

---
**Related:** [03. Configuration](03-configuration.md), [12. Enrolling operators](12-enrolling-operators.md), [15. Audit chain](15-audit-chain.md)
