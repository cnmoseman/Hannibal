# Enrolling operators

> [Documentation](README.md) / Enrolling operators

**What it is.** How an operator goes from "not on the team" to "pushing findings over mTLS," and how a lead takes them off again. The mechanism is a **token + CSR** self-enrollment: the lead issues a one-time join token, the operator's machine generates its own keypair and certificate request, and the signer mints a client cert whose fingerprint is recorded in the live trust store. The operator's private key never leaves their box.

## Why token + CSR

The design goal was "add an operator from the dashboard" without weakening the mTLS decision. The token + CSR flow does exactly that: self-service onboarding, the private key stays local, and trust moves from a static file to a runtime, DB-backed store so add and revoke work live. (The alternatives, pre-minting certs by hand or switching operators to API keys, either aren't self-service or reverse the mTLS choice. See the [operator-management roadmap](../roadmap-operator-management.md).)

## The enrollment flow

1. **Lead issues a token.** From the [Operators tab](07-operators-tab.md) (or `POST /admin/operators`), the lead names the operator and the engagement(s) to grant. The CP stores only the token's **hash** and shows the plaintext **once**. Tokens are single-use and expire (24h default).
2. **Operator generates a keypair + CSR locally.** An EC P-256 key and a **CN-only** CSR with subject `CN=operator:<id>` and **no SANs**, exactly the shape the signer's policy requires.
3. **Operator redeems the token.** They POST `{token, csr}` to `/v1/enroll`, the one endpoint reachable without a client cert. The operator id and engagements come from the **token**, never the request body.
4. **The signer mints the cert.** The CP forwards the CSR to the internal signer sidecar, which re-checks the CN/SAN policy and has step-ca sign the leaf.
5. **Trust is recorded live.** The CP stores the new cert's fingerprint in the `operator_certs` trust store and returns `{cert, ca}`. The operator is now live on mTLS, no restart.

> [!IMPORTANT]
> `/v1/enroll` is the **only** pre-certificate endpoint, and the one-time token is its entire credential. Tokens are single-use, short-TTL, and hashed at rest; nginx strips every identity header on that route so nothing downstream can mistake an enrolling client for an already-authenticated operator.

## The lead-side helper: `mint-operator.sh`

On the CP box, `scripts/mint-operator.sh <operator-id> [engagement-id]` scripts the whole flow (engagement defaults to `eng-1`):

1. Issues the join token via the lead API.
2. Generates the operator's EC P-256 key and CN-only CSR.
3. Redeems the token at `/v1/enroll`, parsing out the cert and CA.
4. Writes a hand-off bundle to `~/operators/<id>/`:

| File | Give to operator? | Notes |
|---|---|---|
| `<id>.key` | yes, **secret** | the private key |
| `<id>.crt` | yes | the client cert, identity `operator:<id>` (10y TTL; revoke is the kill switch, not expiry) |
| `ca.crt` | yes | the team CA, the client verifies the CP's TLS against this |
| `CONNECT.txt` | reference | base URL + which file is which |

In the Hannibal Client, the operator opens the **Team** tab, chooses **Set up connection**, and enters the Command Post URL, their operator id (the same name the lead enrolled), and the one-time join token. The client generates the key and CSR locally, enrols, and wires in the returned cert on its own, so there is nothing to copy by hand. A valid enrolled cert gets `200`; anything else gets `403`. Token enrolment is the only in-app way to connect: the older paste-a-cert-bundle form has been removed. If a lead pre-mints a bundle with `mint-operator.sh` instead, the operator points `config.yaml` at those files directly.

> [!NOTE]
> This helper runs the *real* enrollment path. It generates the key and CSR on the box for convenience, but in a stricter setup the operator runs the keygen + CSR themselves so the private key is never handled anywhere but their machine. The endpoint is identical either way.

## Managing the connection after enrolling

Once enrolled, the operator manages the connection from the Team tab without needing a fresh token:

- **Disconnect / Reconnect.** Disconnect pauses syncing but keeps the enrolment, so pushes stop and the status console reads "disconnected." Reconnect turns it back on. This is a local pause, not a revoke: the cert stays valid and trusted on the Command Post.
- **Verify TLS.** The operator can toggle server-cert verification after enrolling, from the "Manage this connection" panel.
- **Rotate the team CA.** If the lead rotates the team CA, the operator pastes the new CA into that same panel to replace the pinned one. Verification is turned on when they do, since a pinned CA that is not checked buys nothing.

None of these touch the operator's identity or key. Changing the identity still means a new enrolment with a new token. To cut an operator off for real, the lead revokes on the Command Post (below); a local Disconnect only pauses their own client.

## Offboarding: `revoke-operator.sh`

`scripts/revoke-operator.sh <operator-id>` calls `POST /admin/operators/<id>/revoke`. It **tombstones every cert** the operator holds (`operator_certs.revoked_at`) and drops all their engagement grants, so their pushes stop being accepted on the **very next request**: no restart, no waiting for expiry. The script then probes the local mTLS door with the old cert and expects a `403`: the cert is still CA-valid so nginx admits it, but the app rejects the now-untrusted fingerprint.

Revocation is a tombstone, not a delete: history stays auditable, and re-running `mint-operator.sh` reactivates the operator with a fresh cert.

## Tips & gotchas

- **Certs are long-lived (10y default), revoke-gated.** Expiry is not the control: the lead's **revoke** is the kill switch, and it takes effect on the operator's next request. Re-mint only to rotate a key. An IP change on the server never forces a re-enroll either; trust is by fingerprint (see [Deployment](16-deployment.md)).
- **CN-only CSRs only.** The signer refuses any CSR carrying a SAN (dNSName, IP, URI, or even an email) because those are server-cert and impersonation vectors. A real enrollment CSR is CN-only.
- **Revoke kills all certs at once.** To rotate one compromised key without offboarding, tombstone that single fingerprint in the DB (see the [AWS runbook](../deploy-aws.md) §10).
- **After revoking, delete the stale bundle** from `~/operators/<id>`.

---
**Related:** [07. Operators tab](07-operators-tab.md), [14. Security model](14-security-model.md), [13. The sync protocol](13-sync-protocol.md)
