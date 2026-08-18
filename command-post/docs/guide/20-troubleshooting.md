# Troubleshooting

> [Documentation](README.md) / Troubleshooting

**What it is.** The failure modes you'll actually hit, and what each one means. Many "errors" here are the system working as designed: a `403` after a revoke, a `cert-init` container showing `Exited`. This page tells the real problems from the expected ones.

## The server won't boot

- **`RuntimeError` about blank/default secrets on startup.** You set `COMMAND_POST_ENV=production` while a secret (proxy secret, lead password, signer token) is still blank or a known dev default. This is the fail-closed guard. Set every secret to a fresh value (`openssl rand -hex 32`) and boot again. See [Configuration](03-configuration.md).
- **Boot fails during migrations.** A migration couldn't apply: most often a non-idempotent statement on a legacy volume the runner re-executed. Migrations must be idempotent; check the newest one. See [Data model & schema](17-data-model.md).
- **Warning "running with blank/default secrets" but it boots anyway.** You're in development mode. Fine locally; set the secrets before exposing the box.

## Operators can't connect

- **`403` from the operator door on every request.** Expected if you presented no client cert (that's the "mTLS is up" signal). If an *enrolled* operator gets it: their cert fingerprint isn't trusted. Check they enrolled successfully and weren't revoked.
- **`403` right after a revoke.** Correct. A revoked cert is still CA-valid so nginx admits the handshake, but the app rejects the untrusted fingerprint. Revoke is working.
- **"client sent no required SSL certificate" / 400.** The client didn't present its leaf. In the agent this was the httpx `cert=` tuple not presenting the cert. The fix is an explicit TLS context with `load_cert_chain`. Check the operator's cert/key paths and that Verify TLS is on.
- **Timeout (not a 403) reaching the operator port.** A network/security-group problem, not an auth one. The mTLS door never times out a reachable client, it 403s. On AWS this is almost always the security-group rule on the wrong SG (see the [runbook](../deploy-aws.md) §2).

## Enrollment fails

- **`403 invalid or expired token`.** The token is unknown, already used, or past its TTL. Tokens are single-use and 24h by default. Reissue a fresh one from the [Operators tab](07-operators-tab.md).
- **`502 enrollment signing failed`.** The signer rejected or couldn't sign the CSR. Most common cause: the CSR carried a SAN, or its CN wasn't exactly `operator:<id>`. Enrollment CSRs must be CN-only. The token is released so you can retry. See [Enrolling operators](12-enrolling-operators.md).
- **The join token scrolled away.** It's shown once and only its hash is stored. It can't be recovered. Reissue.

## Dashboard issues

- **Can't reach the dashboard.** It's on the lead door, not the public mTLS port. Locally that's `127.0.0.1:8009`; in the cloud, an SSH tunnel. It is never exposed publicly.
- **`/admin/...` returns 404.** If you're hitting it through the operator (mTLS) door, that's deliberate: management is blocked there. Use the lead door.
- **The board is empty / numbers look wrong.** Almost always the wrong engagement is selected in the picker. The board is always scoped to one engagement.
- **Audit Integrity shows "bad."** Not cosmetic: the audit log failed verification (edited/reordered/dropped entries). Treat it as an incident; preserve the store and investigate. See [Audit chain](15-audit-chain.md).

## Sync issues

- **A retried push didn't change the counts.** Expected: idempotency recognized the identical batch as a replay (`idempotent_replay: true`) and applied it as a no-op. A genuine change gets a new key and flows through.
- **A finding shows the wrong operator's `data`.** Data ownership: at a `last_seen` tie only the current owner may change `data`. A strictly-newer scan takes ownership; a co-reporter can't seize it. This is the convergence rule, not a bug. See [Core concepts](04-core-concepts.md).
- **Concurrent pushes to the same fingerprint left odd state.** The known non-atomic-merge caveat (F4): two *truly concurrent* pushes to one fingerprint can tear `(last_seen, data)`. It self-heals on the next fresher scan; before heavy concurrent pushing, serialize per engagement. See the [runbook](../deploy-aws.md) §11.

## Certificate / IP issues

- **Operators can't verify the server after an IP change.** The server cert self-heals to the new public IP within the cert-refresh timer's window (boot + every 6h). Operators only need the new IP (a one-field URL change); trust is by fingerprint, so no re-enrollment. A static IP avoids even that. See [Deployment](16-deployment.md).
- **`cert-init` shows `Exited (0)`.** Not an error: it's a one-shot bootstrapper.

## Tips & gotchas

- **A 403 is usually the system working.** No cert, revoked cert, wrong door: all correctly rejected. Read *which* 403 before assuming a bug.
- **Empty board = wrong engagement**, nine times out of ten.
- **`make down` deleted your data.** It runs `down -v`. If the CA/certs volumes are gone, re-issue the CA and every operator cert.
- **When in doubt, run `make test`.** The stdlib-only suite proves the logic independent of any deployment problem.

---
**Related:** [03. Configuration](03-configuration.md), [14. Security model](14-security-model.md), [16. Deployment](16-deployment.md)
