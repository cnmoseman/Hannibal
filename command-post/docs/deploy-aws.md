# Deploying the Command Post on AWS (EC2 + Docker Compose)

This is a tested single-instance deployment: one EC2 box running the whole stack
(`postgres` + `step-ca` + `cert-init` + `nginx` + `command-post` + `signer`) via
`docker compose`. It is stateful (the team CA and the Postgres roster/findings must
persist), so a single durable instance beats ECS/Fargate/k8s here.

The steps below were run end-to-end against Ubuntu 24.04/26.04. Where a value is
deployment-specific (public IP/port), it is called out.

---

## How operators connect (and the two run modes)

An operator's **Hannibal Client (HC)** reaches the **Command Post (CP)** over **mutual TLS** —
both sides present a step-ca-issued cert. The HC gets its cert once, via a token + CSR
enrollment ([Enrolling operators](guide/12-enrolling-operators.md)); after that it pushes
findings/audit (`POST /v1/push`, `POST /v1/audit`) and pulls shared events (`GET /v1/pull`)
on every session. The public entry point is **nginx**: it terminates mTLS on `CP_PUBLIC_PORT`
(e.g. `:8218`), verifies the client cert against the team root CA (a bad/absent cert gets
`403` on every route **except** the certless `/v1/enroll`, which is token-gated instead), injects
the `X-CP-Proxy-Auth` proof-of-proxy secret, and proxies inward to the app on the private
`:8000`. The app then authenticates by cert **fingerprint** against its live trust store and
applies per-engagement RBAC.

**Two run modes — know which one your box is in:**

| | SSH-tunnel-only (lead only) | Public mTLS door (operators) |
|---|---|---|
| Services up | `postgres step-ca cert-init command-post signer` | …**plus `nginx`** |
| Public listener | none public; `127.0.0.1:8009` loopback (base compose) | `0.0.0.0:CP_PUBLIC_PORT` via nginx |
| Who can reach it | you only, via `ssh -L 8009:localhost:8009` → lead dashboard | any enrolled operator, over the internet |
| SG inbound | `22` only | `22` + `CP_PUBLIC_PORT` |
| Internet attack surface | **none** (SSH only) | the mTLS door (certless → 403; `/v1/enroll` rate-limited) |

> The `127.0.0.1:8009` loopback binding is published by the **base `docker-compose.yml`** — it is
> loopback-only (`127.0.0.1` host_ip), so it is never web-exposed, and it is what makes the lead
> admin API (`scripts/mint-operator.sh`, `revoke-operator.sh`) and the dashboard reachable on the box
> / via SSH tunnel out of the box. (The old git-ignored `docker-compose.override.yml` that used to add
> `:8009` is no longer required.)

If `docker compose ps` shows **no `nginx`** and `sudo ss -tlnp` shows only `0.0.0.0:22` plus
`127.0.0.1:8009`, you are in **SSH-tunnel-only** mode: remote operators **cannot** connect
(the app's direct `:8000` door only trusts operator identity that arrives *through* nginx with
the proxy secret). That is a safe, zero-internet-attack-surface way to run the CP solo.

**To turn on the public operator door:**

1. Start nginx (`cert-init` is a harmless one-shot that re-runs and exits 0):
   ```
   docker compose up -d cert-init nginx
   docker compose ps               # nginx should read "Up"
   sudo ss -tlnp | grep 8218       # now bound on 0.0.0.0:<CP_PUBLIC_PORT>
   ```
2. Open the security group inbound for `CP_PUBLIC_PORT` (see §2) — operator IPs, or `0.0.0.0/0`.
3. Enroll operators (`scripts/mint-operator.sh <id> [engagement]` — engagement defaults to `eng-1`) and hand off their bundle.

**Crashed vs never-started:** `docker compose ps -a` — if `nginx` shows `Exited` it failed to
start (check `docker compose logs nginx`, usually a missing `/certs` file or a bad config); if
it does not appear at all, it was simply never brought up (a subset `docker compose up`).

---

## 1. Instance

- **AMI:** Ubuntu 22.04 / 24.04 / 26.04 LTS.
- **Type:** `t3.medium` (2 vCPU / 4 GB) for real use. A free-tier `t3.micro`/`t3.small`
  (1–2 GB) works for a smoke test **only with swap** (step 3) — the five-service stack
  plus two image builds will OOM on 1 GB otherwise. Resize later with a stop/start; the
  EBS volume and all data are preserved.
- **Elastic IP:** optional. Without one, the box's public IP changes on stop/start — the
  self-healing cert timer (§8) re-mints the server cert for the new IP automatically, and you
  tell operators the new IP (a rare, one-field change on their side: same URL host, no
  re-enrollment). Allocate an EIP only if you want the address to never change at all.
- **Root EBS:** 30 GB `gp3`, ext4 (Ubuntu default). Enable encryption at rest.
- **Key pair:** download the `.pem`. On Windows, OpenSSH refuses a world-readable key —
  lock it down before use:
  ```powershell
  icacls "C:\path\CommandPost.pem" /grant:r "$($env:USERNAME):R" /inheritance:r
  ```

## 2. Security group

Inbound (stateful — you do **not** need matching outbound rules for these):

| Port | Proto | Source | Why |
|------|-------|--------|-----|
| `8218` (your `CP_PUBLIC_PORT`) | TCP | operator IPs, or `0.0.0.0/0` | mTLS operator ingress — safe open, a bad/absent client cert gets 403 |
| `8219` (your `CP_LEAD_PORT`) | TCP | lead IPs, or `0.0.0.0/0` | mTLS **lead dashboard** ingress (optional; see §12); lead-cert-only, others rejected at the handshake |
| `22` | TCP | your admin IP | SSH |

**Never** expose `8000` (app), `9000` (step-ca), `5432` (Postgres), `9001` (signer/MinIO)
— they stay on Docker's internal network. The direct `:8000` door bypasses nginx's mTLS;
keeping it private is what the `X-CP-Proxy-Auth` header-injection fix relies on.

> Gotcha: add the `8218` rule to the **same** security group that already carries your
> working SSH (22) rule — that is the SG attached to the instance. Editing a different SG
> is the #1 "I opened it but it still times out" cause.

## 3. Host prep (on the box)

```bash
# Swap (required on a 1–2 GB box; cheap insurance on 4 GB)
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

# Docker + compose plugin + make + envsubst
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 make gettext-base
sudo usermod -aG docker "$USER"          # log out/in (or new SSH session) for it to take
sudo systemctl enable --now docker
```

## 4. Get the code onto the box

> **Fast path.** Once the code is on the box, `scripts/install.sh` does §5–§7 in one shot:
> it writes a `.env` with strong secrets and `COMMAND_POST_ENV=production`, brings up the mTLS
> stack, waits for health, and verifies the door. Run `./scripts/install.sh` (interactive) or
> `./scripts/install.sh --yes` (accept defaults, auto-detect the public IP), then jump to §8.

The Command Post lives in `command-post/` inside the Hannibal repo. Put it on the box either way:

- **git clone** the repo — the box then tracks a branch, and later updates are `git fetch && git
  reset --hard <branch>` followed by `docker compose up -d --build` (rebuilds only what changed).
  This is how the live box is maintained; it gives a full checkout at `~/hannibal/command-post`.
- **tar-over-ssh** from a machine that already has the repo (no repo credentials needed on the
  box), which gives `~/command-post`:

```bash
tar czf - --exclude='command-post/.venv' --exclude='__pycache__' \
    --exclude='.pytest_cache' --exclude='command-post/.env' \
    command-post | ssh -i key.pem ubuntu@<ELASTIC_IP> 'tar xzf - -C ~/'
```

## 5. Configure `.env`

```bash
cd ~/hannibal/command-post      # or ~/command-post if you used the tar copy
cp .env.example .env
```

Set **every** secret to a fresh value and turn on the production guard. The app REFUSES
to boot (`assert_secure_config`) if `COMMAND_POST_ENV=production` and any secret is blank
or a known dev default:

| Key | Value |
|-----|-------|
| `COMMAND_POST_ENV` | `production` |
| `CP_PUBLIC_PORT` | `8218` (or your chosen external port) |
| `SERVER_FQDN` | the public IP (or EIP/DNS) — folded into the server-cert SANs; the cert-refresh timer (§8) keeps it pointed at the current public IP for you |
| `CP_PROXY_SECRET` | `openssl rand -hex 32` (nginx↔app shared) |
| `POSTGRES_PASSWORD` | `openssl rand -hex 16` (also update `DATABASE_URL`) |
| `LEAD_USER` / `LEAD_PASS` | the single account — gates the dashboard, read APIs, and admin |
| `COMMAND_POST_VIEWER_PASS` | leave **blank** (optional read-only second login; blank = lead-only) |
| `STEPCA_INIT_PASSWORD` | protects the CA signing key |
| `SIGNER_TOKEN` | app↔signer shared secret |
| `MINIO_ROOT_USER` / `_PASSWORD` | artifact store |
| `COMMAND_POST_MIRROR_BACKEND` | `s3` (off-box audit mirror; see §9) |
| `COMMAND_POST_MIRROR_BUCKET` | the Object-Lock bucket name (see §9) |
| `COMMAND_POST_MIRROR_PREFIX` | `audit-mirror/` (key prefix inside the bucket) |
| `COMMAND_POST_MIRROR_REGION` | the bucket's region (e.g. `us-east-1`) |

The mirror needs **no AWS keys** — boto3 uses the EC2 **instance role** via IMDS, exactly like the cert-refresh timer (§8). Leaving the `COMMAND_POST_MIRROR_*` keys unset simply disables the mirror (the audit badge falls back to self-consistency only). (`LOCALSTACK_*` is a dev AWS mock — irrelevant on real AWS.) `chmod 600 .env`.

> **The optional hardening is prompted for you.** `scripts/install.sh` asks whether to enable at-rest encryption (§11) and to set an audit-mirror bucket (§9), and writes the `.env` for you — re-run it any time to harden a box that started plain. **Server-push alerts** (Slack / webhook / email) are configured live from the dashboard instead of here (see [Settings](guide/11-settings.md)); the `CP_NOTIFY_*` keys only seed a default when no dashboard config exists.

## 6. Bring it up (server services only)

```bash
docker compose up -d --build postgres step-ca cert-init nginx command-post signer
```

Do **not** run a bare `docker compose up` — the file also defines `operator-alice`/
`operator-bob` dev clients you don't want on the server. `cert-init` mints the CA + the
server cert automatically and exits 0 (it is a one-shot; that Exited status is correct).

Add reboot-survival if not already present (the shipped compose sets
`restart: unless-stopped` on the long-running services).

## 7. Verify

```bash
docker compose ps                        # all Up/healthy; cert-init Exited (0)
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost:8218/    # 403 = mTLS door up
```
From your workstation: `https://<ELASTIC_IP>:8218/` should return **403** (reachable +
mTLS enforced). A timeout means the SG rule isn't effective (see step 2 gotcha).

**Dashboard** (kept off the public internet — reach it via SSH tunnel):
```bash
ssh -i key.pem -L 8009:localhost:8009 ubuntu@<ELASTIC_IP>
# then browse http://localhost:8009  (log in with the LEAD account)
```

## 8. Keep the server cert current (IP changes)

step-ca issues long-lived (10y) server certs, but the SAN must match the public IP
operators connect to. `scripts/cp-cert-refresh.sh` reads the box's current public IP from
EC2 IMDS and re-mints the cert **when** the SAN is stale (the IP changed), or as a safety
net if the cert is within 8h of expiry (rare on a 10y cert), then reloads nginx, and the
lead door (`nginx-lead`) too when it is running, since it terminates TLS with the same cert.
A systemd timer runs it at boot and every 6h, so the **server half of an IP change is
automatic** for both doors. Install it:

```bash
sudo install -m 0644 infra/systemd/cp-cert-refresh.service /etc/systemd/system/
sudo install -m 0644 infra/systemd/cp-cert-refresh.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cp-cert-refresh.timer
scripts/cp-cert-refresh.sh            # run once now
```

Confirm the current public IP appears in
`docker compose run --rm --no-deps -T --entrypoint step cert-init certificate inspect /certs/command-post.crt --short`.

**On an IP change** the box self-heals its cert; you just tell operators the new IP and they
update their Command Post URL host (a one-field change — the cert stays valid, trust is by
fingerprint, no re-enrollment). If you don't want even that, use an Elastic IP (§1).

> The service runs as the deploy user (`User=ubuntu`, in the `docker` group). Adjust `User=`
> and the paths in `cp-cert-refresh.service` if you deployed under a different account/dir.

## 9. Off-box audit mirror (S3 Object Lock, GOVERNANCE)

The Command Post replicates **both** audit hash chains (the global management chain and every per-operator chain) to an append-only S3 bucket the box cannot rewrite, and reconciles the DB against that mirror on every metrics poll. That is what makes a *wholesale rewrite* or a *truncated tail* detectable — the keyless chain alone cannot catch either (see [Audit chain](guide/15-audit-chain.md)). The badge reads **VERIFIED** only once the DB reconciles with the mirror, **LOCAL_ONLY** while a flush is pending/unreachable, and **TAMPERED** on divergence.

**Create the bucket with Object Lock (must be set at creation — it is irreversible):**

```bash
REGION=us-east-1
BUCKET=hannibal-cp-audit-mirror-$(openssl rand -hex 4)   # globally-unique name
aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
  --object-lock-enabled-for-bucket \
  --create-bucket-configuration LocationConstraint="$REGION"
aws s3api put-bucket-versioning --bucket "$BUCKET" \
  --versioning-configuration Status=Enabled
# Default GOVERNANCE retention: every PutObject version is locked for the window.
aws s3api put-object-lock-configuration --bucket "$BUCKET" \
  --object-lock-configuration \
  'ObjectLockEnabled=Enabled,Rule={DefaultRetention={Mode=GOVERNANCE,Days=3650}}'
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Attach a split write/read policy to the instance role** (the same role the box already uses for IMDS). The **writer** statement is PutObject-*only* (no delete, no retention override); the **reconcile-read** statement adds the VERSION-aware read permissions the fixed read path needs — without `s3:GetObjectVersion` / `s3:ListBucketVersions` the reconcile would 403. It grants exactly what the mirror needs — append + version-read — and **nothing** that could rewrite history:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "AuditMirrorWrite", "Effect": "Allow",
      "Action": ["s3:PutObject"],
      "Resource": "arn:aws:s3:::REPLACE_BUCKET/audit-mirror/*" },
    { "Sid": "AuditMirrorReconcile", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:GetObjectVersion",
                 "s3:ListBucket", "s3:ListBucketVersions"],
      "Resource": [ "arn:aws:s3:::REPLACE_BUCKET",
                    "arn:aws:s3:::REPLACE_BUCKET/audit-mirror/*" ] },
    { "Sid": "AuditMirrorDenyTamper", "Effect": "Deny",
      "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion",
                 "s3:PutObjectRetention", "s3:BypassGovernanceRetention",
                 "s3:PutObjectLegalHold", "s3:PutBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::REPLACE_BUCKET/*" }
  ]
}
```

The writer holds `s3:PutObject` and no more, so it can only append. The reconcile-read statement can *list versions* and *read a specific version* but not write or delete. The explicit `Deny` is belt-and-suspenders: even if a broader policy is ever attached to this role, it can never delete a mirrored entry, override retention, or bypass the GOVERNANCE lock. Set `COMMAND_POST_MIRROR_BACKEND=s3` and the `COMMAND_POST_MIRROR_BUCKET`/`_PREFIX`/`_REGION` keys in `.env` (§5) and restart the `command-post` service. No AWS keys are needed — boto3 picks up the instance role via IMDS.

**Why version-read matters (the version-shadow attack).** GOVERNANCE Object Lock protects existing *versions* from deletion, but it does **not** stop a principal that holds `s3:PutObject` from writing a **new version** that shadows a key. A reconcile that read the *current* version of each object would therefore be defeated: an on-box attacker rewrites the DB, then shadows every mirror entry to match, and the badge shows VERIFIED. So reconciliation reads the **earliest (first-written) immutable version** of each key and flags any key that has **more than one version** as tamper evidence — the Command Post never legitimately re-PUTs a key (`put` checks `exists` first and treats a collision as a no-op), so a second version can only be an attacker. That is exactly what `s3:GetObjectVersion` + `s3:ListBucketVersions` enable.

**What this does and does not stop.** GOVERNANCE + a PutObject-only writer + version-aware reconciliation defeats an on-box attacker (even root) who rewrites or truncates the database, **including** one who tries to shadow the mirror with new versions. It does **not** stop an attacker who *also* holds a separate AWS credential able to `BypassGovernanceRetention` or delete versions — keep that credential off the box. GOVERNANCE (not COMPLIANCE) is deliberate: it lets a separate break-glass admin manage the bucket while the detection guarantee rides on reconciliation, not on an unbreakable lock.

> The **local WORM filesystem sink** (`COMMAND_POST_MIRROR_BACKEND=local`) is dev/test ONLY — it lives on the box and has no version history or real tamper resistance, so an on-box attacker rewrites it alongside the DB. The app **refuses to boot** with `backend=local` when `COMMAND_POST_ENV=production` (`assert_secure_config`); production must use `backend=s3`.

> Precedence note: if both `COMMAND_POST_MIRROR_BUCKET` and `COMMAND_POST_MIRROR_DIR` are set while `COMMAND_POST_MIRROR_BACKEND` is unset, the **bucket wins** (backend=s3) and the dir is ignored — the app logs a warning. Set `COMMAND_POST_MIRROR_BACKEND` explicitly to silence it.

## 10. Onboard / offboard operators

The token+CSR enrollment flow is built (`POST /admin/operators` issues a one-time token →
the operator submits a CN-only CSR to `POST /v1/enroll` → the signer mints the leaf and the
Command Post records its fingerprint in the Postgres trust store, live). Two helper scripts
drive it lead-side on the box.

### Onboard

```bash
./scripts/mint-operator.sh <operator-id> [engagement-id]   # engagement defaults to eng-1
```

This issues a token, generates the operator's EC P-256 key + CN-only CSR, redeems the token,
and writes a hand-off bundle to `~/operators/<id>/`:

| File | Give to operator? | Notes |
|------|-------------------|-------|
| `<id>.key` | yes — **secret** | private key; never leaves their machine in the real flow |
| `<id>.crt` | yes | client cert, mTLS identity `operator:<id>` (10y TTL; revoke is the kill switch, not expiry) |
| `ca.crt` | yes | team CA — the client verifies the CP's TLS against this |
| `CONNECT.txt` | reference | base URL + which file is which |

Most of the time you just hand the operator a **one-time join token** and they self-enrol
from the Team tab of their Hannibal client: they enter the Command Post URL
(`https://<ELASTIC_IP>:<CP_PUBLIC_PORT>`), their operator id, and the token, and the client
generates the key, enrols, and stores the returned cert on its own. That token enrol is the
only in-app way to connect; the paste-a-cert-bundle form was removed. If you use
`mint-operator.sh` to pre-mint the `~/operators/<id>/` bundle instead, the operator points
their `config.yaml` at those cert/key/CA files by hand. A valid enrolled cert gets `200` on
the operator API; anything else gets `403`. Re-run `mint-operator.sh` to reissue a cert.

After enrolling, the operator can pause syncing (Disconnect), resume it (Reconnect), toggle
Verify TLS, and paste a replacement team CA if you rotate it, all from the Team tab without a
new token. None of that changes their identity, and none of it is a revoke: to actually cut
an operator off, revoke on the Command Post (below).

### Offboard (revoke)

```bash
./scripts/revoke-operator.sh <operator-id>
```

This calls `POST /admin/operators/<id>/revoke`: it tombstones **every** cert the operator
holds (`operator_certs.revoked_at`) and drops their engagement grants, so their pushes stop
being accepted **on the very next request** — no restart, no cert expiry wait. The script
then probes the local mTLS door with the operator's old cert and expects `403` (the cert is
still CA-valid so nginx admits it, but the app rejects the now-untrusted fingerprint).

Revocation is a tombstone, not a delete — the operator's history stays auditable. To bring
them back later, run `mint-operator.sh` again (it reactivates the operator and issues a fresh
cert). After revoking, delete the stale local bundle: `rm -rf ~/operators/<id>`.

> Single-cert revoke (rotate one compromised key without offboarding the operator) has no
> dedicated endpoint yet; do it directly against the DB:
> `UPDATE operator_certs SET revoked_at=now() WHERE fingerprint='<sha256-of-leaf-DER>';`
> (the fingerprint is `openssl x509 -in <cert> -outform DER | sha256sum`).

## 11. Hardening follow-ups (not blocking)

- **Dedicated enrollment intermediate CA** with a no-SAN authority policy. OSS step-ca
  can't express a provisioner-scoped name policy (Certificate Manager only), so today the
  `signer` (CN/SAN policy in `signer/policy.py`) is the sole enforcement point — sufficient,
  but a dedicated enroll CA is the cleaner CA-level control.
- **Split TLS roles:** a public ACM / Let's Encrypt cert for the outer TLS, with step-ca
  used purely as the client-cert CA.
- **Per-lead certificates for the browser door.** cert-init mints a single lead leaf, so all
  leads share one `lead.p12` and one lead CA. `mint-lead.sh --rotate` regenerates the lead CA,
  so it invalidates every lead cert at once; there is no per-lead revocation (no CRL/OCSP).
  For several leads who must be revoked independently, mint per-lead leaves and track them the
  way operators are tracked.
- **Secrets manager** (SSM / Secrets Manager) instead of a plaintext `.env`. This is also the
  right long-term home for the blob-encryption DEK below — today it rides the same EBS as `.env`.
- **Blob encryption at rest (optional).** Encrypts the two sensitive columns — `findings_agg.data`
  (aggregated finding detail) and `operator_audit.output` (command output) — with AES-256-GCM under
  a 32-byte DEK read once at boot. The root EBS is already encrypted (§1), which protects the DEK +
  `pgdata` *on the box*; blob encryption is defense-in-depth for anything that **leaves** the box —
  `pg_dump`/snapshot copies and any full-column export. (The off-box audit mirror is NOT affected:
  it carries only chain hashes + metadata, never the `output` field.) It is **opt-in and
  default-off**. The quickest path is `scripts/install.sh`, which prompts to turn it on and does
  steps 1–2 for you (it generates the key, sets the owner, and writes the `.env` flags); to do it
  by hand:
  1. Generate the key, owned by the app container UID (`10001`) so the container can read it — the `chown` needs root: `head -c32 /dev/urandom > secrets/cp_dek && chmod 600 secrets/cp_dek && sudo chown 10001 secrets/cp_dek`. `secrets/` is git-ignored.
  2. In `.env` set `CP_BLOB_ENCRYPTION=on` **and** `CP_DEK_HOST_FILE=./secrets/cp_dek`. That is all — the DEK volume mount is always present in `docker-compose.yml` and gated by `CP_DEK_HOST_FILE` (it mounts `/dev/null` when blank), so nothing tracked changes and a `git reset --hard` redeploy can't half-revert the setting.
  3. Recreate the app: `scripts/cp-doctor.sh` (or `docker compose up -d --build command-post`). It **fails closed** at boot if the flag is on but the DEK is missing, unreadable, or not exactly 32 bytes — it never silently writes plaintext. A stuck "Enabled but DEK not loaded" on the Health tab almost always means the key file is not owned by UID `10001`.
  New rows are encrypted from then on; existing plaintext rows are auto-detected and read back with no migration. **Back the DEK up SEPARATELY from `pgdata`** (and NOT inside the same snapshot) — losing it makes the encrypted rows unrecoverable, and keeping it beside the data buys nothing. **Enabling is a one-way door:** once rows are encrypted, the DEK must remain present to READ them — setting `CP_BLOB_ENCRYPTION=off` (or unmounting the DEK) while encrypted rows exist makes those rows show as undecryptable (empty finding detail / an `[output unavailable]` marker, logged), not plaintext. There is no decrypt-in-place path; keep the DEK mounted.
- **Backups:** snapshot the `pgdata`, `certs`, `stepca` volumes (losing `stepca`/`certs`
  means re-issuing the CA + every operator cert). If blob encryption is on, store the DEK apart
  from these snapshots.
- **Atomic push merge (concurrency — "F4"):** the `/v1/push` handler does a non-atomic
  read→merge→write of `store.aggregates` with no per-engagement lock, and the PgStore upsert
  splits `last_seen=GREATEST(...)` from `data/data_operator=EXCLUDED.*`. Two *truly concurrent*
  pushes to the same fingerprint can leave a torn `(last_seen, data)` state that `merge` never
  produces on its own (it self-heals on the next fresher scan). Harmless for a single/serialized
  writer; before heavy concurrent multi-operator pushing, wrap the read-modify-write in a
  per-engagement lock or a single transaction. (Surfaced by the multi-operator merge review.)

## 12. Lead dashboard door (browser mTLS, optional)

Reach the lead dashboard from a browser without an SSH tunnel, gated by a client cert.
It runs as a **separate** `nginx-lead` container on `CP_LEAD_PORT` (default `8219`), so it
can never disturb the live operator push door (`nginx`, `CP_PUBLIC_PORT`). It trusts a
**dedicated lead CA** (`/certs/lead_ca.crt`, generated by cert-init), so an operator's push
cert is rejected at the handshake, and the app still enforces the named-lead password behind
it (cert and password).

Deploy (the operator door is untouched, so never run `up -d nginx`):

```bash
cd ~/hannibal/command-post
git reset --hard origin/dev
docker compose run --rm cert-init      # generates the lead CA + lead.p12 (idempotent)
docker compose up -d nginx-lead        # start ONLY the new door
bash scripts/smoke-lead-door.sh        # certless->reject, operator-cert->reject, lead-cert->app
```

Hand the lead their cert. `mint-lead.sh` writes the bundle to `~/lead/`: the two certs plus
**import helpers** that load them into the browser's cert store for you:

```bash
./scripts/mint-lead.sh          # ~/lead/: lead.p12, root_ca.crt, import-lead-cert.ps1/.sh
./scripts/mint-lead.sh --rotate # revoke a lost lead cert (new lead CA + cert; reloads the door)
```

The lead runs the helper for their OS. It gets the certs from one of three sources, then
imports `root_ca.crt` as a trusted root and `lead.p12` as a client cert:

| Source | Windows | macOS / Linux |
|---|---|---|
| the helper's own folder | *(default)* | *(default)* |
| a folder you point at | `-FromDir <path>` | `--from-dir <path>` |
| straight from the box over SCP | `-Scp` | `--scp` |

The SCP option asks for the box address (it defaults to this deploy's host) and either a
private-key path or the SSH password, fetches to a temp dir, imports, and wipes it. It needs
SSH reachability to the box (SG TCP 22). A lead **with** box access sets up in one command:

```powershell
powershell -ExecutionPolicy Bypass -File .\import-lead-cert.ps1 -Scp
```
```bash
./import-lead-cert.sh --scp
```

A lead **without** box access is handed the `~/lead/` folder over a secure channel and runs
the helper with no arguments. Either way they finish by browsing `https://<public-ip>:8219/`,
picking the lead cert, and entering the lead password. macOS and Windows import automatically;
on Linux the helper prints the per-browser NSS/Firefox steps.

Don't forget the SG rule for `8219` (§2). You can also source-restrict it to the lead's IP
for extra defense in depth. The mTLS cert is the real gate, so that allowlist is a bonus
layer rather than the only wall, and leaving it open avoids locking yourself out when your
IP changes.
