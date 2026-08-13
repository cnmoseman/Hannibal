# Deploying the Command Post on AWS (EC2 + Docker Compose + Tailscale)

This is a tested single-instance deployment: one EC2 box running the whole stack
(`postgres` + `step-ca` + `cert-init` + `nginx` + `command-post` + `signer`) via
`docker compose`, reached over a **Tailscale** private network. It is stateful (the team
CA and the Postgres roster/findings must persist), so a single durable instance beats
ECS/Fargate/k8s here.

**Why Tailscale.** An EC2 public IP changes on every stop/start, which used to break the
server cert SAN and every operator's URL. Putting the box on a tailnet gives it a **stable
name and 100.x IP that never change**, so operators, the dashboard, and SSH all use fixed
addresses regardless of the public IP — and the box needs **no inbound ports open to the
internet at all**. The steps below stand it up this way.

The steps were run end-to-end against Ubuntu 24.04/26.04. Deployment-specific values
(tailnet name/IP, port) are called out.

---

## 1. Instance

- **AMI:** Ubuntu 22.04 / 24.04 / 26.04 LTS.
- **Type:** `t3.medium` (2 vCPU / 4 GB) for real use. A `t3.micro`/`t3.small` (1–2 GB)
  works for a smoke test **only with swap** (step 2) — the stack plus two image builds will
  OOM on 1 GB otherwise. Resize later with a stop/start; the EBS volume and data are kept.
- **Elastic IP:** **optional now.** Tailscale provides the stable address, so an EIP is no
  longer required. Attach one only if you also want a stable *public* endpoint.
- **Root EBS:** 30 GB `gp3`, ext4 (Ubuntu default). Enable encryption at rest.
- **Key pair:** download the `.pem` (needed once, for the first SSH before Tailscale is up).
  On Windows, OpenSSH refuses a world-readable key — lock it down first:
  ```powershell
  icacls "C:\path\CommandPost.pem" /grant:r "$($env:USERNAME):R" /inheritance:r
  ```

## 2. Host prep (on the box)

First SSH in over the public IP (this is the only time you need it):
`ssh -i key.pem ubuntu@<public-ip>`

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

## 3. Get the code onto the box

The Command Post lives in `team-server-prototype/`. Copy that directory up (exclude the
local venv/caches). From a machine that has the repo:

```bash
tar czf - --exclude='team-server-prototype/.venv' --exclude='__pycache__' \
    --exclude='.pytest_cache' --exclude='team-server-prototype/.env' \
    team-server-prototype | ssh -i key.pem ubuntu@<public-ip> 'tar xzf - -C ~/'
```

> The tar stream can drop the executable bit on `scripts/*.sh`. If `./scripts/foo.sh` says
> "Permission denied", run them as `bash scripts/foo.sh` or `chmod +x scripts/*.sh` once.
> `sudo` does **not** fix this — it is the exec bit, not ownership.

## 4. Configure `.env`

```bash
cd ~/team-server-prototype
cp .env.example .env
```

Set **every** secret to a fresh value and turn on the production guard. The app REFUSES to
boot (`assert_secure_config`) if `COMMAND_POST_ENV=production` and any secret is blank or a
known dev default:

| Key | Value |
|-----|-------|
| `COMMAND_POST_ENV` | `production` |
| `CP_PUBLIC_PORT` | `8218` (or your chosen mTLS port) |
| `SERVER_FQDN` | leave blank for now — the Tailscale step (6) fills it with the **tailnet** name + IP |
| `CP_PROXY_SECRET` | `openssl rand -hex 32` (nginx↔app shared) |
| `POSTGRES_PASSWORD` | `openssl rand -hex 16` (also update `DATABASE_URL`) |
| `LEAD_USER` / `LEAD_PASS` | the single account — gates the dashboard, read APIs, and admin |
| `COMMAND_POST_VIEWER_PASS` | leave **blank** (optional read-only second login; blank = lead-only) |
| `STEPCA_INIT_PASSWORD` | protects the CA signing key |
| `SIGNER_TOKEN` | app↔signer shared secret |
| `MINIO_ROOT_USER` / `_PASSWORD` | artifact store |

(`LOCALSTACK_*` is a dev AWS mock — irrelevant on real AWS.) `chmod 600 .env`.

## 5. Bring it up (server services only)

```bash
docker compose up -d --build postgres step-ca cert-init nginx command-post signer
```

Do **not** run a bare `docker compose up` — the file also defines `operator-alice`/
`operator-bob` dev clients you don't want on the server. `cert-init` mints the CA + an
initial server cert and exits 0 (a one-shot; that Exited status is correct). The shipped
compose sets `restart: unless-stopped` on the long-running services.

## 6. Tailscale (the private network)

Install the agent and join your tailnet, enabling Tailscale SSH:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up --ssh --hostname=hannibal-cp --accept-dns=false
```

`tailscale up` prints a login URL — open it in a browser and approve. The box joins as
`hannibal-cp` with a stable name (`hannibal-cp.<tailnet>.ts.net`) and a stable `100.x` IP
(`tailscale ip -4`). `--accept-dns=false` keeps it from rewriting the box's `/etc/resolv.conf`
(safe for the Docker stack); `--ssh` gives you keyless SSH from any tailnet device.

Also install Tailscale on **every machine that reaches the CP** (your workstation; and the
box/VM that runs the Hannibal client) and log in to the same account.

**Dashboard over the tailnet** (replaces the old SSH tunnel). Enable Serve once in the
admin console when prompted (`https://login.tailscale.com/f/serve?...` — **Serve**, not
Funnel; Funnel is public), then:

```bash
sudo tailscale serve --bg 8009        # proxies the loopback dashboard to the tailnet, HTTPS
```

The dashboard is now at `https://hannibal-cp.<tailnet>.ts.net/` for any tailnet device — no
tunnel, not public. Log in with the `LEAD` account.

## 7. Self-healing server cert (survives IP changes + the 24h expiry)

step-ca issues short-lived (~24h) certs, and the SAN must match the address clients use.
`scripts/cp-cert-refresh.sh` pins the cert to the **stable tailnet identity** (name + 100.x
IP) and re-mints it only when the SAN is stale or the cert is within 8h of expiry, then
reloads nginx. A systemd timer runs it at boot and every 6h. Install it:

```bash
sudo install -m 0644 infra/systemd/cp-cert-refresh.service /etc/systemd/system/
sudo install -m 0644 infra/systemd/cp-cert-refresh.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cp-cert-refresh.timer
scripts/cp-cert-refresh.sh            # run once now to mint for the tailnet identity
```

Confirm the SAN: `sudo tailscale ip -4` should appear in
`docker compose run --rm --no-deps -T --entrypoint step cert-init certificate inspect /certs/command-post.crt --short`.
After this, an IP change is a non-event: the tailnet identity is unchanged, so the cert
stays valid and clients keep working.

> The service runs as the deploy user (`User=ubuntu`, in the `docker` group). If you
> deployed under a different account/dir, edit those in `cp-cert-refresh.service`.

## 8. Lock down the security group

With Tailscale carrying everything, the box needs **no inbound rules**. Remove them all —
`22`, your `CP_PUBLIC_PORT`, and anything else. Tailscale connects **outbound** (UDP 41641
for direct, falling back to a relay over outbound 443), and default SGs allow all outbound,
so nothing to add. Result: **zero public attack surface**.

- **Never** rely on exposing `8000` (app), `9000` (step-ca), `5432` (Postgres), `9001`
  (signer/MinIO) — they stay on Docker's internal network regardless.
- **Break-glass:** even with `22` closed, `ssh ubuntu@<tailnet-ip>` and
  `tailscale ssh ubuntu@hannibal-cp` still work (tailnet traffic bypasses the SG). If you
  ever lose Tailscale on your end, reopen `22` from the AWS console.
- Keep Tailscale **running on the client machine** — that is what carries the operator push
  and your dashboard/SSH to the tailnet.

## 9. Verify

```bash
docker compose ps                     # all Up/healthy; cert-init Exited (0)
```
From a tailnet device, verifying against the team CA:
```bash
curl -o /dev/null -w '%{http_code} ssl_verify=%{ssl_verify_result}\n' \
  --cacert team-ca.crt https://<tailnet-ip>:<CP_PUBLIC_PORT>/
# 403 + ssl_verify=0  = TLS chain trusted, mTLS enforced (no client cert). Correct.
```
Dashboard: open `https://hannibal-cp.<tailnet>.ts.net/` and log in as `LEAD`.

## 10. Onboard / offboard operators

The token+CSR enrollment flow: `POST /admin/operators` issues a one-time token → the
operator's Hannibal builds a CN-only CSR and redeems it at `POST /v1/enroll` → the signer
mints the leaf and the Command Post records its fingerprint in the Postgres trust store,
live. The operator's **private key is generated on their box and never leaves it.**

### Onboard (recommended: operator self-enrolls from Hannibal)

1. **Lead issues a token** (on the box, loopback lead door — no client cert needed):
   ```bash
   source .env
   curl -sS -u "$LEAD_USER:$LEAD_PASS" -H 'Content-Type: application/json' \
     -d '{"operator_id":"<id>","engagements":["<engagement-id>", "..."]}' \
     http://localhost:8009/admin/operators
   # -> {"operator_id":"...","token":"...","expires_at":"..."}
   ```
   `engagement-id` must match the exact id the Hannibal client will push (see its
   engagements list). Enroll in several by listing them.
2. **Give the operator** the token + the team CA (`docker compose run --rm --no-deps -T
   --entrypoint cat cert-init /certs/root_ca.crt`).
3. **Operator joins** in Hannibal → **Team Server** tab → Join:
   - Command Post URL: `https://<tailnet-ip>:<CP_PUBLIC_PORT>` (or the tailnet name)
   - Operator ID, the token, paste the team CA, **Verify TLS on**.
   Hannibal generates its key/CSR locally, redeems the token, and saves the config. A valid
   enrolled cert gets `200` on the operator API; anything else gets `403`.

> **Lead-mints-the-whole-bundle** alternative: `./scripts/mint-operator.sh <id> [eng,eng2]`
> generates the key+cert on the box and writes a hand-off bundle to `~/operators/<id>/`
> (`<id>.key`, `<id>.crt`, `ca.crt`, `CONNECT.txt`). Simpler, but the key is created on the
> server instead of the operator's box. `CONNECT.txt` uses the first `SERVER_FQDN` token as
> the host; override with `CP_PUBLIC_URL` if operators reach the CP by another name.

### Offboard (revoke)

```bash
bash scripts/revoke-operator.sh <operator-id>
```

This calls `POST /admin/operators/<id>/revoke`: it tombstones **every** cert the operator
holds (`operator_certs.revoked_at`) and drops their engagement grants, so their pushes stop
being accepted **on the very next request** — no restart, no cert-expiry wait. The script
probes the mTLS door with the old cert and expects `403` (the cert is still CA-valid so
nginx admits it, but the app rejects the now-untrusted fingerprint).

Revocation is a tombstone, not a delete — history stays auditable. To bring an operator back,
mint a fresh token/cert again. After revoking, delete any stale bundle: `rm -rf ~/operators/<id>`.

> Single-cert revoke (rotate one compromised key without offboarding) has no endpoint yet;
> do it in the DB: `UPDATE operator_certs SET revoked_at=now() WHERE fingerprint='<fp>';`
> where the fingerprint is `openssl x509 -in <cert> -outform DER | sha256sum`.

## 11. After a reboot / IP change — nothing to do

By design this is now hands-off: `tailscaled` reconnects outbound and keeps the same tailnet
name/IP; `docker compose` restarts the stack (`restart: unless-stopped`); the cert-refresh
timer fires 60s after boot and keeps the cert current; the dashboard `serve` config persists.
The public IP can change freely — no client reconfiguration, no cert work.

## 12. Hardening follow-ups (not blocking)

- **Dedicated enrollment intermediate CA** with a no-SAN authority policy. OSS step-ca can't
  express a provisioner-scoped name policy (Certificate Manager only), so today the `signer`
  (CN/SAN policy in `signer/policy.py`) is the sole enforcement point — sufficient, but a
  dedicated enroll CA is the cleaner CA-level control.
- **Longer-lived server cert** (or step's own renewer) so the refresh timer is pure backup.
- **Secrets manager** (SSM / Secrets Manager) instead of a plaintext `.env`.
- **Backups:** snapshot the `pgdata`, `certs`, `stepca` volumes (losing `stepca`/`certs`
  means re-issuing the CA + every operator cert).
- **Tailscale ACLs / tags** to scope who on the tailnet can reach the CP, and a tagged
  auth-key for unattended re-auth.
