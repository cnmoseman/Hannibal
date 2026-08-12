# Deploying a Command Post on AWS

A Command Post (CP) is a small, **stateful** service: a private CA (step-ca), a
Postgres roster + findings store, an mTLS front door (nginx), the FastAPI
aggregator, and an internal CSR signer. Run the whole `docker compose` stack on
**one EC2 instance**. Don't reach for ECS/Fargate/Kubernetes — the CA and Postgres
state must persist, which fights ephemeral runtimes and buys nothing for a
single-team server.

Operators (Hannibal Clients) connect to the CP over the internet on the mTLS door;
the team lead manages it from a private door reached over SSH.

```
Internet ── :8443 mTLS ─▶ [ nginx ] ─▶ [ command-post ] ─▶ [ postgres ]
 (operators / HC clients)      │                                (pgdata vol)
                          [ step-ca ]  [ signer ]  ── CA + certs (stepca/certs vols)
   you ── ssh -L 8000 ─▶ :8000 admin/dashboard (never public)
```

## 0. Prerequisites (read first)

- A domain you can point at the box, e.g. `cp.yourteam.example`.
- **The server certificate must carry that FQDN as a SAN**, or operators' TLS
  verification fails. `cert-init` reads `SERVER_FQDN` and adds it to the server
  cert's SANs — set it (step 3). Without it the cert only names
  `command-post`/`nginx`/`localhost` and remote operators cannot connect.
- Operators enroll with the **token + CSR** flow, so you do **not** pre-mint their
  certs. Stand the CP up, then add operators from the dashboard (step 6).

## 1. Instance + network

- **Instance:** one `t3.small` (or `t3.medium`), Amazon Linux 2023 or Ubuntu 22.04+,
  with Docker Engine + the compose plugin. A 20 GB+ gp3 root volume is plenty.
- **Elastic IP:** allocate one and associate it, so the address is stable. Point
  `cp.yourteam.example` (an A record) at it.
- **Security group (inbound):**

  | Port | Source | Why |
  |------|--------|-----|
  | `8443/tcp` | `0.0.0.0/0` (or operator source IPs) | operator mTLS ingress. Safe to expose: no valid client cert = no entry. |
  | `22/tcp` | **your admin IP only** | SSH (and the tunnel to the dashboard). |

  Do **NOT** open `8000`. The dashboard + `/admin` management API bind to the
  container and are reached only via an SSH tunnel (step 5). They are HTTP Basic
  named-lead auth, not mTLS — never put that on the public internet.

## 2. Get the code + secrets

```bash
git clone <your Hannibal repo> hannibal && cd hannibal/team-server-prototype
cp .env.example .env      # then edit .env — see below
```

Create `.env` with **real** secrets (never the `changeit*` defaults):

```dotenv
# Postgres
POSTGRES_USER=hannibal
POSTGRES_PASSWORD=<random 32+ chars>
POSTGRES_DB=command_post

# step-ca provisioner password (protects the CA signing key)
STEPCA_INIT_PASSWORD=<random 32+ chars>

# Shared secret between the command-post and the internal signer
SIGNER_TOKEN=<random 32+ chars>

# Proof-of-proxy secret: nginx injects it as X-CP-Proxy-Auth on the verified mTLS
# path, and the app trusts client-cert identity ONLY when it matches. This is what
# stops operator impersonation by anything that reaches the app's :8000 door directly
# and forges X-SSL-Client-* headers. MUST be set (random per deploy) in production.
CP_PROXY_SECRET=<random 32+ chars>

# Turn on fail-closed secret checks: the command-post REFUSES to boot if CP_PROXY_SECRET,
# LEAD_PASS, SIGNER_TOKEN, or the viewer password is blank or a known dev default.
COMMAND_POST_ENV=production

# Dashboard / admin named lead (bootstrapped on first boot)
LEAD_USER=<your-name>
LEAD_PASS=<random 24+ chars>

# The public hostname operators will dial — MUST match your DNS/Elastic IP
SERVER_FQDN=cp.yourteam.example
```

Generate secrets with `openssl rand -base64 32`. Keep `.env` off git (it is
`.gitignore`d) and `chmod 600 .env`.

## 3. Bring it up

```bash
docker compose up -d --build
docker compose ps          # all healthy; cert-init exits 0
```

On first boot: step-ca initialises the CA, `cert-init` mints the server cert
(now including `SERVER_FQDN`) + writes `trust.json`, and command-post bootstraps
the initial lead account from `LEAD_USER`/`LEAD_PASS`.

Sanity-check from the box:

```bash
curl --cacert <(docker compose exec -T command-post cat /certs/root_ca.crt) \
  https://cp.yourteam.example:8443/v1/enroll -X POST -d '{}' -H 'content-type: application/json'
# expect 400 "token and csr required" — proves TLS + routing work
```

## 4. Persistence & backup

The important state lives in three named volumes: `stepca` (the CA key — losing it
means re-issuing the CA and every operator cert), `certs`, and `pgdata` (roster +
findings). Back them up:

```bash
# snapshot the volumes (adjust the project prefix if you renamed the dir)
docker run --rm -v hannibal-command-post_pgdata:/v -v "$PWD":/b alpine \
  tar czf /b/pgdata-$(date +%F).tgz -C /v .
# repeat for _stepca and _certs
```

For durability at scale you can point `DATABASE_URL` at RDS instead of the
containerised Postgres, but the local volume is fine to start. Schedule EBS
snapshots of the root volume as a coarse backstop.

## 5. Reach the dashboard (SSH tunnel)

The dashboard and the lead `/admin` API are on `:8000`, bound inside the box only.
From your laptop:

```bash
ssh -L 8000:localhost:8000 ec2-user@cp.yourteam.example
# then browse http://localhost:8000/  (HTTP Basic: LEAD_USER / LEAD_PASS)
```

## 6. Add operators (from the tunnel)

```bash
# issue a one-time join token for an operator
curl -u "$LEAD_USER:$LEAD_PASS" http://localhost:8000/admin/operators \
  -H 'content-type: application/json' \
  -d '{"operator_id":"alice","engagements":["eng-1"]}'
# -> {"operator_id":"alice","token":"<one-time token>","expires_at":"..."}
```

Hand the operator, out of band: the CP URL (`https://cp.yourteam.example:8443`),
their `operator_id`, the token, and the **team CA** (`docker compose exec -T
command-post cat /certs/root_ca.crt`). In their Hannibal → Team Server tab they use
**Join a Command Post**; a CN-only CSR is generated locally, redeemed, and their
cert is saved. From then on their pushes flow over mTLS.

## 7. Survive reboots

The compose services use restart policies; enable Docker on boot so the stack
returns after an instance restart:

```bash
sudo systemctl enable docker
```

## Security notes

- The mTLS door (`:8443`) is safe to expose because an untrusted client cert is
  rejected (403); `/admin` returns 404 there — management is the `:8000` door only.
- Rotate `LEAD_PASS` / `SIGNER_TOKEN` / DB password if a laptop or the box is lost.
- A dedicated constrained `enroll@team` step-ca provisioner (operator:* client,
  short TTL, `infra/step-ca/cert-init.sh` step 3.5) isolates enrollment issuance from
  the admin provisioner. The **enrollment shape** itself (CN `operator:<id>`, zero
  SANs) is enforced by the **signer** (`signer/policy.py`) before `step ca sign` runs
  — that is the authoritative gate.
- **Why the CA doesn't ALSO enforce the shape (yet).** We evaluated pushing the no-SAN
  rule into step-ca and it is not expressible on the open-source server (verified live
  on step-ca 0.30.2):
  - *Provisioner-scoped* policy (`step ca policy provisioner …`) — the only thing that
    could target `enroll@team` alone — is a **Certificate Manager** feature
    (<https://u.step.sm/cm>); OSS rejects it.
  - *Authority-scoped* policy (`step ca policy authority …`, supported on OSS) governs
    **all** provisioners, so it must keep allowing the server cert's dNSName SANs and
    the alice/bob rfc822 email SANs — it cannot say "no SAN for an enrolled operator."
- **Hardening follow-ups** (not required to run, tracked in the repo):
  - **CA-level enrollment enforcement**: stand up a dedicated enrollment *intermediate*
    CA used only by the signer, with an authority-level no-SAN / `operator:*`-CN policy
    on that intermediate (it signs nothing else, so the policy can't break server or
    bootstrap issuance). Note authority policy edits need `--admin-*` non-interactive
    flags — bare `step ca policy` opens `/dev/tty` and fails in the container.
  - A browser-trusted outer TLS cert (ACM / Let's Encrypt) if the dashboard ever
    needs to be reachable without a tunnel, keeping step-ca as the client-cert CA.
```
