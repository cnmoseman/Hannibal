#!/usr/bin/env bash
## install.sh — one-shot installer for the Hannibal Command Post on a fresh Docker host.
##
##   ./scripts/install.sh                 # interactive: prompts for port/host, auto-generates secrets
##   ./scripts/install.sh --yes           # non-interactive: accept defaults, auto-detect public IP
##   ./scripts/install.sh --regen         # rebuild .env from scratch (rotates app secrets)
##
## Overridable via env: CP_PUBLIC_PORT, CP_FQDN, LEAD_PASS.
##
## Writes .env with strong secrets + COMMAND_POST_ENV=production, brings up the mTLS stack,
## waits for health, verifies the door, and prints the enrollment next-steps. An existing
## .env is KEPT (never clobbered) unless you pass --regen. Exits non-zero if the deploy is
## not healthy, so it is safe to wrap in automation.
set -u

BOLD='\033[1m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[x]${NC} $*"; }
header(){ echo -e "\n${BOLD}=== $* ===${NC}"; }

cd "$(dirname "$0")/.."   # -> command-post/

ASSUME_YES=0; REGEN=0
for a in "$@"; do case "$a" in
  --yes|-y)  ASSUME_YES=1 ;;
  --regen)   REGEN=1 ;;
  -h|--help) grep '^##' "$0" | sed 's/^##\s\?//'; exit 0 ;;   # ^## skips the shebang line
  *) error "unknown arg: $a (try --help)"; exit 2 ;;
esac; done

# ask "prompt" "default" -> echoes the answer (the default when --yes, or on empty input / no tty)
ask() {
  local p="$1" d="$2" a
  if [ "$ASSUME_YES" = 1 ] || [ ! -r /dev/tty ]; then echo "$d"; return; fi
  read -r -p "$p [$d]: " a </dev/tty || a=""
  echo "${a:-$d}"
}

# setenv KEY VALUE — set KEY=VALUE in .env (replace an existing line, else append). Uses a
# literal, delimiter-safe replacement so secrets containing / & \ cannot corrupt the sed.
setenv() {
  local k="$1" v="$2"
  if grep -q "^${k}=" .env; then
    local esc; esc="$(printf '%s' "$v" | sed -e 's/[\\/&]/\\&/g')"
    sed -i "s/^${k}=.*/${k}=${esc}/" .env
  else
    printf '%s=%s\n' "$k" "$v" >> .env
  fi
}

header "Prerequisites"
command -v docker  >/dev/null 2>&1 || { error "docker not found — install Docker Engine + the compose plugin (https://docs.docker.com/engine/install/), then re-run."; exit 1; }
docker compose version >/dev/null 2>&1 || { error "'docker compose' plugin not found — install it, then re-run."; exit 1; }
command -v openssl >/dev/null 2>&1 || { error "openssl is required."; exit 1; }
command -v curl    >/dev/null 2>&1 || { error "curl is required (public-IP detection + door check)."; exit 1; }
docker info >/dev/null 2>&1 || { error "cannot reach the Docker daemon — add your user to the 'docker' group (or use sudo), then re-run."; exit 1; }
[ -f docker-compose.yml ] || { error "docker-compose.yml not found — run this from a checkout's command-post/ directory."; exit 1; }
info "docker, compose, openssl, curl OK"

header "Configuration (.env)"
if [ -f .env ] && [ "$REGEN" != 1 ]; then
  warn ".env already exists — keeping it (pass --regen to rebuild from scratch)."
  # A kept .env from a prior dev run may NOT be production-hardened — say so LOUDLY rather
  # than bringing up a dev-mode stack while presenting as the production installer.
  grep -q '^COMMAND_POST_ENV=production' .env \
    || warn "  NOTE: COMMAND_POST_ENV is not 'production' in this .env — the fail-closed gate is OFF (dev mode)."
  if grep -Eq '^(CP_PROXY_SECRET|SIGNER_TOKEN|LEAD_PASS)=(changeit|changeme)' .env; then
    error "  WARNING: this .env still has DEFAULT dev secrets. Re-run with --regen (or edit it) before exposing the CP."
  fi
else
  [ -f .env.example ] || { error ".env.example missing — are you in the command-post directory?"; exit 1; }
  # Preserve the DB password across a --regen when the pgdata volume already exists: Postgres
  # only sets the password on FIRST init of an empty data dir, so rotating it against a
  # persisted volume would brick auth. Capture the old value BEFORE .env is overwritten.
  old_pgpass=""; [ -f .env ] && old_pgpass="$(grep '^POSTGRES_PASSWORD=' .env | head -1 | cut -d= -f2)"
  pgdata_exists=0
  docker volume ls --format '{{.Name}}' 2>/dev/null | grep -q 'command-post_pgdata' && pgdata_exists=1

  # Auto-detect a public IP for the server-cert SAN: EC2 IMDS first, then a public echo service.
  detect_ip="$(curl -s --max-time 2 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null | tr -d '[:space:]')"
  [ -z "$detect_ip" ] && detect_ip="$(curl -s --max-time 4 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]')"
  port="${CP_PUBLIC_PORT:-$(ask 'Public port operators connect to (open the SAME port in your firewall/SG)' '8443')}"
  fqdn="${CP_FQDN:-$(ask 'Public hostname/IP for the server-cert SAN (blank = in-network/lab only)' "$detect_ip")}"

  proxy="$(openssl rand -hex 32)"; signer="$(openssl rand -hex 32)"
  stepca="$(openssl rand -hex 16)"; pgpass="$(openssl rand -hex 16)"
  lead_gen=0; lead="${LEAD_PASS:-}"; [ -z "$lead" ] && { lead="$(openssl rand -hex 12)"; lead_gen=1; }
  if [ "$pgdata_exists" = 1 ] && [ -n "$old_pgpass" ]; then
    pgpass="$old_pgpass"
    warn "existing pgdata volume found — reusing the current DB password (rotating it would break auth against the persisted volume; run 'docker compose down -v' first for a truly fresh DB)."
  fi

  ( umask 077; cp .env.example .env )   # create .env as 0600 BEFORE writing secrets (no world-readable window)
  setenv COMMAND_POST_ENV     production
  setenv CP_PROXY_SECRET      "$proxy"
  setenv SIGNER_TOKEN         "$signer"
  setenv STEPCA_INIT_PASSWORD "$stepca"
  setenv POSTGRES_PASSWORD    "$pgpass"
  setenv DATABASE_URL         "postgresql://hannibal:${pgpass}@postgres:5432/command_post"
  setenv LEAD_PASS            "$lead"
  setenv CP_PUBLIC_PORT       "$port"
  setenv SERVER_FQDN          "$fqdn"
  chmod 600 .env
  info ".env written — secrets generated, COMMAND_POST_ENV=production, port ${port}, SAN ${fqdn:-<lab-only>}"
  if [ "$lead_gen" = 1 ]; then
    echo -e "${BOLD}${YELLOW}  >>> LEAD login: user 'lead', password: ${lead}  (SAVE THIS — it is not stored in plaintext anywhere else)${NC}"
  fi
fi

# -- Optional hardening (default OFF; matches a stock box). Runs on BOTH a fresh and a kept .env,
#    so an already-installed box is hardened by re-running the installer. Under --yes the prompts
#    take their default (skip). Nothing git-tracked is edited: the DEK mount is always present in
#    docker-compose.yml and gated by CP_DEK_HOST_FILE, so a `git reset --hard` redeploy can't split
#    the enable state. The notifier is configured live in the dashboard, not here.
header "Optional hardening (.env)"
if grep -q '^CP_BLOB_ENCRYPTION=on' .env; then
  info "at-rest encryption already enabled — leaving it on."
else
  enc="$(ask 'Enable at-rest encryption of the sensitive DB columns? Generates a key you MUST back up (y/N)' 'N')"
  case "$enc" in
    [yY]|[yY][eE][sS])
      mkdir -p secrets
      created=0
      if [ ! -s secrets/cp_dek ]; then
        ( umask 077; head -c32 /dev/urandom > secrets/cp_dek ); chmod 600 secrets/cp_dek; created=1
      fi
      # The container runs as UID 10001 and bind-mounts the key read-only, so the host file must be
      # OWNED by 10001 — a 0600 file owned by the installing user is unreadable to the container.
      # chown needs root; try directly, then non-interactive sudo. If neither works, do NOT enable:
      # a fail-closed boot with a misleading error is worse than staying off.
      if chown 10001 secrets/cp_dek 2>/dev/null || sudo -n chown 10001 secrets/cp_dek 2>/dev/null; then
        setenv CP_BLOB_ENCRYPTION on
        setenv CP_DEK_HOST_FILE ./secrets/cp_dek
        if [ "$created" = 1 ]; then
          info "generated secrets/cp_dek (32-byte DEK, owned by app UID 10001) — BACK THIS UP; if it is lost, encrypted data cannot be recovered."
        else
          info "encryption enabled against the existing secrets/cp_dek."
        fi
      else
        [ "$created" = 1 ] && rm -f secrets/cp_dek
        error "could not set the DEK owner to the app UID 10001 (needs root). Re-run with sudo, or run 'sudo chown 10001 secrets/cp_dek' then set CP_BLOB_ENCRYPTION=on and CP_DEK_HOST_FILE=./secrets/cp_dek in .env. Leaving encryption OFF for now."
      fi
      ;;
    *) : ;;   # declined -> encryption stays off
  esac
fi
if grep -Eq '^CP_MIRROR_BUCKET=.+' .env; then
  info "audit mirror already configured — leaving it."
else
  bucket="$(ask 'Off-box audit-mirror S3 bucket (blank = skip; needs an Object-Lock bucket + EC2 instance role)' '')"
  if [ -n "$bucket" ]; then
    setenv CP_MIRROR_BACKEND s3
    setenv CP_MIRROR_BUCKET  "$bucket"
    info "audit mirror -> s3://${bucket} (uses the EC2 instance role over IMDS; no AWS keys are stored in .env)."
  fi
fi

port="$(grep '^CP_PUBLIC_PORT=' .env | head -1 | cut -d= -f2)"; port="${port:-8443}"

header "Bringing up the stack (first run builds images; may take a few minutes)"
docker compose up -d --build postgres step-ca cert-init nginx command-post signer \
  || { error "docker compose up failed — see the build/output above."; exit 1; }

header "Waiting for health"
ok=0
for _ in $(seq 1 40); do
  if docker compose ps -a --format '{{.Service}} {{.Status}}' 2>/dev/null | grep -Eq 'command-post .*Restarting'; then
    error "command-post is restarting — most likely a fail-closed secret in .env. Recent logs:"
    docker compose logs command-post --tail 20
    exit 1
  fi
  st="$(docker compose ps --format '{{.Service}} {{.Status}}' 2>/dev/null)"
  if echo "$st" | grep -Eq 'command-post .*healthy' && echo "$st" | grep -Eq 'nginx .*Up'; then ok=1; break; fi
  sleep 3
done
if [ "$ok" != 1 ]; then
  error "stack did not become healthy in time — current state:"; docker compose ps
  echo "  Inspect: docker compose logs command-post --tail 50"
  exit 1
fi
info "stack healthy"

header "Verifying the mTLS door"
code="$(curl -sk --max-time 5 "https://localhost:${port}/v1/audit" -o /dev/null -w '%{http_code}' 2>/dev/null)"; code="${code:-000}"
if [ "$code" = 403 ]; then
  info "nginx mTLS door is up — a certless request correctly got 403"
else
  warn "expected 403 from the door but got ${code} — check 'docker compose logs nginx' (the stack is otherwise healthy)."
fi

header "Next steps"
cat <<EOF
1. Open port ${port}/tcp inbound in your firewall / AWS security group (scope it to operator IPs).
2. Enroll an operator:
     ./scripts/mint-operator.sh <operator-id> [engagement-id]
   -> writes a cert bundle to ~/operators/<id>/ to hand to that operator's Hannibal Client.
3. Full runbook + IP self-healing cert timer: docs/deploy-aws.md
EOF
