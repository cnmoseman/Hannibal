#!/bin/bash
# Keep the Command Post server cert valid for the box's CURRENT PUBLIC IP (read from EC2
# IMDS). An EC2 public IP changes on stop/start; this re-mints the server cert for the new
# IP whenever the SAN is stale or the cert is within 8h of expiry, then reloads nginx —
# so the SERVER half of an IP change is automatic. (Operators still get told the new IP
# out-of-band and update their Command Post URL; that is a rare, one-field change and the
# cert self-heals here so they never hit a SAN mismatch once told.) Idempotent; safe on a
# timer/at boot. Runs as the deploy user (.env is user-owned; docker via the docker group)
# — no sudo. Install via the systemd unit + timer in ../infra/systemd/.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1          # the deploy dir (holds .env + docker-compose.yml)
log(){ echo "[cp-cert-refresh] $*"; }

# current public IP from EC2 IMDSv2
TOK="$(curl -sS --max-time 5 -X PUT http://169.254.169.254/latest/api/token \
        -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null)"
IP="$(curl -sS --max-time 5 -H "X-aws-ec2-metadata-token: $TOK" \
        http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null)"
[ -n "$IP" ] || { log "no public IP from IMDS; abort"; exit 1; }

insp(){ docker compose run --rm --no-deps -T --entrypoint step cert-init \
          certificate inspect /certs/command-post.crt "$@" 2>/dev/null; }
SHORT="$(insp --short)"
SAN_OK=0; printf '%s' "$SHORT" | grep -qF "$IP" && SAN_OK=1   # -F: IP dots are literal
TO="$(printf '%s' "$SHORT" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z' | tail -1)"
EXP="$(date -d "${TO:-}" +%s 2>/dev/null || echo 0)"
NOW="$(date +%s)"
# Renew when <8h remains OR the expiry couldn't be determined (EXP<=0) — a renewal
# script must err toward a fresh cert, never skip because it failed to read the old one.
NEAR_EXPIRY=0; { [ "$EXP" -le 0 ] || [ $((EXP - NOW)) -lt 28800 ]; } && NEAR_EXPIRY=1

if [ "$SAN_OK" = 1 ] && [ "$NEAR_EXPIRY" = 0 ]; then
  log "cert valid for $IP and not near expiry (to=$TO); no action"
  exit 0
fi

log "re-minting for public IP $IP (san_ok=$SAN_OK near_expiry=$NEAR_EXPIRY)"
if grep -qE '^SERVER_FQDN=' .env; then
  sed -i "s|^SERVER_FQDN=.*|SERVER_FQDN=$IP|" .env
else
  echo "SERVER_FQDN=$IP" >> .env
fi
# force cert-init past its "certs already present" guard (delete the server cert + trust.json
# as root via the cert-init service, which mounts /certs rw), then re-run to mint the new SAN
docker compose run --rm --no-deps -T --entrypoint sh cert-init -c \
  'rm -f /certs/command-post.crt /certs/command-post.key /certs/trust.json'
docker compose run --rm -T cert-init
docker compose restart nginx                # operator door terminates TLS with this cert
# The optional LEAD door (nginx-lead) terminates TLS with the SAME server cert, so it must
# also reload after a re-mint — but ONLY when it is actually running (deployments without the
# lead door have no such container, and `restart` on a missing service errors).
if [ -n "$(docker compose ps -q nginx-lead 2>/dev/null)" ]; then
  docker compose restart nginx-lead
  log "restarted nginx-lead (lead door) for the new cert"
fi
log "done; new cert:"; insp --short | sed 's/^/  /'
