#!/bin/bash
# Keep the Command Post server cert valid for the box's STABLE TAILNET identity
# (MagicDNS name + 100.x IP) rather than its volatile public IP. The tailnet identity
# does not change across restarts/IP changes, so once minted the cert only ever needs
# renewing for the ~24h step-ca expiry. Re-mints only when the SAN lacks the tailnet IP
# or the cert is within 8h of expiry, then reloads nginx. Idempotent; safe on a timer/
# at boot. Runs as the deploy user (.env is user-owned; docker via the docker group) —
# no sudo. Install via the systemd unit + timer in ../infra/systemd/.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1          # the deploy dir (holds .env + docker-compose.yml)
log(){ echo "[cp-cert-refresh] $*"; }

# stable tailnet identity of THIS node
TS_IP="$(tailscale ip -4 2>/dev/null | head -1)"
TS_NAME="$(tailscale status --json 2>/dev/null \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null)"
[ -n "$TS_IP" ] || { log "no tailnet IP (is tailscaled up?); abort"; exit 1; }
FQDN="${TS_NAME:+$TS_NAME }$TS_IP"          # e.g. "hannibal-cp.tailXXXX.ts.net 100.x.y.z"

insp(){ docker compose run --rm --no-deps -T --entrypoint step cert-init \
          certificate inspect /certs/command-post.crt "$@" 2>/dev/null; }
SHORT="$(insp --short)"
SAN_OK=0; printf '%s' "$SHORT" | grep -qF "$TS_IP" && SAN_OK=1   # -F: IP dots are literal
TO="$(printf '%s' "$SHORT" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z' | tail -1)"
EXP="$(date -d "${TO:-}" +%s 2>/dev/null || echo 0)"
NOW="$(date +%s)"
# Renew when <8h remains OR the expiry couldn't be determined (EXP<=0) — a renewal
# script must err toward a fresh cert, never skip because it failed to read the old one.
NEAR_EXPIRY=0; { [ "$EXP" -le 0 ] || [ $((EXP - NOW)) -lt 28800 ]; } && NEAR_EXPIRY=1

if [ "$SAN_OK" = 1 ] && [ "$NEAR_EXPIRY" = 0 ]; then
  log "cert valid for tailnet $TS_IP and not near expiry (to=$TO); no action"
  exit 0
fi

log "re-minting for tailnet identity: '$FQDN' (san_ok=$SAN_OK near_expiry=$NEAR_EXPIRY)"
if grep -qE '^SERVER_FQDN=' .env; then
  sed -i "s|^SERVER_FQDN=.*|SERVER_FQDN=$FQDN|" .env
else
  echo "SERVER_FQDN=$FQDN" >> .env
fi
# force cert-init past its "certs already present" guard (delete the server cert + trust.json
# as root via the cert-init service, which mounts /certs rw), then re-run to mint the new SAN
docker compose run --rm --no-deps -T --entrypoint sh cert-init -c \
  'rm -f /certs/command-post.crt /certs/command-post.key /certs/trust.json'
docker compose run --rm -T cert-init
docker compose restart nginx                # only nginx terminates TLS
log "done; new cert:"; insp --short | sed 's/^/  /'
