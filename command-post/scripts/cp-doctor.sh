#!/usr/bin/env bash
#
# cp-doctor — Command Post self-heal / update cycle. Run ON THE BOX, from the compose dir
# (the parent of this scripts/ dir). The CP runs as Docker containers, so — unlike the
# Hannibal app's in-process Doctor — the update+restart has to operate at the Docker level
# (pull -> rebuild image -> recreate -> re-resolve nginx -> verify). That can't live inside
# the mTLS-gated app container (it must never hold the Docker socket), so it lives here.
#
# It bakes in the deploy gotchas so a routine update is ONE command instead of a manual dance:
#   - fail-closed secrets (a dev-default DB password blocks boot),
#   - DB-password drift (app can't auth to Postgres after a password change),
#   - the nginx "502 after rebuild" (a recreated app container gets a new IP nginx had cached).
#
# Usage:
#   ./scripts/cp-doctor.sh          full self-heal: diagnose -> pull -> build -> restart -> verify
#   ./scripts/cp-doctor.sh --check  diagnose only — report health + fixes, change nothing
#
# Safety: `git pull` is --ff-only (never resets/stashes/discards local changes); every network
# call is timeout-bounded; nothing is force-reset. A failing step stops with guidance.

set -uo pipefail
cd "$(dirname "$0")/.." || { echo "cp-doctor: cannot enter the compose directory"; exit 1; }

# ── output helpers ──────────────────────────────────────────────────────────────
if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; DIM=$'\033[2m'; X=$'\033[0m'
else B=""; G=""; Y=""; R=""; DIM=""; X=""; fi
step(){ printf '\n%s==> %s%s\n' "$B" "$*" "$X"; }
ok(){   printf '  %s✓%s %s\n' "$G" "$X" "$*"; }
warn(){ printf '  %s!%s %s\n' "$Y" "$X" "$*"; }
bad(){  printf '  %s✗%s %s\n' "$R" "$X" "$*"; }
note(){ printf '    %s%s%s\n' "$DIM" "$*" "$X"; }

ISSUES=0
CHECK_ONLY=0
case "${1:-}" in
  --check) CHECK_ONLY=1 ;;
  ""|--) : ;;
  -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "cp-doctor: unknown argument '$1' (use --check or no args)"; exit 2 ;;
esac

dc(){ docker compose "$@"; }

# The app publishes a loopback-only door on the box (127.0.0.1:8009 -> app :8000) with no mTLS,
# so health can be checked here directly without a client cert. /healthz is auth-exempt there.
healthz(){ curl -fsS --max-time 8 http://127.0.0.1:8009/healthz 2>/dev/null; }

wait_healthz(){ # retry up to ~40s for the app to come green
  local n=0 out
  while [ "$n" -lt 20 ]; do
    if out=$(healthz); then printf '%s' "$out"; return 0; fi
    n=$((n+1)); sleep 2
  done
  return 1
}

# Container state for a service, or "absent". `ps -aq` (all + ids only) is stable across
# compose v2 versions — no Go-template on `ps`, and -a includes cleanly-exited containers.
svc_state(){
  local cid
  cid=$(dc ps -aq "$1" 2>/dev/null | head -1)
  [ -z "$cid" ] && { echo "absent"; return; }
  docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || echo "unknown"
}

# Read a KEY from .env (the source compose substitutes ${..} from), stripping surrounding
# quotes. Empty when unset or no .env — robust to how `docker compose config` renders things.
envval(){
  [ -f .env ] || return 0
  grep -E "^$1=" .env | tail -1 | cut -d= -f2- \
    | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

EXPECTED_UP="postgres step-ca signer command-post nginx nginx-lead"

# ── DIAGNOSE ────────────────────────────────────────────────────────────────────
diagnose(){
  step "Diagnose"

  command -v docker >/dev/null 2>&1 || { bad "docker not found on PATH"; ISSUES=$((ISSUES+1)); return; }
  dc version >/dev/null 2>&1 || { bad "docker compose (v2) not available"; ISSUES=$((ISSUES+1)); return; }

  local svc st out
  for svc in $EXPECTED_UP; do
    st=$(svc_state "$svc")
    case "$st" in
      running) ok "$svc up" ;;
      absent)  bad "$svc: no container"; ISSUES=$((ISSUES+1)) ;;
      *)       bad "$svc: $st"; ISSUES=$((ISSUES+1)) ;;
    esac
  done

  if out=$(healthz); then ok "app /healthz: $out"; else
    bad "app /healthz unreachable on 127.0.0.1:8009 (container down or crash-looping)"; ISSUES=$((ISSUES+1))
    note "logs: docker compose logs command-post --tail=40"
  fi

  # Fail-closed secrets — read straight from .env. POSTGRES_PASSWORD feeds DATABASE_URL; unset
  # means the compose default 'changeme'. COMMAND_POST_ENV defaults to development.
  local env_mode pgpw
  env_mode=$(envval COMMAND_POST_ENV); [ -z "$env_mode" ] && env_mode="development"
  pgpw=$(envval POSTGRES_PASSWORD);   [ -z "$pgpw" ] && pgpw="changeme"
  if [ "$pgpw" = "changeme" ]; then
    if [ "$env_mode" = "production" ]; then
      bad "POSTGRES_PASSWORD is the dev default 'changeme' — production will refuse to boot"; ISSUES=$((ISSUES+1))
    else
      warn "POSTGRES_PASSWORD is the dev default 'changeme' (ok in $env_mode; rotate before production)"
    fi
    note "rotate: docker compose exec postgres psql -U hannibal -d command_post -c \"ALTER USER hannibal PASSWORD '<new>';\""
    note "then set POSTGRES_PASSWORD=<new> in .env so DATABASE_URL matches"
  else
    ok "POSTGRES_PASSWORD is not a dev default"
  fi

  # Note on the nginx stale-upstream 502: a certless probe from the box only ever gets 403 (the
  # mTLS door rejects before proxying), so it can't be detected here without a client cert. The
  # heal path force-recreates nginx/nginx-lead every run, which PREVENTS it rather than detecting.
}

# ── HEAL (update + rebuild + restart + verify) ──────────────────────────────────
heal(){
  step "Update source (git pull --ff-only)"
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if git pull --ff-only; then ok "source up to date"; else
      bad "git pull --ff-only failed — the checkout has diverged or has local commits."
      note "resolve by hand (cp-doctor never resets/stashes your changes), then re-run."
      exit 1
    fi
  else
    warn "not a git work tree — skipping source update, continuing with local files"
  fi

  step "Rebuild images (command-post + signer)"
  dc build command-post signer || { bad "image build failed"; exit 1; }
  ok "images built"

  step "Recreate application containers"
  dc up -d command-post signer || { bad "compose up failed"; exit 1; }
  ok "app + signer recreated"

  step "Re-resolve the nginx doors (pick up the app's new container IP)"
  # A recreated app container gets a new IP; nginx caches the old one -> 502. Force-recreate the
  # proxies so they re-resolve. This is the fix for the 502 we hit after every rebuild.
  local failed=0
  if dc up -d --force-recreate nginx nginx-lead; then
    ok "operator + lead doors re-resolved"
  else
    bad "could not recreate the nginx doors — the operator/lead door may 502"; failed=1
  fi

  step "Verify"
  local out st svc logs
  if out=$(wait_healthz); then
    ok "app healthy: $out"
  else
    bad "app did not come healthy — inspecting logs"; failed=1
    logs=$(dc logs command-post --tail=40 2>/dev/null)
    # here-strings, not pipes: `grep -q` closes early on a match and would SIGPIPE the writer,
    # which under `set -o pipefail` could invert the result for a large log tail.
    if grep -qi 'blank or a known dev default' <<<"$logs"; then
      bad "fail-closed: a required secret is a dev default. Set real values (see: cp-doctor --check)."
    elif grep -qi 'password authentication failed' <<<"$logs"; then
      bad "Postgres auth failed: the app's DATABASE_URL password does not match the DB role."
      note "rotate to a matching value:"
      note "  docker compose exec postgres psql -U hannibal -d command_post -c \"ALTER USER hannibal PASSWORD '<new>';\""
      note "  then set POSTGRES_PASSWORD=<new> in .env and re-run cp-doctor"
    else
      note "last lines:"; printf '%s\n' "$logs" | tail -12 | sed 's/^/      /'
    fi
  fi
  # Certless probing can't tell a healthy door from a stale-upstream one (both look like 403),
  # so the best door check here is that the recreated proxies actually came back running.
  for svc in nginx nginx-lead; do
    st=$(svc_state "$svc")
    if [ "$st" = "running" ]; then ok "$svc running"; else bad "$svc is $st after recreate"; failed=1; fi
  done
  [ "$failed" -eq 0 ] || exit 1
}

# ── run ─────────────────────────────────────────────────────────────────────────
diagnose
if [ "$CHECK_ONLY" -eq 1 ]; then
  step "Summary"
  if [ "$ISSUES" -eq 0 ]; then ok "no issues found"; else warn "$ISSUES issue(s) above — run cp-doctor (no --check) to heal, or apply the noted fixes"; fi
  exit 0
fi
heal
step "Done"
ok "Command Post updated and healthy."
