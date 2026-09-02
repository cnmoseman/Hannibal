#!/usr/bin/env bash
# setup.sh — one-shot installer for Hannibal on a fresh Kali Linux box.
#
#   ./scripts/setup.sh        # run as your NORMAL user (NOT sudo)
#
# Installs the runtime (uv + Node) and all CLI tools (via sudo), then builds the
# app, seeds config, and sets HANNIBAL_SECRET — all in your user context so
# config.yaml/.env and the venv stay owned by you. Tool installs are best-effort:
# a failure just disables that one feature, it never aborts the run.
set -u

BOLD='\033[1m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[x]${NC} $*"; }
header(){ echo -e "\n${BOLD}=== $* ===${NC}"; }
try()   { "$@" || warn "step failed (non-fatal): $*"; }
# Best-effort apt install: try the whole batch (fast path), but if apt aborts because
# one package name is unavailable/renamed, fall back to installing each individually so
# a single bad package can't sink the rest of the toolset (Kali is a rolling distro).
apt_install() {
  sudo apt-get install -y --no-install-recommends "$@" && return 0
  warn "batch install failed (likely one unavailable package) — retrying per-package"
  local p
  for p in "$@"; do
    sudo apt-get install -y --no-install-recommends "$p" >/dev/null 2>&1 \
      && info "  installed $p" || warn "  skipped $p (unavailable)"
  done
}

# Run as a normal user; we escalate per-command with sudo so the app files
# (config.yaml, .env, .venv, node_modules) stay owned by you.
if [ "$(id -u)" -eq 0 ]; then
  error "Run as your NORMAL user, not root/sudo. The script calls sudo only where needed."
  exit 1
fi
command -v sudo >/dev/null 2>&1 || { error "sudo is required."; exit 1; }
cd "$(dirname "$0")/.."
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"

############################  PART 1 — SYSTEM (sudo)  ##########################

header "Updating package lists"
try sudo apt-get update -qq

header "Core CLI tools (apt)"
apt_install \
  nmap masscan amass theharvester recon-ng dnsenum dnsrecon sublist3r \
  whois netdiscover whatweb enum4linux dmitry \
  nikto lynis nuclei sslscan joomscan \
  gobuster ffuf feroxbuster wfuzz dirb sqlmap wpscan seclists \
  john hashcat hydra medusa crackmapexec cewl crunch \
  metasploit-framework \
  tshark tcpdump ettercap-text-only bettercap dsniff macchanger \
  responder \
  autopsy binwalk foremost bulk-extractor exiftool \
  netcat-traditional socat hping3

header "Extended offensive CLI tools (apt)"
# Registered in tools/*.yaml but not in the core batch above. Best-effort — anything
# missing from this box's repos just warns and is skipped (GUI apps like burpsuite/
# zaproxy/wireshark/ghidra are intentionally left to on-demand `apt install`).
apt_install \
  httpx-toolkit \
  aircrack-ng reaver bully pixiewps wifite kismet \
  apktool jadx radare2 gdb \
  commix xsstrike weevely sqlninja \
  beef-xss set veil powershell-empire \
  dradis faraday-cli gvm-tools \
  hash-identifier gddrescue exploitdb

header "Graphical (GUI) tools (apt)"
# Desktop apps flagged gui:true in tools/*.yaml — the AI just 'opens' these; the
# executor launches them detached on the Kali desktop. Heavier (Java/Qt stacks).
apt_install burpsuite wireshark zaproxy ghidra armitage legion

header "Recon extras + headless-browser stack (apt)"
# gowitness drives headless Chromium directly (no Selenium/Firefox/xvfb).
apt_install subfinder dnstwist gowitness chromium

header "Cloud asset enumeration (apt)"
# s3scanner -> open S3/GCP/DO/Linode bucket discovery (passive-scan check);
# cloud-enum -> multi-cloud AWS/Azure/GCP asset exposure (passive-scan check).
# Both ship in Kali repos as `s3scanner` and `cloud-enum` (binary: cloud_enum).
apt_install s3scanner cloud-enum

header "Pipeline utilities (apt)"
apt_install jq curl wget git unzip ca-certificates gnupg python3-pip pipx golang-go
if ! command -v geckodriver >/dev/null 2>&1; then
  try sudo apt-get install -y --no-install-recommends firefox-geckodriver
fi

header "App runtime — uv + Node.js 18+"
# uv to /usr/local/bin so it's on PATH for your user (this script runs as you).
if ! command -v uv >/dev/null 2>&1; then
  try sudo env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 \
    bash -c 'curl -LsSf https://astral.sh/uv/install.sh | sh'
fi
NODE_OK=0
command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)" -ge 18 ] && NODE_OK=1
if [ "$NODE_OK" -ne 1 ]; then
  if try sudo bash -c 'curl -fsSL https://deb.nodesource.com/setup_20.x | bash -'; then
    try sudo apt-get install -y nodejs
  else
    warn "NodeSource failed — falling back to apt nodejs/npm (may be < 18)"
    try sudo apt-get install -y --no-install-recommends nodejs npm
  fi
fi

header "Python tools (pipx -> /opt, on PATH via /usr/local/bin)"
try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install roadrecon
# volatility3 — no apt package on modern Kali; ships the `vol` binary (v3 syntax).
try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install volatility3
# sslyze — thorough TLS analyzer (JSON output); Python CLI via pipx. sslscan (apt above)
# is the quick cipher-table complement; sslyze adds cert-chain + Heartbleed/ROBOT checks.
try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install sslyze
# cloud_enum cross-distro fallback: if the apt `cloud-enum` package above didn't land
# (non-Kali box), install via PyPI, then the upstream git. Don't wrap the first in
# try() — try() always succeeds, which would make the fallback unreachable.
if ! command -v cloud_enum >/dev/null 2>&1; then
  sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install cloud_enum \
    || sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install git+https://github.com/initstring/cloud_enum.git \
    || warn "cloud_enum install failed (non-fatal) — the cloud-enum OSINT feature stays disabled"
fi
# s3scanner cross-distro fallback (non-Kali): build from source via Go.
if ! command -v s3scanner >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
  try sudo env GOBIN=/usr/local/bin go install github.com/sa7mon/s3scanner@latest
fi
# AI/LLM testing tools (active — probe a live target model/app).
# garak (NVIDIA, Apache-2.0) — Python, via pipx to isolate its dep stack.
if ! command -v garak >/dev/null 2>&1; then
  try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install garak
fi
# promptfoo (MIT) — Node CLI, global npm install.
if ! command -v promptfoo >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
  try sudo npm install -g promptfoo
fi
# uncover (ProjectDiscovery) — query-only internet-scan aggregator (Shodan/Censys/Fofa/...).
# Not apt-packaged; install via Go. Query-only, no engagement-data egress.
if ! command -v uncover >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
  try sudo env GOBIN=/usr/local/bin go install github.com/projectdiscovery/uncover/cmd/uncover@latest
fi

# trufflehog + gitleaks — scan public GitHub repos (found via code search) for leaked
# secrets/keys tied to the target org. Used by the GitHub OSINT passive check.
# trufflehog: prefer apt (Kali ships it); the upstream `go install` is broken (the module's
# go.mod carries replace directives, which `go install` rejects), so fall back to the
# official release-binary install script rather than a go build that always fails.
if ! command -v trufflehog >/dev/null 2>&1; then
  apt_install trufflehog || try sudo sh -c \
    'curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin'
fi
if ! command -v gitleaks >/dev/null 2>&1; then
  apt_install gitleaks || (command -v go >/dev/null 2>&1 && \
    try sudo env GOBIN=/usr/local/bin go install github.com/gitleaks/gitleaks/v8@latest)
fi

header "Cloud audit tools (pipx + npm + release)"
# prowler / scoutsuite (binary: scout) / checkov / shodan — Python CLIs via pipx.
for p in prowler scoutsuite checkov shodan; do
  try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx install "$p"
done
# The shodan CLI does `import pkg_resources` at startup, a module that ships with
# setuptools. Python 3.12+ pipx venvs no longer seed setuptools, and setuptools>=81
# dropped pkg_resources, so a fresh shodan venv crashes on launch with
# "ModuleNotFoundError: No module named 'pkg_resources'" (every `shodan host <ip>`
# fails identically). Inject a pkg_resources-providing setuptools into its venv.
if command -v shodan >/dev/null 2>&1; then
  try sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin USE_EMOJI=false pipx inject shodan "setuptools<81"
fi
# CloudSploit — Node app, run from its dir (invoked by absolute path from its yaml).
if [ ! -d /opt/cloudsploit ]; then
  try sudo git clone --depth 1 https://github.com/aquasecurity/cloudsploit /opt/cloudsploit
  [ -d /opt/cloudsploit ] && ( cd /opt/cloudsploit && try sudo npm install --omit=dev )
fi
# Komiser — cloud asset inventory (release binary). Repo is mlabouardy/komiser;
# assets are named komiser_Linux_x86_64 / komiser_Linux_arm64.
if ! command -v komiser >/dev/null 2>&1; then
  KARCH="x86_64"; [ "$ARCH" = "arm64" ] && KARCH="arm64"
  K_URL="$(curl -fsSL https://api.github.com/repos/mlabouardy/komiser/releases/latest \
    | grep -oE "https://github.com/mlabouardy/komiser/releases/download/[^\"]+komiser_Linux_${KARCH}[^\"]*" | head -1)"
  if [ -n "$K_URL" ] && try curl -fsSL -o /tmp/komiser "$K_URL" && [ -s /tmp/komiser ]; then
    try sudo install -m 0755 /tmp/komiser /usr/local/bin/komiser; rm -f /tmp/komiser
  else
    warn "komiser download failed — install manually from github.com/mlabouardy/komiser"
  fi
fi
# Azure CLI (az) — Microsoft Debian installer. Kali is Debian-testing-based and its
# rolling codename isn't in Microsoft's repo, so the installer can't auto-detect a
# dist; pin DIST_CODE to a supported Debian release (bookworm) so it resolves.
if ! command -v az >/dev/null 2>&1; then
  try sudo bash -c 'curl -sL https://aka.ms/InstallAzureCLIDeb | DIST_CODE=bookworm bash'
fi

header "AzureHound (release binary)"
if ! command -v azurehound >/dev/null 2>&1; then
  # Release assets are versioned (AzureHound_<tag>_linux_<arch>.zip), so resolve the
  # current download URL from the GitHub API rather than a fixed latest/download path.
  AH_URL="$(curl -fsSL https://api.github.com/repos/SpecterOps/AzureHound/releases/latest \
    | grep -oE "https://github.com/SpecterOps/AzureHound/releases/download/[^\"]+_linux_${ARCH}\.zip" | head -1)"
  if [ -n "$AH_URL" ] && try curl -fsSL -o /tmp/azurehound.zip "$AH_URL" && [ -s /tmp/azurehound.zip ]; then
    try sudo unzip -o -q /tmp/azurehound.zip -d /usr/local/bin
    try sudo chmod +x /usr/local/bin/azurehound
    rm -f /tmp/azurehound.zip
  else
    warn "azurehound download failed — install manually from github.com/SpecterOps/AzureHound"
  fi
fi

header "PowerShell Core (pwsh) + Azure pwsh modules"
# Enables the Windows pwsh tools (aadinternals/powerzure/microburst). mimikatz
# stays reference-only — a Windows-native binary, never wired here.
if ! command -v pwsh >/dev/null 2>&1; then
  if try curl -fsSL -o /tmp/ms-prod.deb https://packages.microsoft.com/config/debian/12/packages-microsoft-prod.deb; then
    try sudo dpkg -i /tmp/ms-prod.deb
    try sudo apt-get update -qq
    try sudo apt-get install -y powershell
    rm -f /tmp/ms-prod.deb
  fi
fi
if command -v pwsh >/dev/null 2>&1; then
  try sudo pwsh -NoProfile -Command \
    "Set-PSRepository PSGallery -InstallationPolicy Trusted; Install-Module AADInternals -Force -Scope AllUsers"
  [ -d /opt/PowerZure ] || try sudo git clone --depth 1 https://github.com/hausec/PowerZure /opt/PowerZure
  [ -d /opt/MicroBurst ] || try sudo git clone --depth 1 https://github.com/NetSPI/MicroBurst /opt/MicroBurst
else
  warn "pwsh not installed — aadinternals/powerzure/microburst will stay non-runnable"
fi

header "Upstream GitHub tools (git clone -> /opt, self-contained venvs)"
# Not packaged (no apt/pip). Cloned to a fixed /opt path and invoked by ABSOLUTE path
# from tools/*.yaml (the executor runs from the app's CWD, so a bare `python3 foo.py`
# would never resolve). Python repos get their own venv — Kali's system Python is
# PEP-668 externally-managed, so system-wide pip installs are blocked.
clone_py_tool() {  # $1=repo-url  $2=/opt/dir
  local url="$1" dir="$2"
  [ -d "$dir" ] || try sudo git clone --depth 1 "$url" "$dir"
  if [ -d "$dir" ]; then
    try sudo python3 -m venv "$dir/.venv"
    if [ -f "$dir/requirements.txt" ]; then
      try sudo "$dir/.venv/bin/pip" install -q -r "$dir/requirements.txt"
    else
      try sudo "$dir/.venv/bin/pip" install -q requests
    fi
  fi
}
clone_py_tool https://github.com/JosuPalacios99/ADWSHound /opt/ADWSHound
clone_py_tool https://github.com/0xZDH/Omnispray         /opt/Omnispray
clone_py_tool https://github.com/carlospolop/CloudPEASS  /opt/CloudPEASS
clone_py_tool https://github.com/codingo/NoSQLMap        /opt/NoSQLMap
# CMSeeK — CMS detection/enum (WordPress/Joomla/Drupal/generic); not apt/pip packaged,
# invoked by absolute /opt/CMSeeK/.venv python path from tools/cmseek.yaml.
clone_py_tool https://github.com/Tuhinshubhra/CMSeeK      /opt/CMSeeK

# GoPhish — release binary (zip -> /opt/gophish).
if [ ! -x /opt/gophish/gophish ]; then
  GP_URL="$(curl -fsSL https://api.github.com/repos/gophish/gophish/releases/latest \
    | grep -oE "https://github.com/gophish/gophish/releases/download/[^\"]+linux-64bit[^\"]*\.zip" | head -1)"
  if [ -n "$GP_URL" ] && try curl -fsSL -o /tmp/gophish.zip "$GP_URL" && [ -s /tmp/gophish.zip ]; then
    try sudo mkdir -p /opt/gophish
    try sudo unzip -o -q /tmp/gophish.zip -d /opt/gophish
    try sudo chmod +x /opt/gophish/gophish; rm -f /tmp/gophish.zip
  else
    warn "gophish download failed — install manually from github.com/gophish/gophish"
  fi
fi

header "Optional: BloodHound + Neo4j"
warn "Skipped by default. To enable: sudo apt-get install -y bloodhound neo4j"

##########################  PART 2 — APP (your user)  #########################

header "Python dependencies (uv sync)"
hash -r 2>/dev/null || true   # pick up uv/node just installed onto PATH
try uv sync

header "Frontend build (npm)"
# npm ci installs EXACTLY from the committed package-lock.json and never rewrites it, so
# a post-setup `git status` stays clean (npm install would reformat the lockfile and dirty
# the tree, which then blocks the Doctor's Update & Verify). Fall back to npm install only
# if the lockfile is out of sync with package.json.
( cd frontend && { npm ci || try npm install; } && try npm run build )

header "Nuclei templates"
# Runs as YOU so templates land in ~/.config/nuclei (where the app, run as you, looks).
if command -v nuclei >/dev/null 2>&1; then try nuclei -update-templates -silent; fi

header "User-Agent repository"
# Pull current browser UAs so request rotation isn't stale. Best-effort — the app falls
# back to a built-in list if this is skipped or offline. Re-run any time to refresh.
try uv run python scripts/refresh_user_agents.py

header "Config files"
[ -f config.yaml ] && info "config.yaml exists — left as-is." || { cp config.yaml.example config.yaml; info "Created config.yaml — edit your LLM provider/model."; }
[ -f .env ] && info ".env exists — left as-is." || { cp .env.example .env; info "Created .env."; }

header "Operator name (audit-log identity)"
# The human operator's name, stamped on hand-run commands in the audit log (and its
# copy-to-spreadsheet export). Editable later under Settings. Blank keeps the current
# value, or the default "operator". Only rewrites config.yaml when the name actually
# changes, so a fresh install keeps the commented example config intact.
CUR_OP="$(uv run python -c "import yaml;d=yaml.safe_load(open('config.yaml')) or {};print((d.get('operator') or {}).get('name') or '')" 2>/dev/null)"
OP_NAME="$CUR_OP"
if [ -t 0 ]; then
  read -rp "Your operator name for the audit log [${CUR_OP:-operator}]: " REPLY_OP || true
  [ -n "$REPLY_OP" ] && OP_NAME="$REPLY_OP"
fi
OP_NAME="${OP_NAME:-operator}"
if [ "$OP_NAME" != "${CUR_OP:-operator}" ]; then
  if OP_NAME="$OP_NAME" uv run python - <<'PY' 2>/dev/null
import os, yaml, pathlib
p = pathlib.Path("config.yaml"); d = yaml.safe_load(p.read_text()) or {}
d.setdefault("operator", {})["name"] = os.environ.get("OP_NAME", "operator").strip() or "operator"
p.write_text(yaml.safe_dump(d, sort_keys=False, default_flow_style=False))
PY
  then info "Operator name set to '${OP_NAME}'."; else warn "could not write operator name (non-fatal)"; fi
else
  info "Operator name: ${OP_NAME:-operator} (unchanged)."
fi

header "HANNIBAL_SECRET (credential encryption passphrase)"
if grep -qE '^HANNIBAL_SECRET=.+' .env; then
  info "HANNIBAL_SECRET already set — left as-is."
else
  SECRET=""; GENERATED=0
  if [ -t 0 ]; then
    while true; do
      read -rsp "Choose a HANNIBAL_SECRET passphrase (blank = auto-generate strong random): " s1 || true; echo
      [ -z "$s1" ] && break
      read -rsp "Confirm passphrase: " s2 || true; echo
      [ "$s1" = "$s2" ] && { SECRET="$s1"; break; }
      warn "Passphrases didn't match — try again."
    done
  else
    info "Non-interactive shell — auto-generating HANNIBAL_SECRET."
  fi
  [ -z "$SECRET" ] && { SECRET="$(openssl rand -base64 32)"; GENERATED=1; }
  tmp="$(mktemp)"; grep -v '^HANNIBAL_SECRET=' .env > "$tmp" || true
  echo "HANNIBAL_SECRET=${SECRET}" >> "$tmp"; mv "$tmp" .env; chmod 600 .env
  if [ "$GENERATED" -eq 1 ]; then
    warn "A RANDOM HANNIBAL_SECRET was generated — BACK UP .env; it cannot be recovered."
  else
    info "HANNIBAL_SECRET set from your passphrase — keep it safe (e.g. a password manager)."
  fi
fi

header "Verify"
MISSING=()
for t in uv node npm nmap nuclei gowitness s3scanner cloud_enum roadrecon azurehound pwsh \
         httpx-toolkit uncover garak promptfoo prowler scout komiser az trufflehog gitleaks; do
  command -v "$t" >/dev/null 2>&1 && info "$t — OK" || { warn "$t — NOT FOUND"; MISSING+=("$t"); }
done
# Upstream /opt tools aren't on PATH (invoked by absolute path from tools/*.yaml).
for d in /opt/ADWSHound/adwshound.py /opt/Omnispray/omnispray.py /opt/CloudPEASS \
         /opt/cloudsploit/index.js /opt/NoSQLMap/nosqlmap.py /opt/gophish/gophish; do
  [ -e "$d" ] && info "$(basename "$d") — OK ($d)" || warn "$d — NOT FOUND"
done
[ ${#MISSING[@]} -gt 0 ] && warn "Missing (features degrade): ${MISSING[*]}"

echo ""
info "Setup complete. Edit config.yaml + .env, then start from the project root:"
info "    uv run hannibal      ->  http://localhost:8000"
