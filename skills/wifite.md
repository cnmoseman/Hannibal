---
name: wifite
description: Use this skill whenever a task involves wireless/WiFi attacks, cracking Wi-Fi passwords, capturing WPA/WPA2 handshakes, attacking WPS (PIN brute-force or Pixie-Dust), WEP cracking, PMKID attacks, deauthentication attacks, automated wireless auditing, or any use of wifite. Trigger on phrases like "attack the WiFi", "crack the wireless password", "capture a handshake", "WPS attack", "deauth the clients", "audit nearby access points", "pentest the wireless network", "PMKID", or any mention of wifite directly — even if the user doesn't name wifite explicitly but the task is automated wireless network attack or Wi-Fi key recovery. Requires a wireless adapter with monitor-mode/packet-injection support.
---

# Wifite

## What It Is

Wifite (wifite2) is an automated wireless attack tool that wraps the aircrack-ng suite, reaver, bully, tshark, cowpatty, and hashcat to scan for nearby access points and attack WEP, WPA/WPA2 (handshake + PMKID), and WPS networks with minimal interaction. It picks targets, runs the right attack per encryption type, captures credentials, and attempts cracking.

**Check installed:** `wifite --help` (or `which wifite`)
**Requires root.** Monitor mode, packet injection, and deauthentication all need raw 802.11 access — run with `sudo`. It also needs a wireless adapter that supports monitor mode and injection.

---

## How It Works

1. **Tool/interface check** — verifies dependencies (aircrack-ng, reaver, etc.) and finds wireless interfaces.
2. **Monitor mode** — puts the adapter into monitor mode (via airmon-ng); `--kill` first stops NetworkManager/wpa_supplicant that interfere.
3. **Scanning** — channel-hops and lists APs (BSSID, ESSID, channel, power, encryption, WPS status, client count). You pick targets or attack all.
4. **Attack selection per target** — WEP → fakeauth/ARP-replay; WPA/WPA2 → capture 4-way handshake (deauth to force it) or grab PMKID; WPS → Pixie-Dust then PIN brute-force.
5. **Capture** — handshakes/PMKIDs saved to `hs/` as `.cap`/`.22000`.
6. **Cracking** — attempts a dictionary crack with the supplied wordlist; otherwise leaves the capture for offline cracking (aircrack-ng/hashcat).

**Default behavior** (`sudo wifite`): enables monitor mode, scans all channels, and after you stop scanning (Ctrl-C) presents the target list to attack. With no filter it will attempt all encryption types.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell, root — `sudo wifite [options]`. Wifite is interactive by default (it waits for target selection); for automation drive it non-interactively with filters plus `--all` / target flags, or feed it a single `--bssid`.
- **Privileges:** root required (monitor mode + injection). Pass `--kill` to terminate `NetworkManager`/`wpa_supplicant` that block monitor mode.
- **Hardware:** needs a monitor-mode + injection capable adapter. In WSL/VMs this requires USB pass-through of a physical Wi-Fi adapter — onboard adapters usually will not work.
- **Timeouts:** scanning is open-ended (until Ctrl-C); a WPA handshake capture can take seconds to several minutes depending on client activity; WPS PIN brute-force can take hours. Bound each phase with `--pmkid-timeout`, `--wpa-deauth-timeout`, `--wps-time`, and use `--all` with attack filters so it does not block waiting for input.
- **Exit codes:** `0` on clean exit; non-zero on missing dependency/interface or fatal error. Success is determined by inspecting `hs/` and the cracked-key summary, not the exit code alone.
- **Nothing-found vs failure:** "no handshake captured" / "WPS locked" / "key not in wordlist" are valid negative outcomes (no creds) — not crashes. A failure is no monitor interface, no targets ever seen, or a dependency error.
- **Cleanup:** wifite normally restores managed mode on exit; if interrupted, the adapter may be left in monitor mode and NetworkManager stopped. Restore with `airmon-ng stop <mon-iface>` and restart `NetworkManager`. Captures persist in `hs/` and `cracked.txt`.
- **Chain output to:** aircrack-ng or hashcat (offline crack the `.cap`/`.22000`), then use recovered PSK to associate and pivot; cowpatty for PMK precomputation.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Attack only WPA/WPA2 networks | `sudo wifite --wpa` |
| Attack only WPS-enabled APs | `sudo wifite --wps` |
| Attack only WEP networks | `sudo wifite --wep` |
| Target one specific AP | `sudo wifite --bssid AA:BB:CC:DD:EE:FF` |
| Target by network name | `sudo wifite --essid "CorpWiFi"` |
| Use a specific interface | `sudo wifite -i wlan1` |
| Kill interfering processes first | add `--kill` |
| Crack captures with a wordlist | `--dict /usr/share/wordlists/rockyou.txt` |
| PMKID-only (clientless, no deauth) | `sudo wifite --pmkid` |
| Attack everything seen, no prompts | `sudo wifite --all` (combine with filters) |
| Only show/attack APs above a power level | `--pow <dBm>` |
| Limit which channel is scanned | `-c <channel>` |

---

## Attack Type Filters

| Flag | Targets | Notes |
|------|---------|-------|
| `--wpa` | WPA/WPA2 only | Captures 4-way handshake (or PMKID) then dictionary-cracks |
| `--wps` | WPS-enabled only | Runs Pixie-Dust then PIN brute-force (reaver/bully) |
| `--wep` | WEP only | Fakeauth + ARP replay + aircrack; legacy networks |
| `--pmkid` | WPA/WPA2 | Clientless PMKID capture — no deauth, no client needed |
| (no filter) | All | Attempts every encryption type on chosen targets |

---

## Target Selection

| Flag | Description |
|------|-------------|
| `--bssid <mac>` | Attack only this AP MAC |
| `--essid <name>` | Attack only APs with this network name |
| `-i <iface>` | Use this wireless interface |
| `-c <channel>` | Lock scanning to a single channel |
| `--pow <dBm>` | Only target APs at/above this signal strength |
| `--clients-only` | Only show APs that have associated clients |
| `--all` | Skip the prompt and attack all matching targets |
| `--kill` | Kill NetworkManager/wpa_supplicant before going to monitor mode |

---

## WPA / Handshake & PMKID Options

| Flag | Description |
|------|-------------|
| `--dict <file>` | Wordlist for cracking captured handshakes/PMKIDs |
| `--pmkid` | Use the clientless PMKID attack |
| `--pmkid-timeout <sec>` | Seconds to wait for a PMKID before giving up |
| `--no-deauth` | Never send deauth packets (passive handshake capture) |
| `--num-deauths <n>` | Number of deauth packets per burst |
| `--wpa-deauth-timeout <sec>` | Seconds between deauth attempts |
| `--wpa-attack-timeout <sec>` | Overall time budget for the WPA handshake attack |

> Flag names differ slightly between wifite2 releases (e.g. some builds use `--dict` vs `--wordlist`). Confirm exact spelling with `wifite --help` on the installed version.

## WPS Options

| Flag | Description |
|------|-------------|
| `--wps` | Restrict to WPS attacks |
| `--wps-only` | Only attack APs with WPS, skip handshake attacks |
| `--pixie` | Prefer the Pixie-Dust (offline) WPS attack |
| `--no-pixie` | Skip Pixie-Dust, go straight to PIN brute-force |
| `--wps-time <sec>` | Time budget for the WPS attack |
| `--wps-pin-timeout <sec>` | Per-PIN timeout |

---

## Output & Files

| Path / flag | Description |
|-------------|-------------|
| `hs/` | Directory where captured handshakes/PMKIDs are stored (`.cap`, `.22000`) |
| `cracked.txt` | Recovered keys log (BSSID/ESSID/password) |
| `--cracked` | Show previously cracked targets from `cracked.txt` |
| `-v` / `--verbose` | More detailed attack output (repeat for more) |
| `--daemon` | Background-friendly mode (no curses UI) where supported |

---

## Common Commands

```bash
# Kill interfering services and attack all WPA networks
sudo wifite --wpa --kill

# Clientless PMKID capture against WPA2, crack with rockyou
sudo wifite --pmkid --dict /usr/share/wordlists/rockyou.txt

# Attack a single AP by BSSID, supply a wordlist
sudo wifite --bssid AA:BB:CC:DD:EE:FF --dict /usr/share/wordlists/rockyou.txt

# Attack a network by name on a specific adapter
sudo wifite --essid "CorpWiFi" -i wlan1 --kill

# WPS Pixie-Dust then PIN, time-bounded
sudo wifite --wps --pixie --wps-time 600

# Only strong-signal APs that have clients (better handshake odds)
sudo wifite --wpa --clients-only --pow -55 --kill

# Passive handshake capture (no deauth) — stealthier
sudo wifite --wpa --no-deauth --dict rockyou.txt

# Review what has already been cracked
sudo wifite --cracked

# Offline-crack a capture wifite saved, with hashcat (mode 22000)
hashcat -m 22000 hs/CorpWiFi.22000 /usr/share/wordlists/rockyou.txt
```

---

## Caveats

- **Authorization is mandatory and legal exposure is high.** Attacking Wi-Fi you do not own or lack explicit written authorization for is illegal in most jurisdictions. Deauth and injection affect real users on the air — confirm the engagement scope covers the exact BSSIDs/ESSIDs and physical location.
- **Deauthentication is noisy and disruptive.** It knocks legitimate clients offline and is trivially detectable by WIDS/WIPS. Prefer `--pmkid` or `--no-deauth` when stealth or availability matters.
- **Hardware is the usual blocker.** No monitor mode / no injection = no attack. Verify with `iw list` (look for "monitor") and `aireplay-ng --test`. In VMs/WSL you need USB pass-through of a compatible external adapter.
- **Cracking is dictionary-bound.** Wifite only recovers WPA keys that are in your wordlist; a strong PSK will capture a valid handshake that simply never cracks. Move large jobs to hashcat with GPU.
- **WPS lockouts.** Many APs lock WPS after a few failed PINs, stalling brute-force for minutes to hours. Pixie-Dust only works on vulnerable chipsets.
- **Interface left in monitor mode.** An interrupted run can leave you with no normal networking; restore with `airmon-ng stop <iface>` and restart NetworkManager.
- **Flag drift.** wifite2 option names vary across versions — always verify with `wifite --help` before scripting.
