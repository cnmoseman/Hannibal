---
name: airodump-ng
description: Use this skill whenever a task involves scanning for Wi-Fi networks, discovering nearby access points and clients, capturing a WPA/WPA2 4-way handshake or PMKID, sniffing 802.11 traffic, listing SSIDs/BSSIDs/channels/encryption, identifying connected stations, recording wireless packets to a .cap file, or any use of airodump-ng. Trigger on phrases like "scan for Wi-Fi networks", "list nearby access points", "find connected clients", "capture the handshake", "sniff wireless traffic", "what SSIDs are around", "dump 802.11 packets", or any mention of airodump-ng directly — even if the user doesn't name it but the task is wireless network discovery or handshake capture.
---

# Airodump-ng

## What It Is

Airodump-ng is the 802.11 capture and discovery tool of the aircrack-ng suite. It sniffs raw wireless frames to enumerate access points (BSSID, ESSID, channel, encryption, signal) and their associated clients, and writes captures to disk — including the WPA/WPA2 4-way handshake needed for offline cracking with aircrack-ng.

**Check installed:** `airodump-ng --help | head -1` (or `which airodump-ng`)
**Requires root** and a wireless interface already in **monitor mode** (set with `airmon-ng start <iface>`, e.g. `wlan0mon`). It is passive capture — no injection — but needs raw frame access.

---

## How It Works

1. **Monitor interface** — listens on a monitor-mode interface (`wlan0mon`).
2. **Channel hopping** — by default cycles through channels, displaying every AP and client it hears. Lock to one channel (`-c`) to capture reliably.
3. **Live table** — top pane lists APs (BSSID, PWR, channel, encryption, ESSID); bottom pane lists stations (clients) and which AP they're associated with.
4. **Capture to disk** — with `-w <prefix>`, writes `prefix-01.cap` (packets), `prefix-01.csv`, and other formats; rotates the numeric suffix per run.
5. **Handshake** — when a client (re)associates, the 4-way handshake is captured; airodump-ng prints `WPA handshake: <BSSID>` in the top-right. Force one with `aireplay-ng -0` deauth.

**Default behavior** (`airodump-ng wlan0mon` with no filters): hops all channels and shows every visible network — good for discovery, but you must lock to the target's channel and BSSID to actually capture its handshake.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `airodump-ng [options] <monitor-interface>`
- **Privileges:** root + a monitor-mode interface (prepare with airmon-ng).
- **It runs until killed.** airodump-ng is a live, continuous display — it does not exit on its own. Run it backgrounded / with a hard timeout and terminate it (Ctrl-C / SIGINT) when the handshake is captured.
- **Channel + BSSID lock for capture:** to grab a specific handshake, pin `-c <channel> --bssid <bssid> -w <prefix>`; channel-hopping mode rarely catches a handshake.
- **Parse the CSV, not the screen:** the `-w` run also writes `prefix-01.csv` (and `prefix-01.kismet.csv`) — parse those for BSSIDs/ESSIDs/clients instead of scraping the live TUI.
- **Confirm handshake:** look for the `WPA handshake:` banner, or verify the saved `.cap` afterward (`aircrack-ng prefix-01.cap` reports "1 handshake").
- **Timeouts:** discovery sweep 30–120s; handshake capture depends on a client (re)connecting — pair with `aireplay-ng -0` to trigger it quickly.
- **Exit codes:** terminates on signal; setup errors (no monitor mode, bad interface) exit non-zero immediately.
- **Nothing-found vs failure:** empty AP list = nothing in range / wrong band, not a crash. No handshake captured = no client reconnected — run deauth.
- **Cleanup:** kill the process; the `.cap`/`.csv` files remain (that's the goal). Stop monitor mode with `airmon-ng stop` afterward.
- **Chain output to:** aireplay-ng (deauth on the same channel to force the handshake) → aircrack-ng (crack the `.cap`); PMKID captures feed hashcat mode 22000.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Discover all nearby APs and clients | `airodump-ng wlan0mon` |
| Capture a specific AP's handshake | `airodump-ng -c <ch> --bssid <bssid> -w cap wlan0mon` |
| Scan only 5 GHz | `airodump-ng --band a wlan0mon` |
| Scan 2.4 + 5 GHz | `airodump-ng --band abg wlan0mon` |
| Show WPS info | `airodump-ng --wps wlan0mon` |
| Show client manufacturer | `airodump-ng --manufacturer wlan0mon` |
| Save only IVs (WEP) | `airodump-ng --ivs -w cap wlan0mon` |
| Replay/parse an existing capture | `airodump-ng -r capture.cap` |
| Write specific output formats | `airodump-ng --output-format pcap,csv -w cap wlan0mon` |

---

## Core Options

| Flag | Description |
|------|-------------|
| `-c <channel(s)>` | Lock to a channel (or comma list). **Required to reliably capture a handshake.** |
| `--bssid <mac>` | Filter to a single AP by BSSID |
| `-w <prefix>` | Write capture files (`<prefix>-01.cap`, `<prefix>-01.csv`, …) |
| `--band <a\|b\|g\|abg>` | Frequency band(s) to scan (`a` = 5 GHz, `bg` = 2.4 GHz) |
| `-r <file>` | Read/replay packets from an existing capture file |
| `--ivs` | Save only captured IVs (smaller files; WEP workflows) |
| `--write-interval <secs>` | How often to flush the CSV/output files |
| `--output-format <list>` | Output formats: `pcap,ivs,csv,gps,kismet,netxml` |

---

## Display / Enrichment Options

| Flag | Description |
|------|-------------|
| `--wps` | Show WPS configuration state per AP |
| `--manufacturer` | Resolve and show client/AP manufacturer from OUI |
| `--uptime` | Show AP uptime (from beacon timestamps) |
| `--beacons` | Record all beacons (not just one per AP) |
| `--showack` | Display ACK/CTS/RTS statistics |
| `-a` | Hide stations not associated to an AP |
| `--ignore-negative-one` | Suppress the "fixed channel -1" driver warning |

> The BSSID filter is `--bssid`. Filtering by client MAC is not a standard top-level flag — confirm options on the installed build with `airodump-ng --help`.

---

## Output Files (from `-w prefix`)

| File | Contents |
|------|----------|
| `prefix-01.cap` | Raw 802.11 packets incl. the handshake — feed to **aircrack-ng** |
| `prefix-01.csv` | Comma-separated AP + client table — easiest for parsing |
| `prefix-01.kismet.csv` | Kismet-style CSV |
| `prefix-01.kismet.netxml` | Kismet netXML |
| `prefix-01.ivs` | IVs only (when `--ivs` used) |

The numeric suffix (`-01`, `-02`, …) auto-increments so repeated runs don't overwrite.

---

## Common Commands

```bash
# Discovery — list every AP and client in range (channel hopping)
airodump-ng wlan0mon

# Discovery limited to 5 GHz
airodump-ng --band a wlan0mon

# Targeted capture — lock channel + BSSID, write files (the capture step)
airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w corp_capture wlan0mon

# Same, then in another terminal force the handshake:
#   aireplay-ng -0 10 -a AA:BB:CC:DD:EE:FF wlan0mon
# Watch the top-right for: WPA handshake: AA:BB:CC:DD:EE:FF

# Show WPS state (for WPS-pin attacks / triage)
airodump-ng --wps wlan0mon

# Identify client vendors while scanning
airodump-ng --manufacturer wlan0mon

# WEP: collect IVs only
airodump-ng -c 1 --bssid AA:BB:CC:DD:EE:FF --ivs -w wep_caps wlan0mon

# Re-parse an existing capture without the radio
airodump-ng -r old_capture-01.cap

# Verify a handshake was actually captured
aircrack-ng corp_capture-01.cap         # reports "1 handshake" if good
```

---

## Caveats

- **Authorization is mandatory.** Capturing 802.11 traffic and handshakes from networks you don't own/aren't authorized to test is illegal in most jurisdictions.
- **Monitor mode first.** The interface must already be in monitor mode (`airmon-ng start wlan0`) or airodump-ng errors out.
- **It never exits on its own** — it's a live display. Background it with a timeout and SIGINT it once the handshake is captured.
- **Lock the channel to capture.** Channel-hopping discovery rarely catches a specific handshake; pin `-c` and `--bssid` for the target.
- **Handshake needs a (re)connection.** Wait for a natural reconnect or force one with `aireplay-ng -0` deauth on the same channel.
- **Parse the CSV**, not the TUI, for reliable scripted results.
- **Band/driver limits.** 5 GHz capture needs an adapter+driver that supports it; the `fixed channel -1` warning indicates a driver/NetworkManager conflict (run `airmon-ng check kill`).
- Confirm exact flags on the installed version with `airodump-ng --help`.
