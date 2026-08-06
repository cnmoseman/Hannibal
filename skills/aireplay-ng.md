---
name: aireplay-ng
description: Use this skill whenever a task involves Wi-Fi packet injection, deauthenticating wireless clients, forcing a WPA/WPA2 handshake to be captured, kicking devices off an access point, generating IVs to speed up WEP cracking, fake authentication, ARP replay, chopchop or fragmentation attacks, testing whether an adapter can inject, or any use of aireplay-ng. Trigger on phrases like "deauth the client", "kick everyone off the AP", "force a handshake", "inject deauth frames", "test packet injection", "speed up WEP cracking", "ARP replay attack", or any mention of aireplay-ng directly — even if the user doesn't name it but the task is active wireless frame injection.
---

# Aireplay-ng

## What It Is

Aireplay-ng is the packet-injection tool of the aircrack-ng suite. It generates and injects 802.11 frames to deauthenticate clients (forcing a WPA handshake), fake-authenticate with an AP, and replay/forge traffic to accelerate WEP key recovery. It is the "active" counterpart to airodump-ng's passive capture.

**Check installed:** `aireplay-ng --help | head -1` (or `which aireplay-ng`)
**Requires root** and a wireless interface in **monitor mode** with an **injection-capable** adapter. Put the card in monitor mode first with `airmon-ng start <iface>` (creates e.g. `wlan0mon`). Verify injection works with `aireplay-ng -9`.

---

## How It Works

1. **Monitor-mode interface** — operates on a monitor interface (`wlan0mon`) on the AP's channel; airodump-ng should be locked to the same channel.
2. **Attack mode** — a numeric/named mode selects behavior (deauth, fakeauth, ARP replay, chopchop, fragmentation, injection test).
3. **Frame crafting** — builds raw 802.11 frames addressed using `-a` (AP), `-c` (client/destination), `-h` (your source MAC).
4. **Injection** — transmits at a controlled rate (`-x`); the NIC must support injection on the current channel.
5. **Effect** — deauth disconnects clients so they reconnect (handshake capture); ARP replay floods IVs for WEP; fakeauth associates a fake client.

**Default behavior:** none — you must specify an attack mode. The most common is `-0` (deauthentication) to force a WPA/WPA2 handshake that airodump-ng then captures.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `aireplay-ng <attack-mode> [options] <interface>`
- **Privileges:** root + monitor mode + injection-capable adapter. Without monitor mode it errors immediately.
- **Pre-flight:** confirm injection with `aireplay-ng -9 <iface>` before relying on an attack; many built-in/virtualized NICs cannot inject.
- **Channel match:** the card must be on the target AP's channel (`airodump-ng -c <ch>` locks it). Injecting off-channel silently fails.
- **Timeouts:** deauth with a fixed count (`-0 10`) returns in seconds; `-0 0` runs **forever** — always bound it or run with a hard timeout. Fakeauth/ARP replay can run for minutes.
- **Exit codes:** non-zero on setup errors (no monitor mode, bad MAC). A "successful" injection can still produce no handshake — verify the result downstream, not from aireplay-ng's exit code.
- **Nothing-found vs failure:** "Got a deauth/disassoc... 0 packets" or no `ACK`s usually means wrong channel, out of range, or no clients connected. Handshake capture is confirmed in **airodump-ng** (`WPA handshake:` banner), not here.
- **Cleanup:** none persistent. Stop monitor mode afterward with `airmon-ng stop <iface>`. Deauth is disruptive — minimize frames/scope.
- **Chain output to:** airodump-ng (must be capturing on the same channel to grab the forced handshake) → aircrack-ng (crack the captured `.cap`).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Force a WPA handshake (deauth all clients) | `aireplay-ng -0 10 -a <bssid> <iface>` |
| Deauth one specific client | `aireplay-ng -0 10 -a <bssid> -c <client> <iface>` |
| Continuous deauth (DoS) | `aireplay-ng -0 0 -a <bssid> <iface>` (bound it!) |
| Test whether the adapter can inject | `aireplay-ng -9 <iface>` |
| Fake-authenticate (WEP prerequisite) | `aireplay-ng -1 0 -a <bssid> -h <yourmac> <iface>` |
| Generate IVs for WEP cracking | `aireplay-ng -3 -b <bssid> -h <yourmac> <iface>` |
| KoreK chopchop (WEP keystream) | `aireplay-ng -4 -b <bssid> -h <yourmac> <iface>` |
| Fragmentation attack (WEP keystream) | `aireplay-ng -5 -b <bssid> -h <yourmac> <iface>` |
| Throttle injection rate | add `-x <pps>` |

---

## Attack Modes

| Mode | Long form | Purpose |
|------|-----------|---------|
| `-0 <count>` | `--deauth` | Deauthenticate clients. `count`=0 runs continuously. Primary way to force a WPA/WPA2 handshake. |
| `-1 <delay>` | `--fakeauth` | Associate a fake client with the AP (WEP prerequisite; `delay` in seconds, 0 = once) |
| `-2` | `--interactive` | Interactively select and replay a specific captured frame |
| `-3` | `--arpreplay` | Capture and replay ARP requests to flood IVs (fastest WEP IV generation) |
| `-4` | `--chopchop` | KoreK chopchop — decrypt a WEP packet byte-by-byte to recover keystream |
| `-5` | `--fragment` | Fragmentation attack — obtain a PRGA keystream for WEP packet forging |
| `-6` | `--caffe-latte` | Caffe-Latte — attack a WEP client with no AP present |
| `-7` | `--cfrag` | Client-oriented fragmentation attack |
| `-9` | `--test` | Injection and quality test — confirm the adapter can inject |

---

## Addressing & Filter Options

| Flag | Description |
|------|-------------|
| `-a <bssid>` | Access Point MAC address (the target AP) |
| `-c <mac>` | Destination MAC — the specific client to deauth (omit = broadcast to all clients) |
| `-h <mac>` | Source MAC — your injecting interface's MAC (required for fakeauth/replay) |
| `-b <bssid>` | AP MAC used as a filter (replay/chopchop/fragment modes) |
| `-e <essid>` | Target network name |
| `-x <pps>` | Injection rate in packets per second (throttle to avoid flooding) |
| `-D` | Disable AP-detection (skip the "waiting for beacon" check) |
| `-F` | Automatically choose the first suitable packet (non-interactive replay) |

> For **deauth** (`-0`): `-a` is the AP, `-c` is the client to kick. Omit `-c` to broadcast a deauth to every associated client (more disruptive, more likely to grab a handshake fast).

---

## Common Commands

```bash
# Pre-flight: can this adapter actually inject?
aireplay-ng -9 wlan0mon

# Force a WPA/WPA2 handshake — broadcast deauth, 10 frames
aireplay-ng -0 10 -a AA:BB:CC:DD:EE:FF wlan0mon

# Targeted deauth of a single connected client (cleaner, less noisy)
aireplay-ng -0 5 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 wlan0mon

# Continuous deauth (denial of service) — BOUND THIS or it never stops
timeout 30 aireplay-ng -0 0 -a AA:BB:CC:DD:EE:FF wlan0mon

# WEP: fake-authenticate to the AP first
aireplay-ng -1 0 -a AA:BB:CC:DD:EE:FF -h 00:11:22:33:44:55 wlan0mon

# WEP: ARP-request replay to generate IVs fast (run while airodump-ng captures)
aireplay-ng -3 -b AA:BB:CC:DD:EE:FF -h 00:11:22:33:44:55 wlan0mon

# WEP: chopchop / fragmentation to recover keystream
aireplay-ng -4 -b AA:BB:CC:DD:EE:FF -h 00:11:22:33:44:55 wlan0mon
aireplay-ng -5 -b AA:BB:CC:DD:EE:FF -h 00:11:22:33:44:55 wlan0mon

# Typical WPA workflow (three terminals):
#  1) airmon-ng start wlan0
#  2) airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w cap wlan0mon   # capturing
#  3) aireplay-ng -0 10 -a AA:BB:CC:DD:EE:FF wlan0mon              # force handshake
#  then: aircrack-ng -w rockyou.txt -b AA:BB:CC:DD:EE:FF cap-01.cap
```

---

## Caveats

- **Authorization is mandatory.** Deauthentication and injection are active, disruptive attacks against a live network. Only run against networks you own or are explicitly authorized to test — unauthorized deauth/DoS is illegal.
- **Deauth disconnects real users.** A broadcast `-0` kicks every client off the AP. Prefer a targeted `-c <client>` and the minimum frame count needed to grab a handshake.
- **`-0 0` never stops** — it's a continuous DoS. Always pin a count or wrap in `timeout`.
- **Injection-capable adapter required.** Confirm with `-9` first; many laptop/virtual NICs can monitor but not inject. Known-good chipsets (Atheros, Ralink, some Realtek) and adapters like the Alfa AWUS036 series work.
- **Channel must match the AP.** Lock the monitor interface to the AP's channel (via airodump-ng `-c`) or frames go nowhere.
- **Handshake confirmation lives in airodump-ng**, not aireplay-ng — watch for the `WPA handshake:` banner in the airodump session.
- **802.11w / Protected Management Frames** defeat classic deauth — modern WPA3/PMF networks ignore `-0`.
- Confirm exact mode flags on the installed version with `aireplay-ng --help`.
