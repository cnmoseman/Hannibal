---
name: airmon-ng
description: Use this skill whenever a task involves putting a wireless adapter into monitor mode, enabling or disabling monitor mode, preparing a Wi-Fi card for packet capture or injection, listing wireless interfaces and their chipsets/drivers, killing processes (NetworkManager/wpa_supplicant) that interfere with monitor mode, or any use of airmon-ng. Trigger on phrases like "enable monitor mode", "put the card in monitor mode", "set up wlan0 for capture", "kill interfering processes", "create wlan0mon", "switch back to managed mode", or any mention of airmon-ng directly — even if the user doesn't name it but the task is preparing a wireless interface for the aircrack-ng suite.
---

# Airmon-ng

## What It Is

Airmon-ng is the interface-management helper of the aircrack-ng suite. It enables/disables **monitor mode** on a wireless adapter — the prerequisite state for capturing 802.11 frames with airodump-ng and injecting with aireplay-ng. It also lists wireless interfaces with their drivers/chipsets and kills processes that fight monitor mode.

**Check installed:** `airmon-ng --help` (or `which airmon-ng`); run plain `airmon-ng` to list interfaces.
**Requires root.** Switching interface mode and killing network daemons needs root/sudo. A wireless adapter whose chipset/driver supports monitor mode is required.

---

## How It Works

1. **Enumerate** — plain `airmon-ng` lists every wireless interface with its PHY, driver, and chipset.
2. **Clear interference** — `airmon-ng check` reports processes (NetworkManager, wpa_supplicant, dhclient) that can knock the card out of monitor mode; `check kill` terminates them.
3. **Enable monitor mode** — `airmon-ng start <iface>` creates a monitor interface (typically `<iface>mon`, e.g. `wlan0mon`) on the same or a specified channel.
4. **Operate** — the monitor interface is then used by airodump-ng / aireplay-ng.
5. **Restore** — `airmon-ng stop <iface>mon` returns the card to managed mode.

**Default behavior:** plain `airmon-ng` (no subcommand) just lists interfaces — it changes nothing. Mode changes happen only with `start`/`stop`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `airmon-ng <start|stop|check> [interface] [channel]`. Plain `airmon-ng` to enumerate.
- **Privileges:** root/sudo required for every state-changing call.
- **Discover the interface name first** — run `airmon-ng` (or `iw dev`) to learn the real name (`wlan0`, `wlan1`); don't assume.
- **Note the resulting monitor name** — after `start wlan0` the new interface is usually `wlan0mon` (older versions kept `wlan0` in mon mode). Parse the command's output for the created name; pass that name to airodump-ng/aireplay-ng.
- **`check kill` disconnects Wi-Fi** — it kills NetworkManager/wpa_supplicant, so any current Wi-Fi connectivity drops. Expect to lose network on that host.
- **Timeouts:** all operations return in 1–5s. No long-running state.
- **Exit codes:** `0` on success. Failure usually means not root, unknown interface, or a chipset/driver without monitor support.
- **Nothing-found vs failure:** plain `airmon-ng` printing no interfaces = no wireless adapter detected (or driver missing), not a crash.
- **Cleanup:** always `airmon-ng stop <iface>mon` when done; optionally restart NetworkManager (`systemctl start NetworkManager`) to restore normal Wi-Fi after a `check kill`.
- **Chain output to:** airodump-ng (capture on the new monitor interface) → aireplay-ng (inject/deauth) → aircrack-ng (crack).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| List wireless interfaces / chipsets | `airmon-ng` |
| Show interfering processes | `airmon-ng check` |
| Kill interfering processes | `airmon-ng check kill` |
| Enable monitor mode | `airmon-ng start wlan0` |
| Enable monitor mode on a fixed channel | `airmon-ng start wlan0 6` |
| Disable monitor mode | `airmon-ng stop wlan0mon` |
| Verbose driver/chipset detail | `airmon-ng --verbose` |

---

## Subcommands

| Command | Description |
|---------|-------------|
| `airmon-ng` | List all wireless interfaces with PHY, driver, and chipset (no changes made) |
| `airmon-ng start <iface> [channel]` | Enable monitor mode; optionally lock to a channel. Creates `<iface>mon` |
| `airmon-ng stop <iface>` | Disable monitor mode and return the card to managed mode |
| `airmon-ng check` | List processes that may interfere with monitor mode/injection |
| `airmon-ng check kill` | Kill those interfering processes (NetworkManager, wpa_supplicant, etc.) |
| `airmon-ng --verbose` | Add detailed driver/chipset diagnostics to the listing |

---

## Common Commands

```bash
# 1) See what wireless interfaces exist (and their chipsets)
airmon-ng

# 2) Clear interference BEFORE starting monitor mode (drops your Wi-Fi)
airmon-ng check kill

# 3) Enable monitor mode on wlan0  -> creates wlan0mon
airmon-ng start wlan0

# Enable monitor mode and lock to channel 6 (matches your target AP)
airmon-ng start wlan0 6

# Confirm the new monitor interface exists
airmon-ng
iw dev                       # cross-check the interface name/mode

# When finished: return the card to managed mode
airmon-ng stop wlan0mon

# Restore normal networking after a check kill
systemctl start NetworkManager

# Typical lead-in to a WPA capture:
#   airmon-ng check kill
#   airmon-ng start wlan0
#   airodump-ng wlan0mon
```

---

## Caveats

- **Authorization is mandatory.** Monitor mode itself is passive, but it is the first step of wireless attacks — only target networks you own or are authorized to test.
- **Root required** for all `start`/`stop`/`check kill` operations.
- **`check kill` disconnects you.** It terminates NetworkManager/wpa_supplicant; that host loses Wi-Fi until you restart the service. Don't run it on a box whose only link is the Wi-Fi you're testing.
- **Chipset/driver support is the limiting factor.** Many built-in and virtualized NICs cannot enter monitor mode or inject. Known-good external adapters (e.g. Alfa AWUS036ACH/AWUS036NHA) are the reliable choice. Confirm injection separately with `aireplay-ng -9`.
- **Interface name varies.** Modern airmon-ng creates `wlan0mon`; some versions/drivers keep the original name in monitor mode. Always parse the actual created name from output before using it.
- **USB passthrough needed in VMs/WSL.** A virtualized environment must have the physical wireless adapter passed through to the guest; without raw device access monitor mode is impossible.
- Confirm exact syntax on the installed version with `airmon-ng --help`.
