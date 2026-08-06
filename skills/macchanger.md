---
name: macchanger
description: Use this skill whenever a task involves changing or spoofing a network interface's MAC address, randomizing the hardware address, evading MAC-based access control / captive portals / network monitoring, anonymizing an adapter before connecting, impersonating a vendor's MAC, restoring the original MAC, or any use of macchanger. Trigger on phrases like "change my MAC address", "spoof the MAC", "randomize hardware address", "bypass MAC filtering", "set a new MAC on wlan0/eth0", "hide my real MAC", "reset MAC to factory", or any mention of macchanger directly — even if the user doesn't name macchanger explicitly but the task is MAC address spoofing or hardware-address anonymization.
---

# Macchanger

## What It Is

Macchanger (GNU MAC Changer) views and changes the MAC (hardware) address of a network interface. It can set a fully random address, a random address keeping a real vendor prefix, a specific address, or restore the permanent factory MAC. It is used to evade MAC-based filtering, anonymize an adapter, or impersonate a known device.

**Check installed:** `macchanger --version`
**Requires root** to change a MAC. Reading the current MAC (`-s`) works unprivileged, but setting one needs root/`CAP_NET_ADMIN`. The interface must normally be **down** when the address is changed.

---

## How It Works

1. **Read current/permanent MAC** — macchanger queries the interface for its active and burned-in (permanent) addresses.
2. **Interface must be down** — the kernel rejects a MAC change on an up interface, so you bring it down first (`ip link set <iface> down`).
3. **Apply new MAC** — macchanger writes the chosen address (random, vendor-random, specific, or original) to the interface.
4. **Bring interface up** — you re-enable it (`ip link set <iface> up`); it now uses the new address.

**Default behavior** (`macchanger <iface>` with no action flag): macchanger does not silently randomize — you must specify what to set (`-r`, `-A`, `-m`, `-p`, etc.). Running it without an action prints usage. The change is **not persistent**: a reboot or driver reload restores the permanent MAC.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — bring the interface down, run `macchanger <action> <iface>`, bring it back up. Always sequence the three steps; a bare `macchanger -r <iface>` on an up interface fails.
- **Privileges:** root required to set a MAC. `-s` (show) works without root.
- **Order of operations matters:** `ip link set <iface> down` → `macchanger … <iface>` → `ip link set <iface> up`. On Wi-Fi, a connected adapter may need the supplicant/connection stopped first.
- **Timeouts:** instantaneous — runs in well under a second. No long-running behavior.
- **Exit codes:** `0` on a successful change/show; non-zero if the interface doesn't exist, is up (busy), or the user lacks privilege. macchanger prints the old → new MAC on success — verify the "New MAC" line, not just the exit code.
- **Nothing-found vs failure:** there is no "nothing found." Either the MAC changed (confirm with `-s` afterward) or it errored. Some drivers/virtual NICs silently refuse software MAC changes — always re-read with `macchanger -s <iface>` to confirm it stuck.
- **Cleanup:** the spoofed MAC persists only until reboot/driver reload. To restore deliberately, run `macchanger -p <iface>` (permanent) while the interface is down. Record the original MAC before changing if you must revert exactly.
- **Chain with:** kismet/airodump-ng (anonymize before wireless capture/association), nmap/masscan (scan from a spoofed identity), and any captive-portal / NAC-bypass workflow where a previously-allowed MAC must be impersonated.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Show current + permanent MAC | `macchanger -s <iface>` |
| Fully random MAC | `macchanger -r <iface>` |
| Random MAC, keep real vendor (OUI) | `macchanger -a <iface>` |
| Random MAC with a random *known* vendor OUI | `macchanger -A <iface>` |
| Set a specific MAC | `macchanger -m XX:XX:XX:XX:XX:XX <iface>` |
| Keep vendor bytes, randomize the rest only | `macchanger -e <iface>` |
| Restore permanent/factory MAC | `macchanger -p <iface>` |
| List known vendor OUIs | `macchanger -l` |
| Filter vendor list (e.g. Cisco) | `macchanger -l | grep -i cisco` |

---

## Options Reference

| Flag | Long form | Description |
|------|-----------|-------------|
| `-s` | `--show` | Print the current and permanent MAC (no change; no root needed). |
| `-r` | `--random` | Set a fully random MAC (random vendor + device bytes). |
| `-a` | `--another` | Random MAC keeping the **same kind** of vendor (valid OUI, same type). |
| `-A` |  | Random MAC using any random **known** vendor OUI. |
| `-e` | `--ending` | Keep the vendor bytes (OUI); randomize only the device portion. |
| `-m <mac>` | `--mac=<mac>` | Set an explicit MAC address (`XX:XX:XX:XX:XX:XX`). |
| `-p` | `--permanent` | Reset to the original, permanent hardware MAC. |
| `-l` | `--list` | List known vendor OUIs (optionally `-l | grep <vendor>`). |
| `-b` | `--bia` | "Burned-in-address" — make the random MAC look like a real burned-in one. |
| `-s` is read-only | — | Safe to run anytime to verify state. |

> An interface must be **down** for `-r/-a/-A/-e/-m/-p` to take effect. Confirm exact flag behavior with `macchanger --help`.

---

## MAC Address Anatomy

| Part | Bytes | Meaning |
|------|-------|---------|
| OUI (vendor prefix) | first 3 (`XX:XX:XX`) | Identifies the hardware manufacturer |
| NIC / device portion | last 3 | Unique per device within a vendor |
| Locally-administered bit | 2nd-least-significant bit of 1st byte | Set on most random MACs (marks "not globally unique") |
| Multicast bit | least-significant bit of 1st byte | Must be **0** for a valid unicast interface MAC |

Keeping a legitimate vendor OUI (`-a`/`-e`) is stealthier than a fully random MAC (`-r`), which can produce a vendor prefix no real device uses and stand out to NAC.

---

## Common Commands

```bash
# Inspect current and factory MAC (no root needed)
macchanger -s eth0

# Full sequence: down -> change -> up (random MAC)
sudo ip link set eth0 down
sudo macchanger -r eth0
sudo ip link set eth0 up

# Random MAC but keep a realistic vendor OUI (stealthier)
sudo ip link set wlan0 down
sudo macchanger -a wlan0
sudo ip link set wlan0 up

# Impersonate a specific allowed device (e.g. a known-good MAC)
sudo ip link set eth0 down
sudo macchanger -m AA:BB:CC:DD:EE:FF eth0
sudo ip link set eth0 up

# Restore the original factory MAC
sudo ip link set eth0 down
sudo macchanger -p eth0
sudo ip link set eth0 up

# Find a vendor's OUI to spoof a specific manufacturer
macchanger -l | grep -i "cisco"

# Verify the change actually stuck
macchanger -s eth0
```

---

## Caveats

- **Authorization is mandatory.** Spoofing a MAC to bypass access control or impersonate another device on a network you don't own may be illegal and is almost always out of scope unless explicitly permitted. MAC spoofing maps to ATT&CK T1036 (Masquerading).
- **Not persistent.** The change is lost on reboot, driver reload, or (on Wi-Fi) reconnection by some managers (NetworkManager can re-randomize or reset). Re-apply as needed or configure persistence separately.
- **Interface must be down** to change the MAC, which drops any active connection — expect a brief outage and (on Wi-Fi) a reconnect.
- **Some drivers/virtual NICs ignore software MAC changes.** Always re-read with `macchanger -s` to confirm; a `0` exit doesn't guarantee the NIC honored it.
- **Keep the unicast bit clear / use a valid OUI.** A malformed or multicast MAC may not pass traffic; fully random MACs (`-r`) can stand out to NAC versus vendor-preserving modes.
- **Won't defeat deeper fingerprinting.** MAC spoofing alone doesn't hide DHCP fingerprints, hostnames, or 802.1X identities — combine with other anonymization if those matter.
