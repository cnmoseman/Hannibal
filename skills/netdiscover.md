---
name: netdiscover
description: Use this skill whenever a task involves discovering live hosts on a local network, ARP-based host discovery, mapping devices on a LAN/subnet, finding what is alive on the local segment, passively sniffing for hosts, identifying IPs and MAC addresses (and vendors) on the wire, quick layer-2 reconnaissance, or any use of netdiscover. Trigger on phrases like "what hosts are on this network", "find live devices on the LAN", "ARP scan the subnet", "discover hosts on 192.168.x", "passively map the network", "list machines on the local segment", "who is on the WiFi", or any mention of netdiscover directly — even if the user doesn't name it but the task is local-network host discovery via ARP.
---

# Netdiscover

## What It Is

Netdiscover is an active/passive ARP reconnaissance tool that finds live hosts on a local network segment. It sends (or sniffs) ARP requests and builds a table of responding IPs, their MAC addresses, and the hardware vendor — ideal for quickly mapping an unknown LAN, including networks without DHCP.

**Check installed:** `netdiscover --help` (or `which netdiscover`)
**Requires root.** It uses raw sockets to send/sniff ARP frames; run with `sudo`. Without root it fails to open the interface.

---

## How It Works

1. **Select interface / range** — `-i` chooses the NIC; `-r` sets the CIDR to scan (or it auto-detects common private ranges if none is given).
2. **Active scan** — sends ARP "who-has" requests across the range and records every reply (active mode is the default when a range is given).
3. **Passive scan** — with `-p`, sends nothing; it only listens for ARP traffic already on the wire, revealing hosts as they talk (stealthy but slower and dependent on chatter).
4. **Build the host table** — for each responder it shows IP, MAC, reply count, total length, and the MAC vendor (OUI lookup).
5. **Display / output** — live updating table on screen, or non-interactive line output suitable for scripting.

**Default behavior:** run active against a range; it loops, repeatedly ARPing to catch hosts that were briefly offline, until stopped (Ctrl-C). Passive mode (`-p`) only listens. It works at Layer 2 — **only the local broadcast segment**, never remote subnets.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `netdiscover -r <CIDR> -i <iface>` (active) or `netdiscover -p -i <iface>` (passive). The interactive table loops forever — use `-P` for parsable one-shot output or bound the runtime and terminate.
- **Privileges:** root/sudo required (raw ARP sockets). Fails immediately without it.
- **Timeouts:** active scan of a /24 surfaces most hosts in seconds to ~1 min, but the default keeps looping — cap it (kill after a window) or use `-P`. Passive mode may need minutes-to-indefinite to see quiet hosts.
- **Exit codes:** generally `0` on normal termination; non-zero on a bad interface/range or permission failure. Because it loops, treat your own kill/timeout as the stop condition, not a clean exit.
- **Nothing-found vs failure:** an empty host table can be legitimate (isolated segment, host isolation/PVLAN, wrong interface) — not necessarily an error. Failure looks like: "Cannot open interface", no such device, or a permissions error on stderr.
- **Cleanup:** none on the target — ARP requests leave no installed state. Nothing to remove locally beyond any output you redirected.
- **Chain output to:** discovered IPs → nmap (`-sV`/`-sC` the live hosts), nmap `-sn` for cross-subnet discovery netdiscover can't reach, or targeted enumeration; MAC vendors help fingerprint device types (routers, printers, IoT, hypervisors).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Active ARP scan of a subnet | `netdiscover -r 192.168.1.0/24` |
| Active scan on a specific interface | `netdiscover -r 192.168.1.0/24 -i eth0` |
| Passive (stealth) discovery — send nothing | `netdiscover -p -i eth0` |
| Auto-detect the local range | `netdiscover -i eth0` (omit `-r`) |
| Scan several ranges from a file | `netdiscover -l ranges.txt` |
| Non-interactive / scriptable output | `netdiscover -r 192.168.1.0/24 -P` |
| Faster sweep (fewer repeats) | add `-c <count>` and/or `-s <ms>` to tune timing |
| Suppress the header | add `-N` |
| Limit to a known node | `netdiscover -r 192.168.1.0/24` then filter results |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-i <iface>` | Network interface to use (e.g. `eth0`, `wlan0`) |
| `-r <range>` | Active scan of a CIDR range (e.g. `192.168.1.0/24`) |
| `-l <file>` | Read a list of ranges/hosts to scan from a file |
| `-p` | Passive mode — sniff ARP only, send no packets |
| `-P` | Print results in a parsable (non-interactive) format and exit |
| `-N` | Do not print the header line |
| `-s <ms>` | Sleep time (ms) between each ARP request (throttle) |
| `-c <count>` | Number of times to send each ARP request |
| `-f` | Fast mode — only scan common host addresses (.1, .100, .254, etc.) |
| `-S` | Enable sleep-time suppression between requests (faster, noisier) |
| `-d` | Ignore config files for ranges/autoscan |
| `-m <file>` | Read a list of known MACs/hosts |

> Flag availability varies slightly by build (e.g. `-S`, `-f`). Confirm with `netdiscover --help` if a flag is rejected.

---

## Output Columns

| Column | Meaning |
|--------|---------|
| `IP` | Responding host's IPv4 address |
| `At MAC Address` | Host's hardware (MAC) address |
| `Count` | Number of ARP replies seen from this host |
| `Len` | Total bytes of ARP traffic from this host |
| `MAC Vendor / Hostname` | OUI-resolved manufacturer (hints at device type) |

---

## Common Commands

```bash
# Active ARP scan of a /24
sudo netdiscover -r 192.168.1.0/24

# Active scan, pinned to an interface
sudo netdiscover -r 192.168.1.0/24 -i eth0

# Passive mode — sniff ARP on eth0, send nothing (stealth)
sudo netdiscover -p -i eth0

# Auto-detect the local range (no -r)
sudo netdiscover -i eth0

# Scan a larger range
sudo netdiscover -r 10.0.0.0/16 -i eth0

# Fast mode — only common host addresses
sudo netdiscover -r 192.168.1.0/24 -f

# Scriptable, non-interactive output (parse / pipe)
sudo netdiscover -r 192.168.1.0/24 -P -N

# Throttle: 3 requests per host, 50ms apart (quieter)
sudo netdiscover -r 192.168.1.0/24 -c 3 -s 50

# Chain: discover live IPs, then deep-scan them with nmap
sudo netdiscover -r 192.168.1.0/24 -P -N | awk '{print $1}' | grep -E '([0-9]+\.){3}[0-9]+' | sort -u > live.txt
nmap -sV -iL live.txt -oA netdiscover_followup
```

---

## Caveats

- **Authorization is mandatory.** Only scan local networks you own or are authorized to test. Active mode broadcasts ARP requests that are visible to anyone monitoring the segment.
- **Local segment only.** ARP does not cross routers — netdiscover sees only hosts on the same Layer-2 broadcast domain as the chosen interface. For remote subnets use `nmap -sn`.
- **Active is noisy; passive is slow.** Active mode floods ARP and is easily logged by IDS/ARP-watch; passive mode is quiet but only finds hosts that happen to transmit, and can take a long time.
- **Loops by default.** It keeps re-scanning until killed — use `-P` for a one-shot result or impose an external timeout so the agent doesn't hang.
- **Requires root** for raw ARP sockets; it will not run unprivileged.
- **Misses silent hosts.** Devices that ignore ARP or are firewalled at L2 (host isolation/PVLAN) won't appear — absence is not proof of absence.
- **VPN/virtual interfaces** (tun/tap) often have no ARP/broadcast domain; netdiscover won't find peers there — pick a real LAN interface.
