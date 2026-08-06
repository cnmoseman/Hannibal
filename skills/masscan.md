---
name: masscan
description: Use this skill whenever a task involves ultra-fast port scanning, internet-scale or large-range port sweeps, rapidly finding open ports across big CIDR blocks, asynchronous/stateless TCP SYN scanning, quickly discovering which hosts have a given port open before deep-scanning, or any use of masscan. Trigger on phrases like "scan a huge range fast", "find all hosts with port X open", "sweep this /16 for open ports", "fast port discovery", "internet-scale scan", "mass scan the subnet", "quick open-port sweep then nmap", or any mention of masscan directly — even if the user doesn't name masscan explicitly but the task is high-speed, large-scope port discovery.
---

# Masscan

## What It Is

Masscan is an asynchronous, stateless TCP port scanner that can probe enormous IP ranges at very high packet rates (millions of packets/sec on capable hardware). It uses an nmap-like flag style but its own custom TCP/IP stack, trading nmap's depth for raw speed — ideal for finding which hosts in a large range have specific ports open, then handing those to nmap for detail.

**Check installed:** `masscan --version`
**Requires root** (raw sockets / `CAP_NET_RAW`) to transmit its own packets. Without root it cannot run its stateless stack.

---

## How It Works

1. **Target + port set** — you give it IP ranges/CIDRs and a port list; masscan expands these into a randomized address/port space.
2. **Stateless transmit** — it fires SYN packets as fast as `--rate` allows, **without** tracking per-connection state, encoding identity in the packet so replies can be matched.
3. **Asynchronous receive** — a separate receive path listens for SYN-ACKs (open) and RSTs (closed) and records results as they arrive.
4. **Optional banner grab** — with `--banners` it completes the handshake on open ports to pull a basic banner.
5. **Output** — results stream to the chosen format; the scan can be paused (Ctrl-C writes `paused.conf`) and resumed.

**Default behavior:** masscan scans nothing until you specify ports (`-p`/`--top-ports`); the default `--rate` is a very conservative 100 pkts/sec, so you almost always raise it. It randomizes target order to spread load across the range rather than hammering one subnet.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `masscan <targets> -p<ports> --rate=<n> -oX <file>` (prefix with `sudo` for root).
- **Privileges:** root/sudo always (raw packets). It will refuse to run otherwise.
- **Rate is the safety dial:** `--rate` controls packets/sec. Keep it **low (≤1000)** on lab/internal networks to avoid saturating links or knocking over fragile devices; high rates are for authorized internet-scale work only.
- **Always bound output:** write `-oX`/`-oL`/`-oJ` so the agent can parse results rather than scraping stdout.
- **Timeouts:** runtime is governed by range size ÷ rate plus the `--wait` tail (default ~10s of post-scan listening). A /24 on a few common ports at `--rate=1000` is seconds; a /16 across many ports can be minutes. Set an outer timeout regardless.
- **Exit codes:** `0` on a completed scan (even if zero open ports). Non-zero on errors (no root, bad interface, malformed range/port spec).
- **Nothing-found vs failure:** zero open-port records with a clean exit = nothing open in scope, not a failure. A stateless scan also yields **false negatives** under packet loss / aggressive rates — re-run lower-rate or confirm with nmap before concluding a port is closed.
- **Cleanup:** no target-side state. Locally it may drop `paused.conf` if interrupted — remove or use it to `--resume`. On some setups you must allow its packets through the host firewall (`--banners` needs the kernel not to RST first; masscan documents an iptables rule for this).
- **Chain output to:** **nmap** (the canonical follow-up — `-sV -sC` service/version detection on the open ports masscan found), httpx (find live web among open 80/443/8080), and nuclei (vuln-scan the live hosts). XML output is nmap-tool-compatible.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Fast sweep of a subnet for common ports | `masscan 192.168.1.0/24 -p22,80,443 --rate=1000 -oL out.txt` |
| Top N common ports across a big range | `masscan 10.0.0.0/16 --top-ports 100 --rate=5000` |
| Every TCP port on one host | `masscan 192.168.1.10 -p0-65535 --rate=1000 -oX full.xml` |
| Targets from a file | `masscan -iL targets.txt -p80,443 --rate=1000` |
| Exclude sensitive hosts | add `--excludefile no_scan.txt` |
| Grab basic banners on open ports | add `--banners` |
| nmap-compatible output for chaining | `-oX out.xml` |
| Pause + resume a long scan | Ctrl-C (writes `paused.conf`) → `masscan --resume paused.conf` |
| Pick the egress interface/source | `-e <iface>` / `--source-ip <ip>` |
| Stay polite on a lab network | keep `--rate` ≤ 1000 |

---

## Target & Port Specification

| Syntax | Meaning |
|--------|---------|
| `192.168.1.10` | Single host |
| `192.168.1.0/24` | CIDR block |
| `10.0.0.0/8` | Large range (internet-scale) |
| `--range 10.0.0.1-10.0.0.50` | Explicit range (`--ranges` for a list) |
| `-iL targets.txt` | Read targets from a file |
| `--exclude 10.0.0.5` | Exclude a host/range |
| `--excludefile skip.txt` | Exclude ranges listed in a file |
| `-p22,80,443` | Port list |
| `-p0-65535` | All TCP ports |
| `-p U:53,T:80` | UDP and TCP ports (UDP support is limited) |
| `--top-ports <n>` | The N most common ports |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-p <ports>` / `--ports` | Ports or ranges to scan. |
| `--top-ports <n>` | Scan the N most common ports. |
| `--rate <n>` | Transmit rate in packets/sec (default 100). **The main throttle.** |
| `--banners` | Complete handshakes on open ports to grab service banners. |
| `--open` / `--open-only` | Report only open ports. |
| `-e <iface>` / `--interface` | Egress network interface. |
| `--source-ip <ip>` | Spoof/select the source IP. |
| `--source-port <n>` | Set the source port. |
| `--router-mac <mac>` | Set the gateway MAC (needed in some setups). |
| `--wait <sec>` | Seconds to keep listening after sending (default ~10; `--wait 0` to exit fast). |
| `--retries <n>` | Retransmissions per probe. |
| `--seed <n>` | Randomization seed (reproducible ordering). |
| `--shard x/y` | Split a scan across multiple machines. |
| `--resume <file>` | Resume from `paused.conf`. |
| `-c <file>` / `--conf` | Read settings from a config file (`--echo` writes one). |
| `--ping` | ICMP echo (host discovery) alongside the port scan. |

> Confirm any uncertain flag with `masscan --help` or `man masscan`.

---

## Output Formats

| Flag | Format | Use |
|------|--------|-----|
| `-oL <file>` | List | `open tcp <port> <ip> <timestamp>` — easy to awk |
| `-oX <file>` | XML | **nmap-compatible — preferred for chaining** |
| `-oJ <file>` | JSON | Structured agent parsing |
| `-oG <file>` | Grepable | grep/awk pipelines |
| `-oB <file>` | Binary | Compact; convert later with `--readscan` |
| `--echo` | Config | Dump current settings as a reusable config file |

Convert a binary scan to readable form: `masscan --readscan scan.bin -oX scan.xml`.

---

## Common Commands

```bash
# Polite subnet sweep for common ports, list output
sudo masscan 192.168.1.0/24 -p22,80,443,8080 --rate=1000 -oL masscan_results.txt

# Top 100 ports across a /16, moderate rate
sudo masscan 10.0.0.0/16 --top-ports 100 --rate=5000 -oX top100.xml

# Every TCP port on a single host (full coverage), nmap-compatible output
sudo masscan 192.168.1.10 -p0-65535 --rate=1000 -oX masscan_full.xml

# Targets from a file, excluding sensitive hosts
sudo masscan -iL targets.txt -p80,443 --excludefile no_scan.txt --rate=1000 -oL web.txt

# Grab banners on open web/SSH ports
sudo masscan 192.168.1.0/24 -p22,80,443 --banners --rate=500 -oJ banners.json

# Pause (Ctrl-C) then resume later
sudo masscan 10.0.0.0/16 -p443 --rate=2000 -oL big.txt      # Ctrl-C writes paused.conf
sudo masscan --resume paused.conf

# Two-stage workflow: masscan finds open ports, nmap details them
sudo masscan 192.168.1.0/24 -p1-65535 --rate=1000 -oL ms.txt
ports=$(awk '/open/{print $3}' ms.txt | sort -un | paste -sd, -)
nmap -sV -sC -p "$ports" 192.168.1.0/24 -oA deep
```

---

## Caveats

- **Authorization is mandatory.** High-rate scanning of ranges you don't own is illegal and disruptive. Only scan in-scope targets; ATT&CK T1595.001 / T1046.
- **Rate kills networks.** A high `--rate` can saturate links, exhaust state tables on firewalls/NAT, and crash fragile IoT/OT devices. Keep `--rate ≤ 1000` on internal/lab nets; raise only with explicit authorization and capable infrastructure.
- **Stateless ⇒ false negatives/positives.** Under packet loss or aggressive rates masscan misses open ports or mis-reports them. It tells you a port *looks* open — confirm and fingerprint with nmap before drawing conclusions.
- **No real service detection.** `--banners` is shallow; masscan does not do nmap-grade version/OS detection. Always chain to `nmap -sV`.
- **Root + correct routing required.** It needs raw sockets and, in some environments, the right `-e`/`--router-mac`/`--source-ip` to actually emit packets — verify a test scan returns results.
- **UDP support is limited** compared to TCP — for UDP services prefer nmap `-sU`.
- **It's loud.** Even at low rates the scan pattern is obvious in IDS/flow logs — masscan is for speed, not stealth.
