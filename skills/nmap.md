---
name: nmap
description: Use this skill whenever a task involves network scanning, port discovery, host discovery, service/version detection, OS fingerprinting, firewall mapping, vulnerability scanning with NSE scripts, or any use of nmap. Trigger on phrases like "scan this host", "find open ports", "enumerate services", "check what's running on", "network recon", "ping sweep", or any mention of nmap directly — even if the user doesn't name nmap explicitly but the task is network reconnaissance or asset enumeration.
---

# Nmap

## What It Is

Nmap (Network Mapper) sends crafted packets to discover live hosts, open ports, running services and versions, OS types, and firewall behavior across any network. It is the standard tool for network reconnaissance and security auditing.

**Check installed:** `nmap --version`
**Requires root** for raw-packet scans (`-sS`, `-O`, decoys). Without root, nmap silently falls back to `-sT`.

---

## How It Works

1. **Host discovery** — probes to check if target is alive (ICMP, TCP SYN/ACK, ARP on LAN). Skip with `-Pn`.
2. **Port scanning** — sends packets; classifies each port as `open`, `closed`, `filtered`, `unfiltered`, `open|filtered`, or `closed|filtered`.
3. **Service detection** — if `-sV`, opens full connections and probes against ~6,500 known service signatures.
4. **OS detection** — if `-O`, sends up to 16 TCP/UDP/ICMP probes against ~2,600 OS fingerprints.
5. **NSE scripts** — Lua scripts run against matching hosts/ports for banners, vulns, auth checks, and more.
6. **Output** — results written in chosen format(s).

**Default behavior** (`nmap <target>` with no flags): scans the top 1,000 TCP ports. As root: SYN scan (`-sS`). Without root: connect scan (`-sT`).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `nmap [options] <target>`
- **Privileges:** root/sudo required for `-sS`, `-O`, and evasion flags. Without root, nmap silently degrades to `-sT`.
- **Default to `-n`** (no DNS resolution) on almost every scan. It's faster and skips the reverse-DNS lookups that would otherwise leak your target list to a resolver. Only drop `-n` when you specifically need hostnames in the output (target hostnames are still forward-resolved either way).
- **Always set** `--host-timeout` on wide or slow scans to prevent agent hang.
- **Timeouts:** single host fast scan ~10s; full port scan (`-p-`) ~2–10 min; UDP ~30+ min.
- **Exit codes:** `0` = success (even if no hosts up); `1` = error.
- **Nothing found vs failure:** check XML for `<host state="up">` (host responded) and `<state state="open">` (port open). `filtered` = firewall dropping — not a scan failure.
- **Cleanup:** nmap leaves no state. No cleanup needed.
- **Chain output to:** Metasploit, Nikto, Hydra, Nuclei, or manual exploitation.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Who is alive on a subnet | `-sn <CIDR>` |
| Open ports, fast | `-sS -T4 <target>` (root) or `-sT -T4` (no root) |
| Open ports, all 65535 | `-sS -p- -T4 <target>` |
| Service and version info | add `-sV` |
| OS detection | add `-O` (root required) |
| Default vuln/info scripts | add `-sC` |
| Specific CVE check | `--script <script-name>` |
| Map firewall rules | `-sA <target>` |
| UDP services | `-sU --top-ports 200 <target>` |
| Host not responding to ping | add `-Pn` |
| Need parseable output | add `-oX out.xml` or `-oA basename` |
| Faster scan | `-T4 --min-rate 1000` |
| Stealth / low noise | `-T2 -f -D RND:5 --source-port 53` |

---

## Scan Techniques

| Flag | Name | Notes |
|------|------|-------|
| `-sS` | TCP SYN | Root required. Default when root. Fast, hard to log. |
| `-sT` | TCP Connect | No root. Full handshake. More detectable. |
| `-sU` | UDP | DNS, SNMP, DHCP, NTP. Slow — always use `--top-ports`. |
| `-sA` | TCP ACK | Maps firewall rules only. Does NOT find open ports. |
| `-sN/-sF/-sX` | NULL/FIN/Xmas | Stealth on Linux/Unix. Fails on Windows/Cisco. |
| `-sI <zombie>` | Idle/Zombie | Completely hides your IP. Needs idle zombie host. |
| `-sW` | TCP Window | Like ACK; exploits OS quirks. |
| `-sO` | IP Protocol | Tests which IP protocols a host supports. |

---

## Target Specification

```bash
nmap 192.168.1.1              # single IP
nmap 192.168.1.1-254          # range
nmap 192.168.1.0/24           # CIDR
nmap scanme.nmap.org          # hostname
nmap -iL targets.txt          # from file
nmap --exclude 192.168.1.5    # exclude host
nmap --excludefile skip.txt   # exclude from file
```

| Flag | Description |
|------|-------------|
| `-iL <file>` | Read targets from file (one per line; `-` = stdin) |
| `-iR <n>` | n random targets (0 = infinite; authorized use only) |
| `--exclude <hosts>` | Comma-separated exclusions |
| `--excludefile <file>` | Exclusions from file |

---

## Port Specification

| Flag | Description |
|------|-------------|
| `-p 22` | Single port |
| `-p 22,80,443` | Port list |
| `-p 1-1024` | Range |
| `-p-` | All 65535 ports |
| `-F` | Top 100 ports (fast) |
| `--top-ports <n>` | Top N most common ports |
| `-p U:53,T:80,443` | Mixed UDP/TCP |
| `--exclude-ports <ports>` | Skip these ports |

---

## Host Discovery Flags

| Flag | Description |
|------|-------------|
| `-sn` | Ping scan — host discovery only, no port scan |
| `-Pn` | Skip discovery — treat all hosts as up |
| `-PS [ports]` | TCP SYN ping (default port 80) |
| `-PA [ports]` | TCP ACK ping |
| `-PU [ports]` | UDP ping |
| `-PE` | ICMP echo request |
| `-PP` | ICMP timestamp request |
| `-PR` | ARP ping (most reliable on LAN) |
| `-n` | Never resolve DNS (faster, no leakage) |
| `-R` | Always resolve DNS |
| `--traceroute` | Trace hop path to each host |

---

## Service & Version Detection

| Flag | Description |
|------|-------------|
| `-sV` | Probe open ports for service/version |
| `--version-intensity <0-9>` | Probe depth (default 7) |
| `--version-light` | Intensity 2 — faster |
| `--version-all` | Intensity 9 — every probe |

---

## OS Detection

| Flag | Description |
|------|-------------|
| `-O` | Enable OS detection (root required) |
| `--osscan-limit` | Only fingerprint if open + closed port found |
| `--osscan-guess` | Aggressive guess, show confidence % |
| `--max-os-tries <n>` | Max fingerprint attempts |

---

## Timing

| Flag | Name | Use case |
|------|------|----------|
| `-T0` | Paranoid | IDS evasion — 5 min between probes |
| `-T1` | Sneaky | IDS evasion — 15s delays |
| `-T2` | Polite | Low bandwidth |
| `-T3` | Normal | Default |
| `-T4` | Aggressive | Fast — use on reliable networks |
| `-T5` | Insane | Fastest — sacrifices accuracy, avoid |

| Flag | Description |
|------|-------------|
| `--min-rate <n>` | Send at least n packets/sec |
| `--max-rate <n>` | Send at most n packets/sec |
| `--host-timeout <time>` | Abandon host after this long (e.g. `5m`) |
| `--max-retries <n>` | Probe retransmission cap |
| `--scan-delay <time>` | Min delay between probes |
| `--min-parallelism <n>` | Min outstanding probes |
| `--max-parallelism <n>` | Max outstanding probes |

Time values accept: `ms`, `s`, `m`, `h`.

---

## Output

| Flag | Format | Use |
|------|--------|-----|
| `-oN <file>` | Normal text | Human reading |
| `-oX <file>` | XML | **Agent parsing — preferred** |
| `-oG <file>` | Grepable | grep/awk pipelines |
| `-oA <basename>` | All three | Best default — saves all formats |
| `-v` / `-vv` | Verbose | Progress during long scans |
| `--open` | Filter | Show only open ports |
| `--reason` | Reason | Why a port has its state |
| `--append-output` | Append | Don't overwrite existing file |
| `--resume <file>` | Resume | Continue aborted scan |

**Parse XML output (Python):**
```python
import xml.etree.ElementTree as ET
tree = ET.parse('scan.xml')
for host in tree.findall('.//host'):
    addr = host.find('address').get('addr')
    for port in host.findall('.//port'):
        if port.find('state').get('state') == 'open':
            print(f"{addr}:{port.get('portid')}")
```

---

## NSE — Nmap Scripting Engine

600+ Lua scripts for deeper checks. Run with `-sC` for the default safe set, or target specific scripts.

```bash
-sC                          # default scripts
--script=<name>              # single script
--script=<category>          # all scripts in a category
--script "http-*"            # wildcard
--script-args key=value      # pass arguments
--script-help=<name>         # show script docs
```

**Pair `--script` with `-sV` — always, unless you already know why not.** Most NSE
scripts key off the service identified by version detection (`portrule = shortport.http`,
`shortport.ssl`, `shortport.port_or_service(...)`), so without `-sV` nmap falls back to
the `nmap-services` well-known-port guess. HTTP on 8080 / 8443 / 8000 or SSL on a
non-443 port then silently fails to trigger `http-*` / `ssl-*` scripts. With `-sV` the
service is fingerprinted by probe response and the right scripts fire. The exception is
scripts with a hard-coded port rule (e.g. `smb-vuln-ms17-010` locked to 445,
`dns-zone-transfer` to 53) — those run either way. When in doubt, add `-sV`; the extra
few seconds buys much higher script fidelity.

**Script categories:**

| Category | Risk | What it does |
|----------|------|-------------|
| `safe` | None | Info only, no impact |
| `default` | Low | Shipped with `-sC`; safe + useful |
| `discovery` | Low | Active info gathering |
| `version` | Low | Version detection extensions |
| `auth` | Medium | Auth bypass / default credential checks |
| `vuln` | Medium | Check for known CVEs |
| `intrusive` | High | May crash services |
| `exploit` | High | Active exploitation |
| `brute` | High | Password brute force |
| `dos` | Critical | Can crash targets — never on production |

**Commonly used scripts:**

| Script | What it checks |
|--------|---------------|
| `ssl-cert` | Read TLS certificate |
| `ssl-enum-ciphers` | Cipher suite audit |
| `http-title` | Grab page title |
| `http-enum` | Enumerate web paths |
| `smb-os-discovery` | Windows/SMB host info |
| `smb-enum-shares` | List SMB shares |
| `smb-vuln-ms17-010` | EternalBlue (CVE-2017-0144) |
| `ssl-heartbleed` | Heartbleed (CVE-2014-0160) |
| `ssh-hostkey` | SSH host key |
| `dns-zone-transfer` | Attempt AXFR |
| `ftp-anon` | Anonymous FTP check |
| `vulners` | CVE lookup by CPE (needs internet) |
| `banner` | Grab raw service banner |

---

## Firewall / IDS Evasion

Use only on authorized targets.

| Flag | Description |
|------|-------------|
| `-f` | Fragment packets (8-byte IP fragments) |
| `--mtu <n>` | Custom fragment size (multiple of 8) |
| `-D RND:5` | 5 random decoy IPs mixed into scan |
| `-D 1.2.3.4,ME` | Specific decoy + your real IP |
| `--source-port 53` | Spoof source port (bypasses weak ACL rules) |
| `--data-length <n>` | Pad packets with n random bytes |
| `--randomize-hosts` | Randomize target scan order |
| `--spoof-mac <vendor>` | Spoof MAC address (LAN only) |
| `-S <IP>` | Spoof source IP address |
| `-e <iface>` | Use specific network interface |
| `--proxies <url>` | Relay through HTTP/SOCKS4 proxies |
| `--ttl <n>` | Set IP TTL value |

---

## Common Commands

```bash
# Host discovery — who is alive
nmap -sn 192.168.1.0/24

# Standard starting point
nmap -sV -sC -T4 -oA scan target.com

# Full port coverage + aggressive
nmap -A -p- -T4 -oA full target.com

# Target not responding to ping
nmap -Pn -sV -T4 target.com

# UDP top services (DNS, SNMP, NTP, DHCP)
nmap -sU --top-ports 200 -T4 target.com

# EternalBlue check
nmap -p 445 --script smb-vuln-ms17-010 target.com

# SSL/TLS audit
nmap -p 443 --script ssl-cert,ssl-enum-ciphers target.com

# Full vulnerability scan
nmap -sV --script vuln -oA vuln_scan target.com

# CVE lookup
nmap -sV --script vulners --script-args mincvss=7.0 target.com

# SMB enumeration
nmap -p 445 --script smb-os-discovery,smb-enum-shares target.com

# Map firewall rules
nmap -sA target.com

# Stealth scan
nmap -sS -T2 -f -D RND:5 --source-port 53 target.com

# Scan from file, save all formats
nmap -iL hosts.txt -sV -T4 -oA results

# Two-stage: quick sweep then deep dive
nmap -F -T4 target.com
nmap -p- -sV -sC -T4 -oA deep target.com

# Extract open ports from grepable output
nmap -oG - target.com | grep open

# Get alive IPs from sweep
nmap -sn 192.168.1.0/24 -oG - | awk '/Up$/{print $2}' > alive.txt
```

---

## Misc Flags

| Flag | Description |
|------|-------------|
| `-6` | IPv6 scanning |
| `-A` | Aggressive: `-O -sV -sC --traceroute` combined |
| `--privileged` | Force assume root |
| `--unprivileged` | Force assume no root |
| `-V` | Print nmap version |
| `-h` | Print help |

---

## Caveats

- **Unauthorized scanning is illegal.** Only scan systems you own or have written permission to test.
- Root/sudo required for `-sS`, `-O`, and raw-packet evasion. Without it, nmap silently degrades.
- Version detection (`-sV`) opens full TCP connections — not stealthy, will trigger IDS.
- NULL/FIN/Xmas scans fail against Windows, Cisco, and BSD.
- UDP scanning is slow — always use `--top-ports` to cap scope.
- OS detection needs at least one open and one closed port.
- `filtered` = firewall dropping packets, not that the port is closed.
- `-T5` sacrifices accuracy and causes missed ports — avoid.

---

## User-Agent

nmap sends a User-Agent on every request; set it with `--script-args http.useragent="<ua>"` (http NSE scripts only). Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal injects a rotated UA from that pool automatically — the funnel/Surus run of nmap sets one, and the executor adds one to any operator/chat run of nmap that lacks it — and the chat is grounded on a current one. Use exactly the UA Hannibal provides; never invent one.

```bash
nmap -p443 --script http-title --script-args http.useragent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36" t
```
