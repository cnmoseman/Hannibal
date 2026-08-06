---
name: hping3
description: Use this skill whenever a task involves crafting custom TCP/IP packets, testing firewall rules, probing whether a port is filtered, sending SYN/ACK/FIN packets manually, packet-level port scanning, OS fingerprinting via TCP behavior, ICMP/UDP probing, traceroute over arbitrary protocols, measuring latency, or stress/flood testing a host, or any use of hping3. Trigger on phrases like "test the firewall", "is this port filtered", "send a SYN packet", "craft a packet", "spoof the source", "SYN flood test", "stress test the network", "custom traceroute", "check if the firewall is stateful", or any mention of hping3/hping directly — even if not named, when the task is manual packet crafting or firewall behavior testing against authorized targets.
---

# hping3

## What It Is

hping3 is a command-line TCP/IP packet crafter and analyzer that builds and sends custom packets with full control over headers (flags, ports, sequence numbers, TTL, payload). It is used for firewall rule testing, advanced port scanning, OS fingerprinting, path discovery, and authorized network stress testing.

**Check installed:** `hping3 --version`
**Requires root** to forge raw packets (the normal mode). Without root, raw-socket operations fail with a permission error — run via `sudo`.

---

## How It Works

1. **Choose a protocol mode** — TCP (default), UDP (`-2`), ICMP (`-1`), or raw IP (`-0`).
2. **Set header fields** — flags (`-S`/`-A`/`-F`/`-R`/`-P`/`-U`), destination port (`-p`), TTL (`-t`), source spoofing (`-a`), payload size (`-d`), etc.
3. **Send packets** — one per second by default; `-c <n>` caps the count, `-i` controls interval, `--flood` sends as fast as possible.
4. **Observe replies** — hping3 prints each response (flags, seq, ttl, rtt). The presence/absence and type of reply reveals port state and firewall behavior.
5. **Interpret** — SYN/ACK back = port open; RST = closed; nothing = filtered (dropped). ACK probes reveal stateful vs stateless filtering.

**Default behavior** (`hping3 <target>` with no mode flags): TCP mode, destination port 0, no flags set, one packet per second, runs until interrupted (Ctrl-C). Always set `-c` or a timeout for automation.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `sudo hping3 [options] <target>`. **Always bound the run** with `-c <count>` (or wrap with a timeout) — hping3 runs forever by default and will hang the agent.
- **Privileges:** root/sudo required for raw packets, spoofing, and flood. Non-root invocations fail immediately.
- **Timeouts:** a bounded probe (`-c 3`) completes in a few seconds; traceroute scales with hop count; `--flood` runs until killed — never launch flood without an external timeout and explicit authorization.
- **Exit codes:** `0` on normal completion (including "no replies received"); non-zero on usage/permission/resolution errors. A silent target (filtered) still exits `0` — absence of reply is a finding, not a failure.
- **Nothing-found vs failure:** no responses to SYN probes (with packets sent) = port likely **filtered** by a firewall, a legitimate result. Distinguish from a real error (bad host, no root) which prints to stderr and exits non-zero. Parse the `packets transmitted / received` summary line printed on exit.
- **Output parsing:** each reply line shows `flags=SA`/`flags=RA`, `seq`, `ttl`, `rtt`. `flags=SA` → open; `flags=RA`/`R` → closed; no line → filtered. The final summary gives transmit/receive/loss counts.
- **Cleanup:** none on the local host. On the **target**, `--flood` and high-rate sends generate load/log noise — stop promptly and stay within authorized windows.
- **Chain output to:** nmap (broader scan once a reachable/filtered port is known), and firewall-rule documentation. Use after host discovery when you need packet-level certainty nmap can't easily give.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Is TCP port X reachable/filtered | `hping3 -S -p <port> -c 3 <target>` |
| Scan a port range | `hping3 -S -p ++1 -c <n> <target>` (increment) or `--scan` |
| Test stateful vs stateless firewall | `hping3 -A -p <port> -c 3 <target>` (ACK probe) |
| FIN/NULL/Xmas-style probe | `-F`, no flags, or `-F -P -U` |
| ICMP ping with control | `hping3 -1 -c 3 <target>` |
| UDP probe | `hping3 -2 -p <port> -c 3 <target>` |
| Traceroute over TCP/ICMP | `hping3 --traceroute -V -S -p 80 <target>` |
| Measure RTT / latency | `hping3 -S -p <port> -c 10 <target>` |
| Spoof the source IP | add `-a <spoofed_ip>` (replies won't return to you) |
| Send a payload | `-d <bytes>` and/or `-E <file>` / `--sign <str>` |
| Stress / flood test (authorized) | `hping3 --flood -S -p <port> <target>` |
| Evade simple filters | `-f` (fragment), `--rand-source`, `-s`/`-k` (source port) |

---

## Protocol Modes

| Flag | Mode | Notes |
|------|------|-------|
| (default) | TCP | Used when no mode flag given |
| `-0` / `--rawip` | Raw IP | Build arbitrary IP packets |
| `-1` / `--icmp` | ICMP | Echo by default; `--icmptype`/`--icmpcode` to vary |
| `-2` / `--udp` | UDP | UDP datagrams |
| `-8` / `--scan` | Scan mode | `hping3 --scan <ports> -S <target>` quick port scan |
| `-9` / `--listen` | Listen | Wait for packets matching a signature |

---

## TCP Flags & Header Control

| Flag | Sets |
|------|------|
| `-S` | SYN |
| `-A` | ACK |
| `-F` | FIN |
| `-R` | RST |
| `-P` | PSH |
| `-U` | URG |
| `-Y` | ECN |
| `-X` / `-Y` | Xmas-style extra flags |
| `-M <n>` | TCP sequence number |
| `-L <n>` | TCP ACK number |
| `-w <n>` | TCP window size |
| `-O <n>` | Set fake TCP data offset |

Combine flags for crafted probes (e.g. `-F -P -U` ≈ Xmas).

---

## Targeting, Rate & Count

| Flag | Description |
|------|-------------|
| `-p <port>` | Destination port |
| `-p ++<n>` | Increment destination port each packet (port scan) |
| `-s <port>` | Source port (base) |
| `-k` | Keep source port constant (don't auto-increment) |
| `-c <n>` | Stop after sending n packets |
| `-i <spec>` | Interval: `-i u1000` = 1000µs, `-i 1` = 1s |
| `--fast` | 10 packets/sec |
| `--faster` | 100 packets/sec |
| `--flood` | Send as fast as possible, don't show replies |
| `-d <bytes>` | Payload size |
| `-E <file>` | Read payload data from file |
| `--sign <str>` | Add a signature string to the payload |

---

## Spoofing, Evasion & TTL

Authorized testing only.

| Flag | Description |
|------|-------------|
| `-a <ip>` / `--spoof <ip>` | Spoof source IP (replies go to the spoofed host, not you) |
| `--rand-source` | Random source IP per packet |
| `--rand-dest` | Random destination within a pattern |
| `-t <n>` | Set IP TTL |
| `-f` | Fragment packets |
| `-g <n>` | Fragment offset |
| `-Q` | Show sequence numbers only |
| `-N <n>` | Set IP ID |
| `--ttl <n>` | Alias for TTL (build-dependent) |

> With `-a`/`--rand-source` you will NOT see replies (they go elsewhere) — use these to test ingress filtering / source-based ACLs, not to read responses.

---

## Output & Diagnostics

| Flag | Description |
|------|-------------|
| `-V` / `--verbose` | Verbose output (show header detail) |
| `-D` / `--debug` | Debug info |
| `-n` | Numeric output, no DNS resolution |
| `--traceroute` | Increment TTL each packet, print hops |
| `--tr-stop` | Stop traceroute when first non-ICMP reply arrives |
| `--tr-keep-ttl` | Keep TTL fixed during traceroute |

The summary line on exit (`N packets transmitted, M received, X% packet loss`) is the key parse target for the agent.

---

## Common Commands

```bash
# Firewall test: is TCP/80 open, closed, or filtered? (bounded)
sudo hping3 -S -p 80 -c 3 192.168.1.1
# flags=SA -> open ; flags=RA -> closed ; no reply -> filtered

# Increment through ports (lightweight SYN scan)
sudo hping3 -S -p ++20 -c 30 192.168.1.1

# Built-in scan mode over a port list
sudo hping3 --scan 1-1000 -S 192.168.1.1

# ACK probe to detect a stateful firewall
sudo hping3 -A -p 80 -c 3 192.168.1.1

# ICMP "ping" with full control
sudo hping3 -1 -c 3 192.168.1.1

# UDP probe to a port
sudo hping3 -2 -p 53 -c 3 192.168.1.1

# TCP traceroute to port 80 (works where ICMP traceroute is blocked)
sudo hping3 --traceroute -V -S -p 80 192.168.1.1

# Measure round-trip latency over 10 SYN probes
sudo hping3 -S -p 443 -c 10 192.168.1.1

# Spoofed-source SYN to test ingress filtering (no replies returned to you)
sudo hping3 -S -a 10.0.0.99 -p 80 -c 5 192.168.1.1

# Authorized SYN flood / stress test — bound with an external timeout
timeout 30 sudo hping3 --flood -S -p 80 192.168.1.1
```

---

## Caveats

- **Flooding and stress testing are DoS techniques (ATT&CK T1498).** Only run `--flood`/high-rate sends against systems you are explicitly authorized to test, in an agreed window — they degrade the target and generate heavy logs.
- **Requires root.** Raw-packet crafting, spoofing, and flood all fail without `sudo`.
- **Runs forever by default** — always set `-c <count>` or wrap in `timeout`; an unbounded `hping3 <target>` will hang the agent.
- **Spoofed/random source means no replies** — `-a`/`--rand-source` send packets you cannot see answered; use them to test filtering, not to read port state.
- **No reply ≠ error.** A filtered port simply drops your packet; that silence is a finding. Check the transmit/receive summary to confirm packets were actually sent.
- **NULL/FIN/Xmas-style probes behave differently across OSes** — Windows/Cisco often respond unlike Linux/BSD, so interpret results with the target OS in mind.
- **Source spoofing may be blocked** by egress filtering / BCP38 on your own network, silently dropping packets before they leave.
