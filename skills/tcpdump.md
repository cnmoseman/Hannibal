---
name: tcpdump
description: Use this skill whenever a task involves packet capture, sniffing network traffic, recording a pcap, inspecting packets on the wire, watching traffic to/from a host or port, capturing handshakes/credentials/cleartext, monitoring an interface, reading or filtering an existing capture file, or any use of tcpdump. Trigger on phrases like "capture traffic", "sniff the network", "record packets", "what is talking to this host", "dump traffic on eth0", "save a pcap", "read this capture", "watch DNS/HTTP traffic", "grab the handshake", or any mention of tcpdump directly — even if the user doesn't name tcpdump explicitly but the task is live packet capture or pcap analysis.
---

# Tcpdump

## What It Is

Tcpdump is a command-line packet sniffer that captures live network traffic off an interface (or reads it back from a pcap file) and filters it with Berkeley Packet Filter (BPF) expressions. It is the standard tool for traffic capture, protocol inspection, and recording pcaps for later analysis in Wireshark.

**Check installed:** `tcpdump --version`
**Requires root** for live capture — opening an interface in promiscuous mode needs `root`/`sudo` (or `CAP_NET_RAW`). Reading a saved pcap with `-r` needs no privileges.

---

## How It Works

1. **Interface selection** — `-i <iface>` binds to a NIC (or `-i any` for all). Without `-i`, tcpdump picks the lowest-numbered configured interface.
2. **Promiscuous mode** — by default the NIC is put in promiscuous mode to see all frames on the segment; `-p` disables this.
3. **BPF filter compile** — the trailing filter expression (e.g. `host 10.0.0.5 and port 443`) is compiled to a kernel BPF program so only matching packets reach userspace.
4. **Capture/snapshot** — each matching packet is captured up to the snap length (`-s`, full packet by default on modern builds).
5. **Output** — packets are decoded to stdout, or written verbatim to a pcap with `-w` for later analysis.

**Default behavior** (`tcpdump` with no flags): selects a default interface, enables promiscuous mode, resolves names (slow), and prints a one-line summary per packet to the terminal until interrupted with Ctrl-C.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `tcpdump [options] [filter expression]`. For capture-to-file, always pair `-w <file>` with a bound like `-c <n>` or `-G <secs>`/timeout so the process terminates.
- **Privileges:** root/sudo required for live capture; `-r` (reading a pcap) runs as any user.
- **Always set a stop condition** for live capture: `-c <count>`, `-G <rotate-seconds>`, or an external timeout — otherwise tcpdump runs forever and hangs the agent.
- **Use `-nn`** to disable DNS and port-name resolution — faster and avoids leaking lookups for the hosts being captured.
- **Timeouts:** quick sanity capture `-c 20` ~1–5s; targeted capture of a session 30s–5 min; passive monitoring is open-ended — bound it.
- **Exit codes:** `0` = clean exit (including Ctrl-C / count reached); non-zero = error (bad interface, permission denied, malformed filter). Permission errors print `You don't have permission to capture on that device`.
- **Nothing found vs failure:** tcpdump printing `0 packets captured` with exit `0` means the filter matched nothing (quiet link or wrong filter), not a tool failure. A bad BPF expression exits non-zero with a syntax error.
- **Cleanup:** tcpdump leaves the NIC in promiscuous mode only while running; it restores state on exit. Capture files in `-w` persist — manage/delete them. No target-side artifacts.
- **Chain output to:** Wireshark/tshark (GUI/CLI decode), `strings`/`ngrep` (pull cleartext), aircrack-ng (wifi handshake crack), or feed the pcap into custom parsers. Capture during an nmap/Metasploit run to record the exchange.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Capture everything on an interface to a file | `tcpdump -i eth0 -w out.pcap` |
| Capture only traffic to/from a host | `tcpdump -i eth0 host 10.0.0.5 -w out.pcap` |
| Capture a single service (e.g. HTTP) | `tcpdump -i eth0 port 80 -w http.pcap` |
| Read back a saved capture | `tcpdump -nn -r out.pcap` |
| Watch live without name lookups | `tcpdump -nni eth0` |
| See ASCII payload (HTTP, cleartext creds) | `tcpdump -i eth0 -A port 80` |
| See hex + ASCII payload | `tcpdump -i eth0 -X port 80` |
| Capture all interfaces | `tcpdump -i any -w out.pcap` |
| Limit to N packets then stop | add `-c <n>` |
| Capture only TCP SYNs | `tcpdump 'tcp[tcpflags] & tcp-syn != 0'` |
| Rotate files by time/size | `-G 60 -w 'cap-%Y%m%d-%H%M%S.pcap'` or `-C <MB> -W <n>` |
| Filter a subnet | `tcpdump net 192.168.1.0/24` |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-i <iface>` | Capture on interface; `-i any` = all interfaces |
| `-w <file>` | Write raw packets to a pcap file (binary) |
| `-r <file>` | Read packets from a pcap file instead of live |
| `-c <count>` | Stop after capturing N packets |
| `-n` | Do not resolve hostnames |
| `-nn` | Do not resolve hostnames **or** port names (recommended) |
| `-s <snaplen>` | Snapshot length per packet; `-s 0` = full packet (default on modern builds) |
| `-A` | Print packet payload in ASCII (good for HTTP/cleartext) |
| `-X` | Print payload in hex and ASCII |
| `-XX` | Like `-X` but also include link-layer header |
| `-e` | Print link-layer (Ethernet/MAC) header |
| `-v` / `-vv` / `-vvv` | Increasing verbosity / protocol detail |
| `-p` | Do **not** put the interface in promiscuous mode |
| `-D` | List available interfaces and exit |
| `-l` | Line-buffer stdout (so it pipes to grep in real time) |
| `-q` | Quick/quiet — less protocol info per line |
| `-tttt` | Human-readable timestamp on each line |
| `-G <secs>` | Rotate the `-w` file every N seconds (use with `strftime` filename) |
| `-C <MB>` | Rotate the `-w` file after it reaches N million bytes |
| `-W <n>` | Limit number of rotated files (ring buffer with `-C`/`-G`) |
| `-Z <user>` | Drop privileges to this user after opening the interface |
| `-K` | Do not verify checksums (avoids false "bad cksum" on offloaded NICs) |

> If a flag here is unfamiliar on the installed build, confirm with `tcpdump --help` / `man tcpdump`.

---

## BPF Filter Expressions

Filters are the core of tcpdump. They combine **primitives** with the operators `and` / `or` / `not` (or `&&` `||` `!`).

### Primitives

| Primitive | Matches |
|-----------|---------|
| `host <ip>` | Traffic to or from a host |
| `src host <ip>` / `dst host <ip>` | Direction-specific host |
| `net <cidr>` | Traffic to/from a subnet (e.g. `net 192.168.1.0/24`) |
| `port <n>` | Traffic on a TCP/UDP port |
| `src port <n>` / `dst port <n>` | Direction-specific port |
| `portrange <a-b>` | Port range |
| `tcp` / `udp` / `icmp` | Protocol |
| `ether host <mac>` | Layer-2 MAC address |
| `vlan <id>` | VLAN-tagged traffic |
| `less <n>` / `greater <n>` | Packet length bounds |

### Combining

```bash
tcpdump 'host 10.0.0.5 and port 443'          # host AND port
tcpdump 'tcp and not port 22'                  # all TCP except SSH
tcpdump 'src 10.0.0.5 or dst 10.0.0.5'         # either direction
tcpdump '(port 80 or port 443) and host web1'  # grouped — quote to protect from shell
```

### Bit-level TCP flag filters

| Expression | Matches |
|------------|---------|
| `tcp[tcpflags] & tcp-syn != 0` | SYN packets (connection attempts) |
| `tcp[tcpflags] & (tcp-syn\|tcp-ack) == tcp-syn` | Pure SYN (no ACK) — new connections |
| `tcp[tcpflags] & tcp-rst != 0` | RST packets (refused/reset) |
| `tcp[tcpflags] & tcp-fin != 0` | FIN packets (closing) |
| `tcp[13] & 2 != 0` | SYN by raw offset (older syntax) |

> Quote filter expressions in the shell — parentheses, `&`, `|`, and `!` are shell metacharacters.

---

## Output & Capture Files

| Need | Approach |
|------|----------|
| Hand off to Wireshark | Write with `-w file.pcap`; open in Wireshark/tshark |
| Real-time grep on payload | `tcpdump -l -A ... \| grep -i 'password'` |
| Long unattended capture | Ring buffer: `-C 100 -W 10 -w cap.pcap` (10 × 100 MB files) |
| Timed rotation | `-G 3600 -w 'cap-%Y%m%d-%H.pcap'` (hourly) |
| Re-filter an existing pcap | `tcpdump -r in.pcap 'port 53' -w dns.pcap` |

Files written by `-w` are standard libpcap format — fully compatible with Wireshark, tshark, Zeek, scapy, and most analysis tooling.

---

## Common Commands

```bash
# Capture all traffic on eth0 to a file (stop with Ctrl-C)
tcpdump -i eth0 -w capture.pcap

# Capture only traffic to/from a target host
tcpdump -i eth0 host 192.168.1.10 -w target.pcap

# Capture a service and watch ASCII payload live (HTTP, cleartext logins)
tcpdump -i eth0 -A port 80

# Fast live view, no name resolution, 50 packets then stop
tcpdump -nni eth0 -c 50

# Read back and filter a saved capture
tcpdump -nn -r capture.pcap 'port 53'

# Capture all interfaces, DNS only, with timestamps
tcpdump -i any -nn -tttt udp port 53

# Capture new TCP connections (pure SYN) across a subnet
tcpdump -nni eth0 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and net 10.0.0.0/24'

# Grab cleartext credentials passing on common plaintext ports
tcpdump -nni eth0 -A 'port 21 or port 23 or port 110 or port 143'

# Hex + ASCII dump of ICMP (e.g. tunneled data)
tcpdump -nni eth0 -X icmp

# Pipe payload to grep in real time (line-buffered)
tcpdump -l -A -nni eth0 port 80 | grep -i -E 'pass|user|cookie'

# Ring buffer: ten rotating 100 MB files for a long capture
tcpdump -i eth0 -C 100 -W 10 -w longcap.pcap

# List capturable interfaces
tcpdump -D
```

---

## Caveats

- **Unauthorized interception is illegal.** Capturing traffic you are not authorized to monitor (other people's sessions, networks you don't own) can violate wiretap and computer-misuse laws. Only sniff on systems and segments you have written permission to test.
- **Root is required for live capture** — permission-denied errors mean you are not privileged or lack `CAP_NET_RAW`. Reading a pcap (`-r`) does not need root.
- **Switched networks limit visibility.** On a switch you only see your own traffic plus broadcast/multicast unless a SPAN/mirror port, ARP spoofing, or a tap is in place. Promiscuous mode alone is not enough.
- **Always bound live captures** with `-c`, `-G`, or an external timeout — an unbounded capture-to-file fills disk and hangs an agent.
- **Name resolution leaks and slows.** Default DNS/port resolution generates lookups and delays output; use `-nn`.
- **Checksum offload causes false errors.** NICs doing TX checksum offload show `bad cksum` for outbound packets — use `-K` to skip verification.
- **Snap length truncation.** Old builds default to a short snaplen; use `-s 0` to ensure full packets when you need payload.
