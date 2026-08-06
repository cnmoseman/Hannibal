---
name: wireshark
description: Use this skill whenever a task involves packet capture, network traffic analysis, sniffing, inspecting a pcap/pcapng file, protocol dissection, following TCP/HTTP streams, extracting credentials or files from traffic, applying display or capture (BPF) filters, decrypting TLS with key logs, or any use of wireshark, tshark, or dumpcap. Trigger on phrases like "capture traffic on", "analyze this pcap", "sniff the network", "what's in this capture", "follow the TCP stream", "extract credentials from traffic", "inspect packets", "filter for HTTP", "read the pcap file", or any mention of wireshark/tshark directly — even if the user doesn't name the tool explicitly but the task is capturing or inspecting network packets. Wireshark is the GUI; tshark/dumpcap are the CLI siblings preferred for automation.
---

# Wireshark

## What It Is

Wireshark is the standard graphical network protocol analyzer: it captures live traffic or opens saved pcap/pcapng files and dissects them with thousands of protocol decoders, powerful display filters, and stream reconstruction. For headless/agent use it ships two CLI siblings — `tshark` (full analysis on the terminal) and `dumpcap` (the lightweight capture engine).

**Check installed:** `wireshark --version` (GUI) / `tshark --version` (CLI)
**Requires root** (or membership in the `wireshark`/`pcap` group) to capture live traffic, because raw packet access needs elevated privileges. Reading an existing pcap needs no privileges. Add a user to the group with `sudo usermod -aG wireshark $USER` (re-login required) so capture works without full root.

---

## How It Works

1. **Capture** — `dumpcap` (used internally by Wireshark and tshark) puts the NIC in promiscuous mode and writes frames to a pcapng file. A **capture filter** (BPF syntax) limits what is written.
2. **Dissection** — each frame is decoded layer by layer (Ethernet → IP → TCP → HTTP …) by the matching dissector.
3. **Display filtering** — a **display filter** (Wireshark's own expression language, e.g. `http.request`) hides/shows already-captured packets without dropping them from the file.
4. **Reassembly** — TCP segments and application objects are reassembled so you can Follow a Stream or export transferred files.
5. **Output** — view interactively (GUI), print to terminal (`tshark`), or export fields/objects/JSON for parsing.

**Default behavior:** `wireshark` opens the GUI; `wireshark -i eth0` starts a live capture immediately. `tshark -i eth0` prints a one-line summary per packet to stdout until Ctrl-C. `tshark -r file.pcap` reads and prints a saved capture.

---

## Capture Filter vs Display Filter — Critical Distinction

| | Capture filter | Display filter |
|--|----------------|----------------|
| **Syntax** | BPF (libpcap), e.g. `tcp port 80` | Wireshark expr, e.g. `tcp.port == 80` |
| **When** | Applied *before* capture — drops non-matching packets permanently | Applied *after* capture — only hides packets, nothing is lost |
| **Flag** | `-f "<bpf>"` (tshark/dumpcap), "Capture Filter" box (GUI) | `-Y "<expr>"` (tshark), filter bar (GUI) |
| **Use when** | You must reduce volume on a busy link | You want to keep everything and slice it afterward |

> Do not mix the syntaxes — `tcp.port == 80` is invalid as a capture filter and `tcp port 80` is invalid as a display filter.

---

## Agent Integration — Hannibal

- **Invoke:** prefer the CLI siblings for automation. GUI: `wireshark -i <iface> &` (backgrounded, needs a display). Capture: `tshark -i <iface> -w out.pcapng` or the lighter `dumpcap -i <iface> -w out.pcapng`. Read/analyze: `tshark -r in.pcap -Y '<filter>'`.
- **Privileges:** root or `wireshark`-group membership for live capture; none for reading files. The GUI refuses to run capture as root cleanly — use the group instead.
- **Bound the capture** — a live `tshark` runs forever. Always cap it with `-a duration:<sec>`, `-a filesize:<KB>`, or `-c <packetcount>` so the agent does not hang.
- **Timeouts:** reading a pcap is seconds to a minute depending on size; a live capture runs until its `-a` autostop condition. Never launch an unbounded live capture in an agent context.
- **Exit codes:** `0` = clean completion/autostop; non-zero = bad interface, permission denied, malformed filter, or unreadable file.
- **Nothing-found vs failure:** zero packets matching a `-Y` display filter (empty output, exit `0`) is a valid "no such traffic" result. Permission denied, no such interface, or a filter syntax error is a failure (non-zero) — check stderr.
- **Headless note:** the GUI needs an X/Wayland display; on a headless host or WSL it will not launch — use `tshark`/`dumpcap`.
- **Cleanup:** capture files persist on disk (can grow large — use ring buffers `-b`). The interface is left in promiscuous mode briefly; no lasting target-side state. Delete pcaps you no longer need.
- **Chain output to:** tshark field extraction → grep/jq pipelines, `tcpflow`/`foremost` for file carving, hashcat/john (creds pulled from auth traffic), nmap (hosts seen on the wire), or feed `-T json`/`-T fields` into your own parser.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Launch the GUI | `wireshark &` |
| GUI capture on an interface | `wireshark -i eth0 &` |
| Open a pcap in the GUI | `wireshark capture.pcap` |
| Headless live capture to file | `tshark -i eth0 -w out.pcapng` |
| Lightweight capture (lowest overhead) | `dumpcap -i eth0 -w out.pcapng` |
| Capture for 60s then stop | `tshark -i eth0 -a duration:60 -w out.pcapng` |
| Capture only port 80 (reduce volume) | `tshark -i eth0 -f "tcp port 80" -w web.pcapng` |
| Read a pcap, show only HTTP requests | `tshark -r in.pcap -Y http.request` |
| Extract specific fields as columns | `tshark -r in.pcap -T fields -e ip.src -e ip.dst -e http.host` |
| List capture interfaces | `tshark -D` (or `dumpcap -D`) |
| Follow / reassemble a TCP stream | `tshark -r in.pcap -q -z follow,tcp,ascii,0` |
| Export captured HTTP objects/files | `tshark -r in.pcap --export-objects http,./dump` |
| Rotating ring buffer (long capture) | `dumpcap -i eth0 -b filesize:10240 -b files:10 -w ring.pcapng` |

---

## tshark — Key Options

| Flag | Description |
|------|-------------|
| `-i <iface>` | Interface to capture on (name or number from `-D`) |
| `-D` | List available capture interfaces |
| `-w <file>` | Write raw packets to a pcapng file (capture mode) |
| `-r <file>` | Read packets from a saved capture file (analysis mode) |
| `-f "<bpf>"` | **Capture** filter (BPF) — applied while capturing |
| `-Y "<expr>"` | **Display** filter — applied to read/captured packets |
| `-c <n>` | Stop after capturing N packets |
| `-a duration:<sec>` | Autostop after N seconds |
| `-a filesize:<KB>` | Autostop after file reaches N kilobytes |
| `-b <opt>:<val>` | Ring buffer (e.g. `filesize:`, `files:`, `duration:`) |
| `-T <format>` | Output format: `fields`, `json`, `pdml`, `ek`, `text` (default) |
| `-e <field>` | Field to print (with `-T fields`); repeatable |
| `-E header=y -E separator=,` | Format options for `-T fields` (CSV-like) |
| `-z <statistic>` | Statistics/tap (e.g. `io,phs`, `conv,tcp`, `follow,tcp,ascii,0`) |
| `-q` | Quiet — suppress per-packet output (use with `-z`) |
| `-n` | Disable name resolution (faster, no DNS leakage) |
| `-V` | Verbose — full protocol detail tree per packet |
| `-x` | Hex + ASCII dump of each packet |
| `--export-objects <proto>,<dir>` | Carve transferred objects (`http`, `smb`, `tftp`, `imf`, `ftp-data`) |

---

## Display Filters — Common Expressions

| Filter | Shows |
|--------|-------|
| `ip.addr == 192.168.1.10` | Any packet to/from that IP |
| `ip.src == 10.0.0.5 && ip.dst == 10.0.0.9` | One direction of a conversation |
| `tcp.port == 443` | TCP traffic on a port (either direction) |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | SYN-only (connection attempts / scans) |
| `http` / `http.request` / `http.response` | HTTP traffic / requests / responses |
| `http.request.method == "POST"` | HTTP POSTs (form/credential submission) |
| `dns` / `dns.qry.name contains "example"` | DNS, or queries matching a string |
| `tls.handshake.type == 1` | TLS Client Hello (SNI, cipher offers) |
| `frame contains "password"` | Any frame whose bytes contain the literal string |
| `ftp.request.command == "PASS"` | Cleartext FTP passwords |
| `tcp.analysis.retransmission` | Retransmits (loss / congestion) |
| `!(arp || dns)` | Everything except ARP and DNS noise |

> Capture-filter (BPF) equivalents use different syntax: `host 192.168.1.10`, `tcp port 443`, `src 10.0.0.5`, `not arp`, `port 53`.

---

## TLS Decryption

Wireshark/tshark can decrypt TLS when given key material:

- **Session keys (preferred):** point `SSLKEYLOGFILE` at a log the client (Chrome/Firefox/curl) writes, then load it.
  - GUI: *Preferences → Protocols → TLS → (Pre)-Master-Secret log filename*.
  - tshark: `tshark -r in.pcap -o tls.keylog_file:keys.log -Y http2`
- **RSA private key:** only works for non-PFS cipher suites (rare today) — *Preferences → TLS → RSA keys list*.

---

## Common Commands

```bash
# List interfaces (use the name/number with -i)
tshark -D

# Headless capture, stop after 60 seconds
tshark -i eth0 -a duration:60 -w session.pcapng

# Low-overhead capture with a BPF capture filter (web only)
dumpcap -i eth0 -f "tcp port 80 or tcp port 443" -w web.pcapng

# Long unattended capture with a rotating ring buffer (10MB x 10 files)
dumpcap -i eth0 -b filesize:10240 -b files:10 -w ring.pcapng

# Read a pcap and show only HTTP requests
tshark -r web.pcapng -Y http.request

# Extract src/dst/host/URI as CSV for parsing
tshark -r web.pcapng -Y http.request -T fields \
  -e ip.src -e ip.dst -e http.host -e http.request.uri -E separator=,

# Pull cleartext FTP credentials
tshark -r capture.pcap -Y 'ftp.request.command == "USER" || ftp.request.command == "PASS"' \
  -T fields -e ftp.request.arg

# Follow the first TCP stream as ASCII (reconstruct a session)
tshark -r capture.pcap -q -z follow,tcp,ascii,0

# Carve all HTTP objects (downloaded files) out of a capture
mkdir dump && tshark -r capture.pcap --export-objects http,./dump

# Protocol hierarchy + conversation stats (what's in this pcap?)
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -q -z conv,tcp

# Search frame bytes for a string
tshark -r capture.pcap -Y 'frame contains "password"'

# GUI: open a capture for manual analysis (needs a display)
wireshark capture.pcap &
```

---

## Caveats

- **Authorization.** Capturing traffic you are not authorized to intercept is illegal wiretapping in many jurisdictions and exposes third-party PII/credentials. Capture only on networks and segments covered by the engagement.
- **Capture vs display filter mix-ups** are the #1 mistake — BPF syntax (`tcp port 80`) for `-f`, Wireshark syntax (`tcp.port == 80`) for `-Y`. They are not interchangeable.
- **GUI needs a display.** On headless hosts/WSL the GUI won't start — use `tshark`/`dumpcap`. The GUI also should not be run as root; use the `wireshark` group.
- **You only see what reaches your NIC.** On a switched network you capture your own traffic unless you have a SPAN/mirror port, a tap, or perform ARP poisoning (separate authorization). Promiscuous mode alone is not enough on switches.
- **Captures get huge fast** on busy links — use capture filters and ring buffers (`-b`) to bound disk usage.
- **Encrypted traffic stays opaque** without key material; provide an `SSLKEYLOGFILE` to decrypt TLS, otherwise you only see metadata (SNI, sizes, timing).
- **Sensitive data handling.** pcaps frequently contain passwords, tokens, and PII — store and dispose of them per the engagement's data-handling rules.
