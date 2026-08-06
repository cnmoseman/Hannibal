---
name: kismet
description: Use this skill whenever a task involves wireless/Wi-Fi reconnaissance, detecting access points and clients, sniffing 802.11 traffic, finding hidden SSIDs, war-driving, rogue-AP / wireless intrusion detection, passive RF monitoring, Bluetooth/Zigbee detection, or any use of kismet. Trigger on phrases like "detect wireless networks", "find nearby APs", "sniff Wi-Fi", "scan for SSIDs", "discover hidden networks", "war drive", "monitor 802.11 traffic", "wireless IDS", "who's on the wireless", or any mention of kismet directly — even if the user doesn't name kismet explicitly but the task is wireless network detection or passive RF sniffing.
---

# Kismet

## What It Is

Kismet is a passive wireless network detector, packet sniffer, and wireless intrusion-detection system. It identifies 802.11 access points, clients, and hidden SSIDs (plus Bluetooth, Zigbee, RTL-SDR sources via plugins) **without transmitting any packets**, so it is extremely stealthy. It serves a web UI and logs everything to disk for later analysis.

**Check installed:** `kismet --version`
**Requires root** (or `CAP_NET_ADMIN`/`CAP_NET_RAW`) to put an adapter into monitor mode and capture raw frames. Modern Kismet can be installed so a non-root user in the `kismet` group runs it; the capture helpers are setuid. A monitor-mode-capable Wi-Fi adapter is mandatory.

---

## How It Works

1. **Capture source bind** — Kismet attaches to one or more data sources (a Wi-Fi interface, an SDR, a remote capture). It can place the interface into monitor mode automatically.
2. **Channel hopping** — by default it hops across all supported channels to survey the whole band rather than locking to one.
3. **Passive listening** — it only receives; it never injects. APs are found from beacons, clients from probe requests/data frames.
4. **Hidden SSID resolution** — a cloaked network's name is revealed when a client probes for or associates with it.
5. **Logging + web UI** — devices, packets, and GPS tracks are written to log files; a live web interface (default `http://localhost:2501`) shows everything in real time.

**Default behavior** (`kismet -c <iface>`): puts the interface in monitor mode, channel-hops across the band, opens the web UI on port 2501, and writes a `.kismet` log to the current directory. First launch prompts you to create a web-admin login.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `kismet -c <interface> [options]`. Modern Kismet is web-UI only (no curses TUI); for unattended/scripted runs use `--no-daemonize` so it stays in the foreground for capture logging, and background the process yourself (it runs until killed).
- **Privileges:** root or the setuid capture helper + `kismet` group. Without capture privileges it cannot enter monitor mode and exits.
- **Long-running by design:** Kismet does not "finish" — it captures until stopped. Treat it as a daemon: start it, let it collect for a fixed window (e.g. 60–300s), then terminate and parse the logs. Do not wait for a natural exit.
- **Timeouts:** allow a few seconds to bind the source and begin hopping; collect for a deliberate window then send SIGTERM. There is no scan-complete signal.
- **Exit codes:** `0` on clean shutdown (SIGTERM/SIGINT). Non-zero if the source can't be opened (interface missing, no monitor mode, already in use) or another instance holds the port.
- **Nothing-found vs failure:** an empty device list with a healthy running server = a quiet RF environment, not a failure. A source that fails to open (interface busy, not monitor-capable) is a real failure and prints to stderr. Confirm the source went "running" in the log/UI.
- **Cleanup:** Kismet may leave the adapter in monitor mode (often renamed e.g. `wlan0mon`) after exit — return it with `airmon-ng stop <iface>` or `ip link`/`iw` as needed. It also writes log files into the working directory; collect or delete them.
- **Chain output to:** aircrack-ng / airodump-ng (targeted capture + handshake cracking of an AP found here), wireshark/tshark (open the pcapng logs), nmap (scan IPs once you join a discovered network), and macchanger (spoof MAC before associating).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Survey all nearby Wi-Fi (web UI at http://localhost:2501) | `kismet -c wlan0` |
| Foregrounded capture for scripting | `kismet --no-daemonize -c wlan0mon` |
| Capture on an already-monitor iface | `kismet -c wlan0mon` |
| Multiple adapters at once | `kismet -c wlan0 -c wlan1` |
| Control which log formats are written | `--log-types kismet,pcapng` |
| Name the log set | `kismet -c wlan0 -t engagement1` |
| Lock to one channel (no hopping) | configure source: `-c wlan0:channel=6` |
| Remote capture back to a server | run `kismet_cap_linux_wifi` remote source (confirm with `--help`) |
| Change web UI port | `--override` / config (confirm with `kismet --help`) |

---

## Key Options

| Option | Description |
|--------|-------------|
| `-c <source>` | Add a capture source (interface name, optionally `iface:option=value`). Repeatable. |
| `--no-daemonize` | Keep Kismet in the foreground (instead of forking) — useful when you want the capture-logging output in your terminal. The old `--no-ncurses` flag was removed when Kismet moved to a web UI (default http://localhost:2501). |
| `-t <prefix>` | Log file name prefix/title. |
| `--log-types <types>` | Comma list of log formats to write: `kismet`, `pcapng`, `pcapppi`, `json` (confirm available types with `--help`). |
| `-p <dir>` | Log output directory/prefix (confirm with `--help`). |
| `-n` | Disable logging entirely. |
| `--daemonize` | Fork into the background as a daemon. |
| `-f <file>` | Use a specific config file instead of the default. |
| `--version` | Print version and exit. |

> Kismet is heavily config-file driven (`kismet.conf`, `kismet_site.conf`). Many behaviors (channels, log dir, UI port, source options) are set there rather than on the CLI. Confirm any flag with `kismet --help`.

---

## Capture Source Options

Source-specific options are appended to `-c` as `iface:key=value,key=value`:

| Source option | Effect |
|---------------|--------|
| `channel=<n>` | Lock to a single channel (disables hopping). |
| `channels="1,6,11"` | Restrict hopping to a channel set. |
| `hop=true/false` | Enable/disable channel hopping. |
| `hoprate=<n>` | Channels hopped per second. |
| `name=<label>` | Friendly name for the source in logs/UI. |

Example: `kismet -c wlan0:channel=6,name=floor1`

---

## Log Formats

| Format | Contents | Use |
|--------|----------|-----|
| `kismet` | SQLite DB of all devices, packets, GPS, alerts | **Primary — richest, queryable** |
| `pcapng` | Standard packet capture | Open in Wireshark/tshark; feed aircrack-ng |
| `json` | Newline JSON device records | Agent parsing / scripting |

The `.kismet` SQLite log can be queried directly or via the REST API the web server exposes (default `http://localhost:2501`, token/cookie auth) for `GET` of device JSON.

---

## Common Commands

```bash
# Survey on a managed interface (auto monitor mode); browse http://localhost:2501
kismet -c wlan0

# Foregrounded capture on an existing monitor interface (scripted)
kismet --no-daemonize -c wlan0mon

# Foregrounded, named logs, only kismet + pcapng formats
kismet --no-daemonize -c wlan0mon -t engagement1 --log-types kismet,pcapng

# Two adapters simultaneously
kismet -c wlan0 -c wlan1

# Lock to channel 6 (target a known AP's channel, no hopping)
kismet -c wlan0:channel=6

# Run as a background daemon (default when --no-daemonize is omitted)
kismet --daemonize -c wlan0mon

# Time-boxed capture pattern (start, collect ~2 min, stop)
kismet --no-daemonize -c wlan0mon &      # then SIGTERM after the window

# Hand the pcapng to tshark to list seen SSIDs
tshark -r Kismet-*.pcapng -Y "wlan.fc.type_subtype == 0x08" -T fields -e wlan.ssid
```

---

## Caveats

- **Authorization is mandatory.** Capturing wireless traffic you are not authorized to monitor is illegal in many jurisdictions even though Kismet is passive. Stay within engagement scope.
- **Needs a monitor-mode-capable adapter.** Many built-in/USB chipsets cannot do monitor mode; the source will fail to open. Verify with `iw list` / `airmon-ng`.
- **It never finishes on its own** — it captures until killed. Always time-box and SIGTERM; never block waiting for exit.
- **Leaves the adapter in monitor mode** (often renamed) after exit — restore it or you'll lose normal connectivity.
- **Channel hopping means sampling**, not continuous coverage — a device transmitting only while Kismet is on another channel can be missed. Lock the channel for targeted capture.
- **Web UI on 2501 is unauthenticated until you set a login** and should never be exposed to untrusted networks during an engagement.
- **Passive only** — Kismet does not deauth, inject, or crack. Pair with aircrack-ng/airodump-ng for active attacks and handshake capture.
