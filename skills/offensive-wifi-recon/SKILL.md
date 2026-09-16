---
name: offensive-wifi-recon
description: 'The passive first phase of any 802.11 engagement — building the airspace map
  every later attack depends on. Covers adapter selection per band/PHY, monitor-mode and
  injection setup, regulatory-domain handling, multi-band sweeps (2.4/5/6 GHz), reading
  encryption and AKM from the RSN IE, PMF (802.11w) status, hidden-SSID discovery via client
  probes, client-population and probe-request (PNL) analysis, vendor OUI fingerprinting, and
  sustained war-driving with Kismet plus airodump-ng CSV/pcap capture. Encodes the honesty
  gate: recon produces a target list, never a compromise — and staying passive keeps you
  invisible to most WIDS. Use at the start of a wireless assessment to enumerate BSSIDs and
  choose which attack each supports, before any deauth, capture, or evil-twin. Activates for
  airodump-ng, airmon-ng, wash, kismet, monitor mode, RSN IE, PMF, hidden SSID, and OUI.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- recon
- wifi
- wireless
- airodump-ng
- kismet
- monitor-mode
- OUI
- PMF
- ATT&CK-T1040
- ATT&CK-T1590
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1040
- T1590
related_skills:
- offensive-wifi
- offensive-wpa2-psk
- offensive-deauth-disassoc
- offensive-evil-twin
---
# Offensive: Wi-Fi Reconnaissance

## When to Use

Use this skill at the very start of a wireless engagement, before any active technique. Every
downstream attack — handshake capture, WPS, deauth, evil twin — needs the correct BSSID,
channel, band, encryption/AKM, PMF status, and client list. Get those wrong and you attack
the wrong radio, on the wrong channel, with a technique the AP is immune to.

High-value observations: transition-mode APs (PSK+SAE, downgradable), WPS-enabled SOHO gear,
enterprise 802.1X networks (rogue-RADIUS candidates), APs with `PMF: Off` (deauthable), and
clients with rich probe lists (KARMA/Mana candidates). The output is a structured target
table, not a break.

**Authorization:** pure passive listening is low-risk, but the moment you probe, deauth to
reveal a hidden SSID, or associate, you are active. Confirm the area and SSIDs are in written
scope. Setting a regulatory domain you are not authorized to operate under is itself out of
bounds — operate within the regdomain you are cleared for.

## Prerequisites

- A monitor-mode-capable adapter matched to the target band(s): Atheros AR9271 (2.4 GHz),
  MediaTek MT7612U / Alfa AWUS036ACM (dual-band), a Wi-Fi 6E card for 6 GHz.
- `aircrack-ng` suite (`airmon-ng`, `airodump-ng`, `aireplay-ng`), `iw`, `wash`, `kismet`.
- `/usr/share/wireshark/manuf` (or `wireshark-common`) for OUI → vendor lookups.
- Optional GPS dongle for war-driving map plots in Kismet.

## The Recon Gate (read first — non-negotiable)

Grounding discipline: **recon enumerates, it never compromises.** The deliverable is a target
list with the fields below. Do not let a rich scan masquerade as a finding.

**NOT a result:**
- A long `airodump-ng` list — that is the airspace, visible to anyone with a radio.
- A hidden SSID you revealed — that is a name, not access.
- A client's probe list (PNL) — intelligence for a later attack, not an intrusion.

**IS a result (and belongs to a later skill):**
- A cracked PSK, captured credential, or associated evil-twin client.

Stay passive until you commit to the active phase — a monitor radio that never transmits is
invisible to nearly every WIDS. The instant you deauth (even to unhide an SSID), you are
active and detectable; treat that as crossing into `offensive-deauth-disassoc`.

## Workflow

### Step 1 — Identify the radio and its capabilities
```bash
lsusb | grep -iE "atheros|realtek|mediatek|alfa"
iw dev
iw list | grep -A8 "Supported interface modes"      # must list "monitor"
iw list | grep -A30 "Frequencies:"                   # which bands/channels are legal here
```

### Step 2 — Enable monitor mode and confirm injection
```bash
sudo airmon-ng check kill
sudo airmon-ng start wlan0
# manual fallback if airmon-ng misbehaves:
#   sudo ip link set wlan0 down; sudo iw wlan0 set monitor control; sudo ip link set wlan0 up
sudo aireplay-ng --test wlan0mon      # ~30/30 acks = healthy inject; low = driver/antenna/position
```

### Step 3 — Set the regulatory domain
```bash
iw reg get
sudo iw reg set US        # unlocks the legal channel set + TX power for that domain
```

### Step 4 — Passive multi-band sweep, written to file
```bash
sudo airodump-ng wlan0mon --band abg --write recon --output-format pcap,csv
# single band when hunting UNII/6E:
#   sudo airodump-ng wlan0mon --band a      # 5 GHz
# WPS visibility in the same pass:
sudo airodump-ng wlan0mon --wps
```
The CSV is your structured target list; the pcap feeds later `hcxpcapngtool` / Wireshark work.

### Step 5 — Read encryption, AKM, and PMF per in-scope BSSID
```bash
sudo iw dev wlan0mon scan | grep -A25 "SSID: TARGET" | grep -iE "RSN|Authentication suites|PMF|WPS"
# AKM 00-0F-AC:2 = WPA2-PSK | :8 = WPA3-SAE | :1/:3/:11/:12 = 802.1X Enterprise
# "Management frame protection: required" = PMF on (deauth blocked)
```

### Step 6 — Targeted per-BSSID drill-down
```bash
sudo airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w target wlan0mon
# Pin the channel — hopping during a focused capture loses frames and clients.
```

### Step 7 — Hidden SSIDs and client probe (PNL) analysis
```bash
# Hidden ESSID leaks when a client associates; airodump fills it in live.
# If authorized, one deauth forces reassociation to reveal it (this is now ACTIVE):
sudo aireplay-ng --deauth 1 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 wlan0mon
# Harvest probe requests (PNL) for evil-twin/KARMA planning:
sudo airodump-ng wlan0mon -w probes --output-format pcap
```

### Step 8 — Sustained war-drive with Kismet
```bash
sudo kismet -c wlan0mon                 # dashboard at https://localhost:2501
# headless long-run:
sudo kismet -c wlan0mon --no-ncurses --daemonize
```
Kismet integrates GPS, plots APs to a map, fingerprints by IE order, and tags known-vulnerable
models. Check ROE before submitting observations to WiGLE.

## Target Data to Record (per BSSID)

| Field | Why it matters |
|-------|----------------|
| BSSID | Required for every active attack |
| ESSID | PNL/probe correlation; evil-twin cloning |
| Channel + width | Pin the radio for capture |
| Band (2.4/5/6) | Adapter selection; 6 GHz kills downgrade/deauth |
| Encryption + AKM | Routes the attack: PSK / SAE / 802.1X / Open / WEP |
| PMF (802.11w) | Whether classic deauth works at all |
| WPS state | Pixie Dust / PIN-brute candidate (and lock status) |
| Vendor (OUI) | Default creds, firmware bug class, WPS-vuln likelihood |
| Client MACs + RSSI | Deauth/relay targets and positioning |
| RSSI / signal | Where to stand for a reliable capture |

## Validation Gate (before reporting)

1. **What did recon actually establish?** A complete, in-scope target table (fields above) with
   each BSSID's encryption and PMF verified from the RSN IE — not guessed from the ESSID name.
2. **What does it enable / what is the exposure?** Note which attack each AP is a candidate for
   (WPS-open, transition-mode, PMF-off) — recon's "impact" is the attack surface it maps, not a
   compromise. Do not inflate a scan into a breach.
3. **Reproducible in scope?** Another operator on the same radio and regdomain sees the same
   BSSIDs, channels, and PMF status; every recorded AP is inside the authorized area and list.

## Key Concepts

| Term | Definition |
|------|-----------|
| **RSN IE** | Robust Security Network Information Element in beacons — carries cipher + AKM + PMF |
| **AKM suite** | Auth Key Management selector: PSK (00-0F-AC:2), SAE (:8), 802.1X (:1/:3) |
| **PMF (802.11w)** | Protected Management Frames — required/capable/off; governs deauth viability |
| **PNL** | Preferred Network List — the SSIDs a client probes for; fuel for KARMA/Mana |
| **OUI** | First 3 bytes of a MAC — maps to the hardware vendor and its known bug classes |
| **Regulatory domain** | Country code that gates legal channels and TX power (`iw reg`) |

## Tools & Systems

- **airmon-ng** — put the radio into monitor mode and kill conflicting services
- **airodump-ng** — the workhorse sweep/capture; CSV target list + pcap
- **iw** — capabilities, regdomain, and precise RSN/PMF/AKM reads from a scan
- **wash** — dedicated WPS scanner (version, locked, configured state)
- **kismet** — sustained/headless war-driving, GPS mapping, IE fingerprinting
- **aireplay-ng** — injection test (and the one-shot deauth to unhide an SSID)
- **wireshark `manuf`** — OUI → vendor resolution from the BSSID prefix

## Common Pitfalls

- **Guessing encryption from the SSID.** "CorpWiFi" tells you nothing — read the RSN IE for
  the real AKM and PMF.
- **Channel-hopping during a targeted capture.** Pin `-c` to the AP's channel or you drop
  frames and miss the handshake.
- **Calling a hidden-SSID reveal a compromise.** It is a name; access is a later skill.
- **Forgetting the regdomain.** Wrong `iw reg` hides legal channels (and the target) and can
  put you outside your authorization.
- **Transmitting during "passive" recon.** Any probe or deauth makes you visible to WIDS —
  know exactly when you cross into the active phase.
- **Trusting a weak injection test.** Low ack rates mean you will silently fail later captures;
  fix driver/antenna/position now, not mid-attack.

## Related Skills & Chains

- **offensive-wifi** — the umbrella that consumes this target list and dispatches the attack.
- **offensive-wpa2-psk** — the recorded channel/BSSID/PMF drive the capture-and-crack path.
- **offensive-deauth-disassoc** — the moment you deauth to unhide an SSID, you are running this.
- **offensive-evil-twin** — harvested PNL/probe data selects which ESSIDs your rogue AP advertises.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Methodology synthesized from public
aircrack-ng and Kismet documentation and the IEEE 802.11-2020 specification.*
