---
name: offensive-z-wave
description: 'Attacks Z-Wave sub-GHz smart-home meshes (US 908.4 MHz, EU 868.4 MHz) in the band
  where Zigbee cannot reach. Covers region/frequency identification, sniffing the inclusion
  (commissioning) exchange with EZ-Wave (HackRF firmware), Scapy-radio/gr-zwave, or an RTL-SDR
  passive capture, the S0 security flaw (network key handed out under a fixed all-zero temporary
  key during first inclusion, so any sniffed S0 inclusion is decryptable offline), S2 ECDH/DSK
  commissioning analysis and its implementation pitfalls (inclusion-window-left-open, DSK on a
  sticker, constrained-chip side channels), cleartext replay/injection against unauthenticated
  legacy nodes, default home-ID/key brute on lab gear, and controller-hub pivots that yield the
  Z-Wave PSK from plaintext storage. Use when targeting Z-Wave locks, sensors, or garage/gate
  controllers, common in mid-2010s deployments still in production. Activates for Z-Wave, S0, S2,
  DSK, inclusion, EZ-Wave, Z-Force, home ID, and 908/868 MHz.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- z-wave
- sub-ghz
- s0-security
- s2-security
- inclusion
- ez-wave
- home-automation
- replay
- ATT&CK-T1557
- ATT&CK-T1040
- ATT&CK-T1600
- ATT&CK-T1552.001
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1557
- T1040
- T1600
- T1552.001
related_skills:
- offensive-zigbee-thread-matter
- offensive-iot
- offensive-lorawan-sub-ghz
- offensive-bluetooth-ble
---
# Offensive: Z-Wave Attacks

## When to Use

Use this skill when the smart-home target runs **Z-Wave** — a sub-GHz mesh in the ISM band (US
908.4 MHz, EU 868.4 MHz, region-locked). Z-Wave is common in mid-2010s door locks, garage/gate
controllers, and sensor/alarm deployments still in production, and its security depends entirely on
which scheme a node uses:

- **S0 (legacy)** — the network key is transmitted during first-device inclusion encrypted under a
  **fixed all-zero temporary key**. Anyone who sniffs that ~short inclusion window derives the
  network key and decrypts the whole mesh offline. This is the productive Z-Wave bug.
- **S2 (mandatory for Z-Wave Plus v2 since 2017)** — ECDH commissioning with an out-of-band **DSK**
  (Device Specific Key); the network key never crosses the air in plaintext. The attack moves to
  implementation flaws and hub compromise.
- **Unauthenticated legacy nodes** — many cheap older sensors/switches accept cleartext commands and
  are trivially replayable/injectable.

High-value targets: Z-Wave door locks and garage controllers (physical access), alarm sensors
(disarm), and the controller hub (keys to the whole mesh).

**Authorization:** inclusion-triggering, injection, and hub compromise change device state and can
unlock physical entry points. Confirm the region/frequency, physical area, target nodes, and that
active sub-GHz transmission is in written scope.

## Prerequisites

- A region-correct radio: **EZ-Wave** (custom HackRF firmware, full transceiver), a HackRF with an
  open Z-Wave flowgraph (**Scapy-radio / gr-zwave**), an **Aeotec Z-Stick** as a legitimate
  controller node, or an **RTL-SDR** for passive capture only.
- `gnuradio`/`gqrx` for spectrum work, **Wireshark** with the Z-Wave dissector.
- The community **scapy-radio** Z-Wave layer for crafted frames.
- For hub pivots: SSH/host access tooling and knowledge of the hub platform (Home Assistant /
  Hubitat / SmartThings / Vera).

## The Proof Gate (read first — non-negotiable)

**A sniffed frame is not a recovered key, and "it's S0" is not exploitation.** Ground every claim in
a key you decrypted with, a node whose state you changed, or a hub credential you extracted.

**NOT a finding:**
- A passive RTL-SDR capture of encrypted Z-Wave traffic — recon, not access.
- A node identified as S0 by frame format — you must actually capture an inclusion and derive the key.
- A default home-ID guess that got no response — a miss, not a vulnerability.
- "The hub stores the key" as a general statement — you must show the extracted PSK.

**IS a finding:**
- A network key derived from a captured S0 inclusion that decrypts the mesh in Wireshark.
- A cleartext command you injected that a legacy node acted on (lock/switch/sensor).
- The Z-Wave PSK recovered from a compromised hub's plaintext storage, with the source shown.
- A demonstrated S2 implementation flaw (open inclusion window joined, or a DSK obtained physically).

If every node is S2 with a closed inclusion window and the hub is hardened, say so and pivot to
firmware/hub compromise (`offensive-iot`) rather than claiming a protocol break.

## Workflow

### Step 1 — Identify region and frequency
```
US / North America:  908.4 MHz
EU:                  868.4 MHz
ANZ / Brazil / others: region-specific (check the deployment's locale)
```
Set the radio to the correct band — a mismatched frequency silently captures nothing and reads as a
false negative.

### Step 2 — Sniff, focusing on the inclusion window
```bash
git clone https://github.com/cureHsu/EZ-Wave && cd EZ-Wave
# Continuous sniff to pcap at the region frequency
python2 waveticket.py --sniff -f 908.4e6 -o capture.pcap    # tool syntax varies by fork
wireshark capture.pcap        # apply the "zwave" display filter
```
The prize is the **inclusion phase** (controller adding a node) — that is where S0 hands over the
network key. Trigger it (factory-reset a node) or wait for legitimate inclusion, and be capturing
before it starts.

### Step 3 — Exploit the S0 flaw
```
S0 inclusion sequence:
  1. New node joins; controller sends the network key encrypted under the fixed all-zero temp key.
  2. Attacker who captured the inclusion decrypts that frame (temp key is known) -> network key.
  3. All subsequent S0 traffic on the mesh is decryptable, and valid commands can be forged.
```
Load the derived network key into the Wireshark Z-Wave dissector; the mesh history and live traffic
decrypt, and you can craft authenticated commands as any node.

### Step 4 — Analyze S2 (do not expect a free win)
```
S2 commissioning:
  - Each device has a Curve25519 keypair; inclusion uses a DSK verified out-of-band (sticker/QR).
  - The network key never traverses the air in plaintext -> no S0-style capture.
Realistic S2 attack surface:
  - Inclusion window left permanently open (controller misconfiguration).
  - DSK printed on a device sticker -> physical access yields it.
  - Firmware bugs in S2 verification; side channels on constrained ECDH implementations.
```
Report S2 findings as implementation/config issues with the concrete artifact (the open window you
joined, the DSK you read), not as "S2 broken".

### Step 5 — Replay / injection on unauthenticated legacy nodes
```python
# scapy-radio Z-Wave layer: craft a cleartext command frame for a node with no S0/S2
from scapy.all import *
load_module("gnuradio")            # scapy-radio GNURadio bridge
frame = ZWave(homeid=0x12345678, src=1, dst=<node_id>)/ZWaveSwitchBin(value=0xFF)
sendp(frame)                       # transmit via the EZ-Wave / gr-zwave sink
```
Many old sensors and basic switches accept cleartext — this unlocks doors, toggles switches, or
disarms sensors when the node enforces no security.

### Step 6 — Controller / hub pivot (T1552.001)
```bash
# The hub is a Linux device that stores the Z-Wave network key in the clear.
# Home Assistant (Z-Wave JS):
cat /config/.storage/core.config_entries 2>/dev/null | grep -i "network_key\|s2_"
find / -name "zwavejs*.json" 2>/dev/null    # keys live here on many installs
# Hubitat/Vera/SmartThings: web UI (default creds on older versions) or local backup export.
```
Compromising the hub yields the network key and command authority over every paired device — often
the fastest total-mesh takeover. See `offensive-iot` for hub firmware extraction.

## S0 vs S2 Reference

| Property | S0 (legacy) | S2 (Z-Wave Plus v2, 2017+) |
|---|---|---|
| Key exchange | Network key sent under fixed all-zero temp key at first inclusion | ECDH (Curve25519) with OOB DSK |
| Over-air key exposure | Yes — sniff inclusion, derive offline | No — key never sent in plaintext |
| Practical break | Capture inclusion -> full mesh decrypt | Implementation/config only (open window, DSK sticker) |
| Where it lives | Pre-2017 nodes, S0-only devices on mixed meshes | Modern locks/sensors, mandatory for Plus v2 |
| Defender tell | S0 node left on an S2-capable network | Inclusion-window-open visible in hub UI |

## Validation Gate (before reporting)

1. **What did you actually do?** A network key derived from a captured S0 inclusion (with decrypted
   traffic), a cleartext command a node acted on, an extracted hub PSK, or a demonstrated S2
   config/implementation flaw. A passive capture or a format guess is not a finding.
2. **What does the victim lose?** Physical entry (lock/garage), alarm integrity (sensor disarm), or
   the whole mesh (hub PSK). State the concrete impact and severity — a decrypted temperature sensor
   is not an unlocked door.
3. **Reproducible in scope?** Region/frequency and node IDs are as recorded, the key was genuinely
   derived (not assumed), and a second operator can repeat it from these steps.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Inclusion** | Z-Wave commissioning — a controller adding a node; where S0 leaks the network key |
| **S0** | Legacy scheme; network key sent under a fixed all-zero temporary key -> sniffable |
| **S2** | Modern scheme; ECDH commissioning with an out-of-band DSK; no over-air key |
| **DSK** | Device Specific Key, printed on a sticker/QR; the OOB secret that authenticates S2 inclusion |
| **Home ID** | 32-bit network identifier addressing a Z-Wave mesh |
| **Controller/hub** | The Linux device holding the network key in plaintext — the pivot to full control |

## Tools & Systems

- **EZ-Wave (HackRF firmware)** — full sub-GHz Z-Wave transceiver for sniff and inject
- **Scapy-radio / gr-zwave** — GNU Radio flowgraph + scapy layer for crafted frames
- **RTL-SDR** — cheap passive capture (RX only) for inclusion sniffing
- **Aeotec Z-Stick** — a legitimate controller node for interaction/testing
- **Wireshark (Z-Wave dissector)** — decrypt with the derived network key and read commands
- **Hub host access** — extract the plaintext network key for a total-mesh pivot

## Common Pitfalls

- **Wrong region frequency.** 908 vs 868 MHz mismatch captures nothing and looks like "no traffic" —
  confirm the locale first.
- **Missing the inclusion window.** S0 leaks only during commissioning; if you are not already
  capturing when a node joins, you get only encrypted traffic.
- **Calling S2 broken.** S2 does not leak the key over air — report only the concrete config/impl
  artifact you actually obtained.
- **Home-ID brute expectations.** Default home-ID/key brute hits essentially only lab/default gear;
  it is not a production attack.
- **Bricking or unlocking live devices.** Injection against locks/garage controllers has physical
  consequences — keep it scoped and expect it to be noticed.
- **Overlooking the hub.** The fastest path is often the controller's plaintext key store, not the
  RF — enumerate the hub early.

## Related Skills & Chains

- **offensive-zigbee-thread-matter** — the 2.4 GHz smart-home mesh sibling; mixed homes run both, so
  enumerate Z-Wave and 802.15.4 together.
- **offensive-iot** — hub/device firmware extraction to recover the network key or DSK when the RF
  path stalls; the primary chain for Step 6.
- **offensive-lorawan-sub-ghz** — the broader sub-GHz toolkit (HackRF/RTL-SDR, URH) for signal
  reversing when the Z-Wave dissector is not enough.
- **offensive-bluetooth-ble** — many Z-Wave hubs also expose BLE setup; pivot there for hub onboarding
  attacks.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public research
(Fouladi & Ghanoun "Honey, I'm Home!!" Black Hat 2013; Hall/EZ-Wave S0 analysis; Silicon Labs S2
Security whitepapers) and the Z-Wave Alliance specifications.*
