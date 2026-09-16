---
name: offensive-bluetooth-classic
description: 'Attacks Bluetooth Classic (BR/EDR) on the legacy hardware where it survives — car
  kits, industrial sensors, audio accessories, older medical and enterprise gear. Covers device
  discovery (hcitool inq, bluetoothctl, redfang address brute for non-discoverable radios), SDP
  service enumeration (sdptool), profile abuse (unauthenticated SPP serial/debug ports, HFP/HSP
  call-audio eavesdrop, OBEX push/FTP on legacy stacks, HID keystroke-injection spoofing), the
  KNOB key-negotiation downgrade (CVE-2019-9506) that forces a 1-byte entropy link key, the
  BlueBorne stack-overflow family (CVE-2017-1000251 et al.) against unpatched BlueZ/Android/Windows,
  and internalblue firmware instrumentation on Broadcom/Cypress chips. Use when in-scope devices
  speak Bluetooth Classic (BR/EDR, often Bluetooth <=4.x) rather than BLE. Activates for BR/EDR,
  SDP, RFCOMM, SPP, HFP, KNOB, BlueBorne, internalblue, sdptool, and rfcomm bind.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- bluetooth-classic
- br-edr
- sdp
- rfcomm
- knob
- blueborne
- internalblue
- hid-injection
- ATT&CK-T1557
- ATT&CK-T1040
- ATT&CK-T1600
- ATT&CK-T1200
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1557
- T1040
- T1600
- T1200
related_skills:
- offensive-bluetooth-ble
- offensive-iot
- offensive-network-attacks
- offensive-mobile
---
# Offensive: Bluetooth Classic (BR/EDR) Attacks

## When to Use

Use this skill when in-scope hardware speaks **Bluetooth Classic (BR/EDR)** rather than BLE. Classic
is older and less-attacked today, but it persists in car infotainment/hands-free kits, industrial
sensors and HMIs, audio accessories, point-of-sale peripherals, and legacy medical/enterprise gear —
exactly the population with slow patch cadence.

The historic phone attacks (BlueSnarf, BlueBug) are extinct on modern devices. What remains live:

- **Unauthenticated profile abuse** — especially SPP (a raw serial/debug tunnel) and HFP/HSP (call
  audio) exposed without pairing or with a weak/default PIN.
- **KNOB (CVE-2019-9506)** — a link-layer downgrade forcing 1 byte of key entropy, making the link
  key brute-forceable, viable against unpatched (mostly pre-2019 Broadcom/Cypress) stacks.
- **BlueBorne** — a family of memory-corruption bugs across BlueZ/Android/Windows/iOS, patched on
  mainstream OSes but common on unpatched embedded Linux.

**Authorization:** discovery, re-pairing, and audio/HID injection are all active and can disrupt a
live device (a paired headset, a car in use). Confirm the device address, physical area, and that
active BR/EDR testing is in written scope.

## Prerequisites

- A BR/EDR adapter (built-in or a USB Bluetooth 4.0+ dongle) with `bluez`: `hciconfig`, `hcitool`,
  `bluetoothctl`, `sdptool`, `rfcomm`.
- `redfang` for non-discoverable address brute (slow), `screen`/`minicom` for SPP interaction.
- For KNOB / low-level work: **internalblue** and a supported Broadcom/Cypress chip (e.g. a Nexus 5,
  Raspberry Pi 3/4 built-in, or a CYW20735 eval board).
- For BlueBorne triage: Armis's `blueborne` scanner and the target's stack/patch level.

## The Proof Gate (read first — non-negotiable)

**Seeing a service is not abusing it, and a CVE match is not exploitation.** Ground every claim in a
recovered artifact or a state change.

**NOT a finding:**
- An `sdptool browse` listing — that is discovery; devices advertise their profiles.
- A device whose chipset/firmware *maps* to KNOB or BlueBorne by version. Silent backports exist.
- "internalblue can log keys" as a capability statement — you must show the negotiated weak key.
- A discoverable device responding to inquiry — that is Bluetooth working, not a vulnerability.

**IS a finding:**
- An SPP/RFCOMM session to a debug/CLI channel that requires no pairing, with the interaction shown.
- A KNOB run where the link negotiated 1-byte entropy and you recovered/brute-forced the key.
- A BlueBorne scanner + demonstrated crash/leak against the specific unpatched target.
- Successful HID registration + a keystroke landing on an unattended paired host, demonstrated.
- Captured call audio from an HFP/HSP peer you re-paired to.

If the device pairs with LE-SC-equivalent strength (Secure Simple Pairing, numeric comparison) and
exposes no unauthenticated profile, say so and pivot to firmware (`offensive-iot`).

## Workflow

### Step 1 — Discovery (including non-discoverable radios)
```bash
sudo hciconfig hci0 up
sudo hcitool inq                      # inquiry: address + clock + class
sudo hcitool scan --length=12         # 12-second name scan

bluetoothctl
> scan on
> devices                             # discoverable devices

# Non-discoverable devices need an address brute over a known OUI prefix (very slow)
sudo redfang -r 00:1A:7D:00:00:00-00:1A:7D:FF:FF:FF
```
Read the class-of-device from `hcitool inq` to bucket the target (phone / audio / peripheral / PC).

### Step 2 — Service enumeration over SDP
```bash
sdptool browse AA:BB:CC:DD:EE:FF
sdptool records AA:BB:CC:DD:EE:FF     # full record incl. RFCOMM channel numbers
```
Note the RFCOMM **channel** for each profile — you need it to connect. Map each service to its abuse.

### Step 3 — SPP / RFCOMM abuse (the industrial/IoT sweet spot)
```bash
# Bind the SPP service (channel from sdptool, often 1) to a virtual serial port
sudo rfcomm bind /dev/rfcomm0 AA:BB:CC:DD:EE:FF 1
sudo screen /dev/rfcomm0 115200       # or 9600 — match the device
# Interact with the exposed CLI / debug menu; look for unauthenticated config or shell
sudo rfcomm release /dev/rfcomm0      # clean up
```
Many embedded devices expose a maintenance shell over SPP with no auth — a full compromise primitive.

### Step 4 — KNOB downgrade test (CVE-2019-9506)
```bash
git clone https://github.com/seemoo-lab/internalblue && cd internalblue
pip install .
internalblue
# Patch the local firmware to accept 1-byte key-entropy negotiation, then (re)pair the target:
> log keys
# Observe the negotiated entropy; 1 byte => link key brute-forceable offline
```
KNOB is a negotiation flaw between two devices — you force minimal entropy, then brute the key. It
lands on unpatched (largely pre-2019 Broadcom/Cypress) chipsets, embedded automotive stacks, and
cheap audio gear.

### Step 5 — BlueBorne patch-level triage
```bash
git clone https://github.com/ArmisSecurity/blueborne && cd blueborne
python2 blueborne_scanner.py -t AA:BB:CC:DD:EE:FF
# Reports likely-vulnerable stack version; confirm with a controlled crash/leak PoC on unpatched gear
```
Treat the scanner as triage; a real finding is a demonstrated crash/info-leak against the specific
in-scope unpatched device.

### Step 6 — HID spoofing and audio eavesdrop (post-pairing)
```bash
# If pairing succeeds (Just Works / weak PIN / KNOB), register as a HID keyboard for injection
sudo hciconfig hci0 class 0x0025c0    # peripheral/keyboard class
sudo sdptool add --channel=3 HID
# Craft an HID keyboard descriptor and send keystrokes to the paired, unattended host.

# HFP/HSP: after (re)pairing to a headset target, become the audio peer and capture the call
```
Show the keystroke landing or the audio captured — the demonstrated effect, not the setup.

## Profile Abuse Reference

| Profile | UUID | Channel | Attack |
|---|---|---|---|
| Serial Port (SPP) | 0x1101 | RFCOMM | Unauthenticated debug/CLI tunnel — often full control |
| Headset / Hands-Free (HSP/HFP) | 0x1108 / 0x111E | RFCOMM/SCO | Eavesdrop active call audio after re-pair |
| OBEX Object Push (OPP) | 0x1105 | RFCOMM | Legacy BlueSnarf/BlueBug (mostly extinct) |
| OBEX File Transfer (FTP) | 0x1106 | RFCOMM | Browse/write filesystem on old devices |
| Human Interface Device (HID) | 0x1124 | L2CAP | Keyboard/mouse impersonation, keystroke injection |
| Audio Sink/Source (A2DP) | 0x110B / 0x110A | L2CAP | Audio injection / eavesdrop |

## Validation Gate (before reporting)

1. **What did you actually do?** A no-auth SPP shell (show the interaction), a KNOB-negotiated 1-byte
   key you recovered, a demonstrated BlueBorne crash/leak, a landed HID keystroke, or captured HFP
   audio. An SDP listing or a version match is not a finding.
2. **What does the victim lose?** Device control (SPP shell, HID injection), confidentiality (call
   audio, filesystem), or link secrecy (KNOB key). State the concrete impact and severity, not
   "Bluetooth is insecure".
3. **Reproducible in scope?** The exact device + chipset/firmware reproduces it, the pairing/PIN
   state is as recorded, and a second operator can repeat it from these steps.

## Key Concepts

| Term | Definition |
|------|-----------|
| **BR/EDR** | Basic Rate / Enhanced Data Rate — the Bluetooth Classic physical/link layer |
| **SDP** | Service Discovery Protocol — how a device advertises its profiles and RFCOMM channels |
| **RFCOMM** | Serial-cable emulation over L2CAP; carries SPP, HFP, OBEX |
| **KNOB** | CVE-2019-9506 entropy-negotiation downgrade to a 1-byte, brute-forceable link key |
| **BlueBorne** | 2017 family of BR/EDR stack memory-corruption bugs (BlueZ/Android/Win/iOS) |
| **internalblue** | Firmware-instrumentation framework for Broadcom/Cypress Bluetooth chips |

## Tools & Systems

- **hcitool / bluetoothctl / hciconfig** — discovery, inquiry, and adapter/class control
- **redfang** — brute-force address discovery for non-discoverable devices
- **sdptool** — service enumeration and RFCOMM channel mapping
- **rfcomm + screen/minicom** — SPP serial-port abuse
- **internalblue** — KNOB entropy-downgrade and low-level chip instrumentation
- **blueborne scanner** — BlueBorne patch-level triage against unpatched stacks

## Common Pitfalls

- **Reporting off a chipset-to-CVE map.** KNOB/BlueBorne fixes are backported silently — only a
  demonstrated weak key or crash counts.
- **Confusing discoverability with exploitability.** A device answering inquiry is normal; the bug is
  an unauthenticated profile or a downgradable link.
- **redfang expectations.** Brute over a full OUI takes hours; scope a narrow prefix or rely on
  triggering discoverable mode.
- **Assuming SPP means shell.** Some SPP endpoints are inert telemetry — interact and confirm before
  claiming control.
- **Disrupting a live device.** Re-pairing a car kit or headset in use is intrusive and noticeable;
  time it and keep it in scope.
- **Mislabeling KNOB as key recovery from thin air.** KNOB forces weak entropy that you then brute —
  state the mechanism, don't imply the PIN fell out for free.

## Related Skills & Chains

- **offensive-bluetooth-ble** — the LE sibling; dual-mode devices expose both radios, so enumerate
  GATT and SDP together.
- **offensive-iot** — firmware extraction to recover the SPP command set, a hardcoded PIN, or the
  link key when the on-air path stalls.
- **offensive-network-attacks** — an SPP debug shell or HID injection often becomes a foothold onto
  the wired/host network; pivot there.
- **offensive-mobile** — for phone targets, pair BR/EDR findings with companion-app and OS-level
  analysis.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public research
(Antonioli, Tippenhauer & Rasmussen, "The KNOB is Broken", USENIX Security 2019; Armis "BlueBorne",
2017; SEEMOO Lab internalblue) and the Bluetooth Core Specification Vol 2 (BR/EDR Controller).*
