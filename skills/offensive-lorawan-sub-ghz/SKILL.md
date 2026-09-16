---
name: offensive-lorawan-sub-ghz
description: 'Attacks LoRaWAN and the wider unlicensed sub-GHz ISM bands (315 / 433 / 868 / 915 MHz).
  For LoRaWAN: OTAA join capture and AppKey-driven session-key recovery, ABP pre-shared-key reuse,
  frame-counter replay on 1.0.x stacks, and downlink injection with NwkSKey/AppSKey, using HackRF /
  LimeSDR / a RAK or Heltec gateway feeding ChirpStack. For proprietary sub-GHz: capture-and-replay
  of fixed-code garage/gate remotes and doorbells, KeeLoq rolling-code analysis (RollingPwn), TPMS
  spoofing, smart-plug/weather-sensor decode, and blind protocol reconstruction with Inspectrum,
  Universal Radio Hacker (URH), rtl_433, and Flipper Zero / YARD Stick One. Use for LoRaWAN
  deployments (smart cities, asset tracking, industrial telemetry) or any 315/433/868/915 MHz device
  (garage openers, doorbells, IoT sensors, RC gear). Activates for LoRaWAN, OTAA, ABP, AppKey,
  NwkSKey, frame counter, KeeLoq, TPMS, rtl_433, HackRF, and URH.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- lorawan
- sub-ghz
- otaa
- abp
- keeloq
- tpms
- rtl_433
- urh
- hackrf
- ATT&CK-T1557
- ATT&CK-T1040
- ATT&CK-T1200
- ATT&CK-T1552.001
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1557
- T1040
- T1200
- T1552.001
related_skills:
- offensive-z-wave
- offensive-iot
- offensive-zigbee-thread-matter
- offensive-bluetooth-ble
---
# Offensive: LoRaWAN & Sub-GHz Attacks

## When to Use

Use this skill for two related target classes in the unlicensed sub-GHz bands:

- **LoRaWAN** — long-range, low-bitrate IoT (smart cities, asset tracking, utility metering,
  industrial telemetry) over LoRa chirp-spread-spectrum with a MAC layer. Security hinges on the
  root **AppKey** and the derived session keys (**NwkSKey**, **AppSKey**), and on the activation
  method: **OTAA** (keys derived per-join) vs **ABP** (keys pre-flashed — the weaker, replayable one).
- **Proprietary sub-GHz** — the 315 / 433 / 868 / 915 MHz ISM devices with weak or no crypto: garage
  and gate remotes, doorbells, smart plugs, weather stations, TPMS sensors, and RC equipment. Most
  are fixed-code (capture once, replay forever) or use broken rolling codes (KeeLoq).

High-value targets: LoRaWAN networks moving actuator/control traffic or reusing ABP keys across a
fleet; garage/gate remotes and TPMS on the proprietary side.

**Authorization:** transmitting in these bands is regulated, and replay/injection changes real-world
state (a gate opens, a TPMS alert fires). Confirm the exact frequencies, devices, physical area, and
that active transmission (not just RX) is in written scope. RX-only recon is far lower risk than TX.

## Prerequisites

- SDR hardware sized to the job: **RTL-SDR** (RX only, cheap recon), **HackRF One** (RX/TX 1 MHz-6 GHz),
  **LimeSDR/BladeRF** (higher fidelity for LoRa), **YARD Stick One** (targeted sub-GHz TX), or a
  **Flipper Zero** (quick fixed-code capture/replay).
- For LoRaWAN: a standards-compliant gateway (**RAK** / **Heltec**) feeding **ChirpStack**, or a
  HackRF + LoRa PHY decoder.
- Signal tooling: **rtl_433** (auto-decode known devices), **gqrx** (spectrum), **Inspectrum** and
  **Universal Radio Hacker (URH)** (visual demod + protocol reconstruction).
- For key recovery: device firmware extraction (`offensive-iot`) to pull AppKey/ABP keys.

## The Proof Gate (read first — non-negotiable)

**A capture is not a compromise, and a decoded packet is not a key.** Ground every claim in a replay
that actuated something, a key you recovered, or an injected frame the target processed.

**NOT a finding:**
- An `.iq` capture or an rtl_433 decode of a sensor — recon; the device did nothing you caused.
- "LoRaWAN uses ABP" — a design fact; you must show reused keys or a successful replay/inject.
- A KeeLoq capture without the manufacturer key or a predicted next-code — an encrypted blob.
- A frame counter observed — metadata, not a replay.

**IS a finding:**
- A fixed-code remote you captured and replayed to actuate the device (gate/garage), demonstrated.
- LoRaWAN session keys recovered (AppKey from firmware decrypting a Join-Accept, or reused ABP keys)
  and a decrypted uplink or an injected downlink the device acted on.
- A frame-counter replay a 1.0.x server accepted as fresh.
- A KeeLoq next-valid-code you predicted (manufacturer key + captured codes) and used.
- A TPMS spoof the target vehicle system displayed/acted on.

If LoRaWAN is 1.1 with per-join OTAA keys and strict frame counters, and sub-GHz devices use sound
rolling codes, say so and pivot to firmware key extraction rather than claiming an RF break.

## Workflow

### Step 1 — Identify band, modulation, and protocol
```bash
rtl_433 -f 433.92M -A            # auto-decode + report modulation of known 433 MHz devices
rtl_433 -f 915M -F json          # 915 MHz, JSON out (US ISM / TPMS / sensors)
gqrx                             # visual spectrum: find active center freq and bandwidth
```
Distinguish LoRa (wideband chirp) from simple OOK/FSK (narrowband bursts) — they need different
capture and decode paths.

### Step 2 (LoRaWAN) — Capture joins and uplinks
```bash
# Standards-compliant path: run a RAK/Heltec gateway into ChirpStack as a passive sniffer
# Raw SDR path: capture IQ at the region center frequency (EU 868.1 / US 903.9 uplink, etc.)
hackrf_transfer -r lorawan.iq -f 868100000 -s 1000000 -n 60000000
# Decode LoRa PHY (e.g. gr-lora / LoRaMac-node stack) to recover MAC frames
```
Catch the **Join-Request / Join-Accept** (OTAA) — that exchange plus the AppKey yields the session
keys.

### Step 3 (LoRaWAN) — Recover keys and act
```bash
# OTAA: extract the root AppKey from device firmware (see offensive-iot: chip dump / debug port)
#   then decrypt the captured Join-Accept -> NwkSKey + AppSKey -> decrypt/inject session traffic.
# ABP: pull the pre-flashed NwkSKey + AppSKey + DevAddr from firmware or config.
# With NwkSKey + AppSKey + DevAddr, decode uplinks and craft downlinks:
git clone https://github.com/JiapengLi/lorawan-parser && cd lorawan-parser
./lwp -k <NwkSKey> -a <AppSKey> parse <captured_phypayload_hex>
```
Common ABP flaws to check: the same keys reused across a whole fleet, and no frame-counter rollover
protection (replay any historical uplink). Injected downlinks with valid keys push config changes or
commands to devices.

### Step 4 (LoRaWAN) — Frame-counter replay
```bash
# LoRaWAN 1.0.x stacks that don't enforce strict monotonic counters accept a replayed uplink
# as fresh. Re-transmit a captured, validly-MIC'd uplink and confirm the server processed it.
```
This is a real availability/integrity issue on lax 1.0.x deployments; confirm acceptance, don't
assume it.

### Step 5 (Sub-GHz) — Capture, decode, and replay
```bash
# Capture the transmission (press the remote / trigger the sensor while capturing)
hackrf_transfer -r remote.iq -f 433920000 -s 8000000 -n 80000000
# Visualize + demodulate: identify OOK vs FSK, symbol rate, and bit pattern
inspectrum remote.iq             # or: urh  (Universal Radio Hacker, full RE workflow)
# Replay the captured signal to actuate a fixed-code device
hackrf_transfer -t remote.iq -f 433920000 -s 8000000
# Flipper Zero equivalent: Sub-GHz -> Read -> Save -> Send
```

### Step 6 (Sub-GHz) — Rolling code, TPMS, and blind reconstruction
```bash
# KeeLoq: with a leaked manufacturer key + captured codes, predict the next valid rolling code
git clone https://github.com/AndrewMohawk/RollingPwn      # rolling-code research tooling
# TPMS: capture legitimate sensor frames, then synthesize crafted low-pressure alerts
rtl_433 -f 315M -F json | grep -i TPMS                    # 315 MHz (US) / 433 MHz (EU) TPMS
# Unknown protocol: URH walks raw IQ -> modulation -> symbols -> bits -> packet structure
urh
```
Modern KeeLoq (last ~5 years) rotated manufacturer keys, but legacy garage/industrial gear is in
scope. Fixed-code devices remain trivially replayable.

## Attack-Class Reference

| Target class | Crypto state | Attack |
|---|---|---|
| LoRaWAN OTAA 1.0.x | Session keys derived from AppKey | Extract AppKey (firmware) -> decrypt Join-Accept -> full session |
| LoRaWAN ABP | Pre-flashed NwkSKey/AppSKey | Key reuse across fleet; frame-counter replay; downlink inject |
| LoRaWAN 1.1 OTAA | Split NwkKey/AppKey, strict counters | Hardened — pivot to firmware key extraction |
| Fixed-code sub-GHz | None (same packet every press) | Capture once, replay forever |
| KeeLoq rolling code | 32-bit cipher, manufacturer key | Leaked mfr key + captures -> predict next code |
| TPMS | None (broadcast, unauthenticated) | Spoof pressure alerts / denial-of-trust |

## Validation Gate (before reporting)

1. **What did you actually do?** A replay that actuated the device, recovered LoRaWAN session keys
   with a decrypted uplink or accepted injected downlink, an accepted frame-counter replay, a
   predicted KeeLoq code used, or a TPMS spoof the system acted on. A capture or a decode alone is
   not a finding.
2. **What does the victim lose?** Physical access (gate/garage), control/integrity (LoRaWAN downlink
   commands, spoofed telemetry), or confidentiality (decrypted session). State the concrete impact —
   a decoded weather sensor is not an opened gate.
3. **Reproducible in scope?** Frequency, modulation, and keys are as recorded, keys were genuinely
   recovered (not assumed), and a second operator can repeat it from these steps.

## Key Concepts

| Term | Definition |
|------|-----------|
| **OTAA** | Over-the-Air Activation — LoRaWAN derives NwkSKey/AppSKey per join from the root AppKey |
| **ABP** | Activation By Personalization — session keys pre-flashed; weaker, replay-prone |
| **AppKey / NwkSKey / AppSKey** | LoRaWAN root key and the derived network/application session keys |
| **Frame counter** | Per-device sequence number; lax 1.0.x enforcement enables replay |
| **KeeLoq** | 32-bit rolling-code cipher with a manufacturer key; broken via leaked keys |
| **Fixed code** | A remote that sends the identical packet each press — trivially replayable |

## Tools & Systems

- **rtl_433** — auto-decode hundreds of known 315/433/868/915 MHz devices; first triage step
- **HackRF / LimeSDR / BladeRF / YARD Stick One** — RX/TX SDR for capture, replay, and injection
- **RAK/Heltec gateway + ChirpStack** — standards-compliant LoRaWAN capture
- **Inspectrum / Universal Radio Hacker (URH)** — visual demodulation and blind protocol reversing
- **lorawan-parser / gr-lora** — decode LoRaWAN MAC frames with recovered keys
- **RollingPwn / Flipper Zero** — rolling-code research and quick fixed-code capture/replay

## Common Pitfalls

- **Calling a capture an attack.** rtl_433 decoding a sensor is recon; the finding is a replay that
  actuated something or a key you recovered.
- **Assuming ABP key reuse.** Verify the fleet actually shares keys before reporting it — some vendors
  provision per-device.
- **KeeLoq without the manufacturer key.** A rolling-code capture alone is useless; you need the
  leaked key or a next-code prediction to claim a break.
- **Transmitting out of scope/band.** Sub-GHz TX is regulated and actuates real devices — RX-only
  until active TX is explicitly authorized.
- **Confusing LoRa with LoRaWAN.** LoRa is the PHY; LoRaWAN is the MAC/crypto. Decoding chirps is not
  breaking the network keys.
- **Ignoring firmware.** The AppKey/ABP keys usually live in device firmware — extraction
  (offensive-iot) is often the real pivot, not the RF.

## Related Skills & Chains

- **offensive-iot** — firmware/chip extraction to recover the LoRaWAN AppKey or ABP keys, and the
  KeeLoq manufacturer key; the primary chain for Steps 3 and 6.
- **offensive-z-wave** — the sibling sub-GHz smart-home mesh; shares the HackRF/RTL-SDR toolchain and
  often the same physical deployment.
- **offensive-zigbee-thread-matter** — 802.15.4 sensor networks frequently pair with LoRaWAN backhaul
  in industrial/building deployments.
- **offensive-bluetooth-ble** — many sub-GHz devices commission or configure over BLE; pivot there for
  the setup channel.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public research
(Yang et al. LoRaWAN security analyses, Indesteege et al. KeeLoq cryptanalysis, the rtl_433 and
Universal Radio Hacker projects) and the LoRa Alliance LoRaWAN specifications.*
