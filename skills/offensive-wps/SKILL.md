---
name: offensive-wps
description: 'Attacks Wi-Fi Protected Setup (WPS) on SOHO/consumer routers, where an 8-digit
  PIN is exchanged for the full WPA PSK. Covers WPS discovery with wash, the offline Pixie
  Dust attack (recovers the PIN in seconds against chipsets with weak nonce generation —
  Ralink, Realtek, older Broadcom, some MediaTek — via reaver -K or bully -d + pixiewps),
  online PIN brute-force with reaver/bully across the split 4+3 digit keyspace (11,000
  effective PINs), lockout detection and wait-out/reboot handling, vendor PIN-prediction
  (WPSPIN / MAC-derived defaults), and PIN-to-PSK derivation from the M7 message. Encodes the
  honesty gate: a recovered PIN is only a finding once it yields the PSK, and a locked/patched
  AP is not brute-forceable — say so. Use when a target SOHO router exposes WPS (still common
  and often on by default a decade after the flaws were published). Activates for wash, reaver,
  bully, pixiewps, WPS PIN, and Pixie Dust.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- WPS
- pixie-dust
- reaver
- bully
- pixiewps
- wireless
- PIN-brute
- wash
- ATT&CK-T1110.001
- ATT&CK-T1110.002
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1110.001
- T1110.002
related_skills:
- offensive-wifi-recon
- offensive-wpa2-psk
- offensive-wifi
- offensive-deauth-disassoc
---
# Offensive: WPS PIN Attacks

## When to Use

Use this skill when an in-scope SOHO/consumer AP exposes **WPS** (Wi-Fi Protected Setup). WPS
turns an 8-digit PIN into the full WPA PSK via the registration (M1–M8) exchange. The PIN
splits into a 4-digit half + a 3-digit half (the 8th digit is a checksum), collapsing the
keyspace from 10^8 to ~11,000 online attempts — and on chipsets with weak nonce generation,
the **offline Pixie Dust** attack recovers the PIN in seconds from a single exchange, with no
online guessing at all.

High-value targets: ISP-supplied and retail routers (D-Link, TP-Link, Belkin, TRENDnet,
Edimax, older Netgear) where WPS is on by default and never disabled — extremely common more
than a decade after Bongard published Pixie Dust in 2014. If WPS is disabled, locked, or the
chipset is patched, this path is dead; fall back to `offensive-wpa2-psk`.

**Authorization:** online PIN brute and even Pixie Dust involve associating to a router you do
not own, and brute can lock or destabilize consumer APs. Confirm the BSSID and the technique
(especially any AP reboot to clear a lockout) are in written scope.

## Prerequisites

- A monitor-mode + injection adapter and the target BSSID/channel (from `offensive-wifi-recon`).
- `reaver` (t6x fork) with `pixiewps`, and/or `bully`; `wash` for discovery.
- Optional `WPSPIN` / `wpspin` for vendor PIN prediction.
- Patience and time budget for the online-brute fallback.

## The WPS Gate (read first — non-negotiable)

Grounding discipline: **a PIN is not the network, and a locked AP is not brute-forceable.**
The finding is the recovered **PSK**, and the technique only applies where WPS is actually
open and vulnerable.

**NOT a result:**
- `wash` listing an AP with WPS enabled — that is exposure, not a break.
- A recovered PIN with no PSK derived — reaver/bully derive the PSK from M7 on success; if you
  only have a PIN, finish the exchange.
- A "Pixie Dust attempt" against a patched chipset that never returns a PIN.

**IS a result:**
- A PIN recovered (Pixie Dust or brute) *and* the PSK it yields (shown from the M7 message),
  confirmed by associating with that PSK.

If the AP is locked (WPS `Locked: Yes`), patched, or brute never completes, report "WPS
present but not exploitable" — do not imply a break that did not happen. Prefer Pixie Dust; it
is instantaneous and effectively undetectable when it works.

## Workflow

### Step 1 — Set up and discover WPS APs
```bash
sudo airmon-ng check kill && sudo airmon-ng start wlan0
sudo wash -i wlan0mon
# columns: WPS version (1.0/2.0), Locked (Yes/No), Configured, Vendor
```
`Locked: No` and a vulnerable-looking vendor/chipset are the green light. WPS 2.0 adds lockout,
but many consumer APs implement it as a brief 60-second lock — noted for Step 3.

### Step 2 — Pixie Dust first (offline, instantaneous when it works)
```bash
# reaver with Pixie Dust (-K 1 invokes pixiewps on the captured M1-M4 nonces)
sudo reaver -i wlan0mon -b AA:BB:CC:DD:EE:FF -c 6 -K 1 -vvv
# bully alternative:
sudo bully -b AA:BB:CC:DD:EE:FF -d -v 3 wlan0mon
```
On success the tools print the PIN, the derived PSK, and the SSID:
```
[Pixie-Dust] WPS PIN: 12345670
[Pixie-Dust] WPA PSK: 'ActualPasswordHere'
[Pixie-Dust] AP SSID: HomeWiFi
```
The PIN yields the PSK directly via M7 — no separate PSK cracking needed.

### Step 3 — Online PIN brute (fallback when Pixie Dust fails)
```bash
sudo reaver -i wlan0mon -b AA:BB:CC:DD:EE:FF -c 6 \
  -L -N -d 15 -t 30 -T .5 -r 3:30 -vv
# -L ignore lockouts   -N no NACK   -d 15 delay/attempt   -t 30 recv timeout
# -T .5 M5/M7 timeout  -r 3:30 pause 30s every 3 attempts (lockout-friendly)
```
Detect lockout: the AP stops answering EAPOL-Start, or `wash` shows `Locked: Yes`. Handle it by
waiting out the auto-unlock (60–600 s; tune `-r`), spreading attempts across low-traffic hours,
or — only if authorized for the disruption — rebooting the AP to reset state.

### Step 4 — Vendor PIN prediction (shortcut before full brute)
```bash
# Some vendors derive the WPS PIN from the BSSID/serial — try predicted PINs first:
wpspin AA:BB:CC:DD:EE:FF | head -10
# feed a candidate PIN straight to reaver:
sudo reaver -i wlan0mon -b AA:BB:CC:DD:EE:FF -c 6 -p 12345670 -vv
```
High hit rate on certain Belkin, ZyXEL, and Linksys models.

### Step 5 — Derive/confirm the PSK
reaver and bully print the PSK from the M7 message automatically on a successful PIN. Confirm
by associating with the recovered PSK (or hand off to `offensive-wpa2-psk` to validate the key
against captured traffic).

## Chipset & Timing Reference

| Chipset family | Pixie Dust | Notes |
|----------------|-----------|-------|
| Ralink (RT) | Vulnerable | Many older D-Link, TP-Link, Edimax |
| Realtek (RTL8xxx) | Vulnerable | Many TRENDnet, Belkin |
| Broadcom (older fw) | Often vulnerable | Specific model + firmware revs |
| MediaTek | Mixed | Rev-dependent — test |
| Atheros | Mostly patched | Pixie Dust usually fails; consider brute |

| Online brute cost | Estimate |
|-------------------|----------|
| Effective keyspace | ~11,000 PINs (4+3 split, checksum-fixed) |
| Best case (no lockout) | ~4 hours |
| Realistic | 12–24 hours |
| With lockout policy | 5–20x longer — Pixie Dust beats this by minutes when it works |

## Validation Gate (before reporting)

1. **What did you actually recover?** The WPS PIN **and** the PSK it derives (show reaver/bully
   output), confirmed by associating with that PSK. A `wash` listing or a bare PIN is not a
   completed finding.
2. **What does the victim lose?** The WPS PIN permanently yields the WPA PSK — full network
   access that survives a passphrase change until WPS is disabled (many APs keep the same PIN).
   Note the reachable LAN in scope.
3. **Reproducible in scope?** The AP is live and unlocked, the same attack recovers the same
   PIN/PSK, and a second operator can associate with it — within the authorized BSSID/area list.

## Key Concepts

| Term | Definition |
|------|-----------|
| **WPS** | Wi-Fi Protected Setup — PIN/PBC onboarding that maps an 8-digit PIN to the WPA PSK |
| **Pixie Dust** | Offline attack recovering the PIN from weak M1–M4 nonce generation (via pixiewps) |
| **4+3 split** | The PIN is validated in two halves, cutting online guesses to ~11,000 |
| **Lockout** | AP disabling WPS after failed PINs; WPS 2.0's defense, often just a short timer |
| **PBC** | Push-Button Config — a ~120s PIN-less pairing window after the AP button is pressed |
| **M7 message** | The registration message that carries the encrypted PSK, decrypted once the PIN is known |

## Tools & Systems

- **wash** — WPS discovery: version, lock status, configured state, vendor
- **reaver (t6x fork)** — Pixie Dust (`-K`) and online PIN brute; derives the PSK on success
- **bully** — alternative reaver-class engine (`-d` Pixie Dust); prints PSK on success
- **pixiewps** — the offline PIN computation engine invoked by reaver/bully
- **WPSPIN / wpspin** — vendor PIN prediction from the BSSID
- **aircrack-ng suite** — monitor-mode setup and channel/BSSID recon feeding the attack

## Common Pitfalls

- **Stopping at "WPS enabled."** Exposure is not a break — you must recover the PIN and the PSK.
- **Brute-forcing a locked AP.** Failed PINs flip `Locked: Yes`; detect it and wait out the
  timer instead of hammering (which some APs handle by locking harder).
- **Ignoring Pixie Dust and grinding an online brute.** Always try Pixie Dust first — seconds
  vs. many hours, and undetectable when it lands.
- **Skipping vendor PIN prediction.** A predicted PIN can win in one attempt on known models
  before you ever start a brute.
- **Rebooting the AP without authorization.** Clearing a lockout by reboot is a disruption —
  only do it if the ROE permits.
- **Assuming a PIN change fixes it.** Many routers keep a static WPS PIN; the recovered PIN
  keeps yielding the PSK until WPS is disabled outright.

## Related Skills & Chains

- **offensive-wifi-recon** — supplies the BSSID/channel and (with `--wps`) the WPS state.
- **offensive-wpa2-psk** — the fallback when WPS is locked/patched, and the place to validate
  the WPS-derived PSK against captured traffic.
- **offensive-wifi** — the umbrella that routes WPS-exposed SOHO gear to this skill.
- **offensive-deauth-disassoc** — occasionally used to shake a client and confirm the recovered
  PSK by observing a fresh association.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public
research (Dominique Bongard's 2014 Pixie Dust disclosure, wiire-a/pixiewps, the t6x reaver
fork) and the Wi-Fi Alliance WPS 2.0 specification.*
