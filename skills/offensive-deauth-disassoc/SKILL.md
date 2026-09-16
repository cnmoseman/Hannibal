---
name: offensive-deauth-disassoc
description: 'Forges 802.11 deauthentication and disassociation frames against Wi-Fi networks
  — the management-frame primitive that disconnects clients. Covers targeted single-client
  deauth to force a handshake or push a client toward an evil twin, broadcast deauth as a
  targeted DoS (with authorization), PMF (802.11w) awareness (classic deauth is silently
  ignored when management frames are protected), action-frame and auth/CTS-flood alternatives
  against PMF-required APs, beacon flooding to mask a rogue AP or stress WIPS, and rate/MAC
  tuning to stay under detection thresholds. Encodes the honesty gate: a deauth is a means
  (coercion or availability impact), never key recovery — a network that drops clients is not
  a network that is cracked. Use to coerce reconnection for capture, to test PMF posture, or
  as a scoped DoS. Activates for aireplay-ng --deauth, mdk4, disassociation, 802.11w/PMF, and
  beacon flood.

  '
domain: cybersecurity
subdomain: wireless-security
tags:
- deauth
- disassociation
- 802.11w
- PMF
- mdk4
- aireplay-ng
- beacon-flood
- wireless
- ATT&CK-T1498
- ATT&CK-T1557
- ATT&CK-T1040
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1498
- T1557
- T1040
related_skills:
- offensive-wifi-recon
- offensive-wpa2-psk
- offensive-evil-twin
- offensive-wpa3-sae
---
# Offensive: Deauthentication / Disassociation Attacks

## When to Use

Use this skill when you need to **disconnect a Wi-Fi client** — to force a re-association (so
you can capture a 4-way handshake), to push a client off the legitimate AP toward your evil
twin, or to test/demonstrate availability impact as a scoped DoS. A forged deauth or disassoc
frame, sent as the AP, tells the client to drop the link. It is the most-used 802.11
management-frame attack and the enabler for most capture and rogue-AP work.

It is also the technique most bounded by **PMF (802.11w)**: where Protected Management Frames
are required, classic deauth is cryptographically authenticated and your forged frames are
silently ignored. Reading PMF first is the whole game.

**Authorization:** deauth touches devices you do not own and, at broadcast scale, is a clear
denial of service. Confirm in written scope both the target BSSID/clients and that active
disruption (especially broadcast/continuous deauth) is permitted — many ROEs forbid it.

## Prerequisites

- A monitor-mode + injection adapter, verified with `aireplay-ng --test`.
- The target BSSID, channel, client MACs, and **PMF status** (from `offensive-wifi-recon`).
- `aircrack-ng` suite (`aireplay-ng`) and `mdk4` for multi-target/flood variants.

## The Coercion Gate (read first — non-negotiable)

Grounding discipline: **a deauth is a means, not a result.** It recovers no keys and steals no
credentials — its only outcomes are *coercion* (enabling a capture/pivot) or *availability
impact* (a DoS). Report it as exactly that.

**NOT a result:**
- Clients dropping off the network — that is availability impact, not a compromise.
- A deauth "succeeding" against a PMF-required AP — it did not; protected frames were ignored.

**IS a result (and belongs to the chained skill):**
- A 4-way handshake captured because your deauth forced re-association (→ `offensive-wpa2-psk`).
- A client that roamed to your evil twin after being deauthed (→ `offensive-evil-twin`).
- A documented, authorized DoS — availability severity only, never "the network was cracked."

Do not inflate a deauth into a break. If the goal was a handshake and none was captured, the
deauth achieved nothing reportable.

## Workflow

### Step 1 — Confirm PMF before you inject
```bash
sudo airodump-ng wlan0mon -c 6 --bssid AA:BB:CC:DD:EE:FF
# PMF column: Off | Capable (optional) | Required
sudo iw dev wlan0mon scan | grep -iE "SSID: TARGET" -A25 | grep -i "management frame protection"
```
| PMF status | Classic deauth effect |
|------------|-----------------------|
| Off | Works against all clients |
| Capable (optional) | Works on non-PMF clients, ignored by PMF-enabled ones |
| Required | Silently ignored — use Step 4 action/flood attacks |

### Step 2 — Targeted single-client deauth (preferred, quiet)
```bash
sudo aireplay-ng --deauth 5 \
  -a AA:BB:CC:DD:EE:FF \        # AP BSSID
  -c 11:22:33:44:55:66 \        # one client MAC
  wlan0mon
```
`--deauth 5` sends 5 rounds (to AP and client). 3–10 is enough to force a reconnect; more than
~30 in a burst is needless noise. This is the right primitive for handshake capture.

### Step 3 — Broadcast deauth (DoS — sparingly, only when authorized)
```bash
sudo aireplay-ng --deauth 0 -a AA:BB:CC:DD:EE:FF wlan0mon      # 0 = continuous, all clients
sudo mdk4 wlan0mon d -B target_bssids.txt -c 1,6,11            # many APs from a list
```
Continuous broadcast deauth is an unambiguous DoS signal and trips WIPS within seconds. Use
only when availability testing is explicitly in scope.

### Step 4 — Action / flood attacks against PMF-required APs
PMF protects deauth/disassoc but not every management path — auth and CTS floods can still
disrupt, at higher noise:
```bash
sudo mdk4 wlan0mon a -a AA:BB:CC:DD:EE:FF     # auth flood — exhausts AP client table
sudo mdk4 wlan0mon m -t AA:BB:CC:DD:EE:FF     # CTS/RTS abuse of the virtual carrier sense
```
These are availability attacks with chipset-specific effectiveness — test, do not assume.

### Step 5 — Beacon flooding (cover / stress)
```bash
sudo mdk4 wlan0mon b -f beacon_essids.txt -c 6 -s 100         # 100 fake beacons/s
```
Use to hide an evil twin among noise, stress client roaming logic, or flood a WIPS dashboard
with phantom APs.

### Step 6 — Rate / MAC tuning to stay under thresholds
Spread bursts and rotate the source MAC between burst-and-pause cycles so a single 3–10 deauth
looks like roaming/RF noise rather than an attack signature (see the detection table below).

## Rate & Detection Reference

| Burst pattern | Likely defender signal |
|---------------|------------------------|
| 3–10 deauth, single client | Often misread as roaming or RF noise |
| >30 deauth/sec from one MAC | WIPS deauth rule trips |
| Continuous broadcast deauth | Clear DoS — alert + ticket within minutes |
| Auth/CTS flood | AP client-table anomaly / airtime alarms |
| Beacon flood >50/sec | Saturated WIPS dashboard, phantom-AP alerts |

## Validation Gate (before reporting)

1. **What did the deauth actually achieve?** Name the chained outcome: a captured handshake,
   a client roamed to your AP, or a measured outage. "Clients dropped" alone is only
   availability impact — state it as such, not as a compromise.
2. **What does the victim lose?** For coercion, nothing until the chained attack lands — report
   under that skill. For DoS, quantify the outage (which clients, how long, whether critical).
3. **Reproducible in scope?** The BSSID/PMF status is as recorded, the deauth reliably produces
   the same effect (handshake/roam/outage), and it stayed within the authorized targets and the
   permitted disruption window.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Deauthentication** | A management frame ending an 802.11 authentication; forged, it disconnects a client |
| **Disassociation** | A related frame ending the association while keeping authentication — similar effect |
| **PMF / 802.11w** | Protected Management Frames — authenticates deauth/disassoc; mandatory in WPA3 |
| **Action frame** | Management frames for BSS operations; some remain unprotected and abusable under PMF |
| **Beacon flood** | Mass injection of fake beacons to confuse clients/WIPS or mask a rogue AP |
| **Coercion** | Using disconnection to force a re-association (for capture or evil-twin roaming) |

## Tools & Systems

- **aireplay-ng --deauth** — the targeted and broadcast deauth workhorse
- **mdk4** — multi-BSSID deauth, auth/CTS floods, and beacon flooding for PMF/DoS cases
- **airodump-ng / iw** — read PMF status and client MACs before injecting
- **hcxdumptool / airodump-ng** — the capture side that a coercion deauth feeds

## Common Pitfalls

- **Deauthing a PMF-required AP and thinking it worked.** Protected frames are ignored — verify
  PMF first and switch to action/flood attacks if required.
- **Broadcast deauth when a single-client burst would do.** Broadcast is a loud DoS that trips
  WIPS instantly; target one client for a handshake.
- **Reporting a deauth as a "crack."** It recovers no keys — it is coercion or availability
  impact, and mislabeling it inflates severity and burns credibility.
- **Oversized bursts.** Hundreds of deauths add nothing over 3–10 and only raise your signature.
- **Deauthing without authorization for disruption.** Even targeted deauth interrupts a real
  device — confirm the ROE permits it.
- **Forgetting to rotate source MAC.** A single MAC spraying deauths is a trivial WIPS
  signature; spread and randomize.

## Related Skills & Chains

- **offensive-wifi-recon** — supplies the PMF status, channel, and client MACs this attack needs.
- **offensive-wpa2-psk** — the targeted deauth here forces the 4-way handshake it cracks.
- **offensive-evil-twin** — deauth coercion pushes clients off the legit AP onto the rogue one.
- **offensive-wpa3-sae** — PMF-required WPA3 makes classic deauth fail, which redirects the
  approach toward transition-mode/evil-twin paths.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public
aircrack-ng/mdk4 documentation and the IEEE 802.11w-2009 / 802.11-2020 (PMF) specifications.*
