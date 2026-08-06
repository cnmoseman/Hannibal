---
name: understanding-av-edr-evasion-techniques
description: Awareness-level knowledge base of AV/EDR and defense-evasion technique
  FAMILIES for authorized red-team engagements — what each family is, the MITRE
  ATT&CK Defense Evasion (TA0005) ID, why adversaries use it, and how blue teams
  detect and mitigate it. Reference/methodology only — no operational bypass code,
  no product-specific defeat steps, no runnable commands. Use when scoping or
  reporting on defense-evasion coverage, mapping findings to ATT&CK TA0005, or
  reasoning about what a control is expected to catch.
domain: cybersecurity
subdomain: red-team-methodology
tags:
- defense-evasion
- av-edr
- mitre-attack
- ta0005
- detection-engineering
- red-team
- awareness
version: '1.0'
author: Hannibal
license: Apache-2.0
mitre_attack:
- T1027
- T1027.002
- T1036
- T1055
- T1070
- T1112
- T1140
- T1218
- T1497
- T1562
- T1562.001
- T1620
d3fend_techniques:
- Process Analysis
- Executable Denylisting
- Application Configuration Hardening
- System Call Filtering
- File Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- PR.PS-01
- ID.RA-01
---

# Understanding AV/EDR Evasion Techniques

## Scope and boundaries (read first)

This is an **awareness and methodology knowledge base** for **authorized** red-team
engagements — the kind of coverage a tester scopes, a defender hunts for, and a report
maps to MITRE ATT&CK. It deliberately stays at the level of *what a technique family is,
why it's used, and how it's detected*.

It contains **no** operational bypass code, no AMSI/ETW patch offsets, no EDR-unhooking
implementations, no packer or loader recipes, and no "defeat product X" steps. Hannibal
is a web-application recon/OSINT platform and registers **no runnable evasion tooling**;
nothing here is executable. If an engagement genuinely needs to exercise a specific
evasion, that belongs in purpose-built, separately-authorized tooling under the rules of
engagement — not in this reference.

Everything below is drawn from public, defensively-oriented sources (primarily MITRE
ATT&CK Defense Evasion, tactic **TA0005**, and MITRE D3FEND).

## When to use

- Scoping an engagement: deciding which defense-evasion families are in/out of scope and
  what the customer's controls are expected to catch.
- Reporting: mapping an observed or attempted technique to an ATT&CK ID and pairing it
  with the corresponding detection/mitigation so the finding is actionable for the blue team.
- Purple-team reasoning: explaining, at a conceptual level, why a control did or didn't
  flag an activity, and what telemetry would surface it.
- Grounding the assistant's answers about defense-evasion terminology in ATT&CK rather
  than folklore.

## How AV and EDR differ (why "evasion" means two different things)

- **Traditional AV** is largely pre-execution and signature/heuristic-driven: static
  file scanning, known-bad hashes, YARA-style pattern matching, and lightweight emulation.
  "Evasion" here historically meant changing the file so a static signature no longer matches.
- **EDR** is behavior- and telemetry-driven at runtime: it instruments process creation,
  memory operations, API/syscall activity, and kernel events, then correlates sequences.
  "Evasion" here means avoiding *behavioral* detection, which is a much harder and noisier
  problem — most attempts trade one telemetry signal for another.

The practical implication for testers and defenders alike: modern detection is about
*behavioral chains and telemetry*, so the useful question is rarely "can this be hidden"
but "which sensor still sees it, and what does that detection look like."

## Technique families (ATT&CK TA0005)

Each entry: what it is (conceptual), the ATT&CK ID, why it's used, and the detection /
mitigation anchor. No implementation detail is provided by design.

### Obfuscated Files or Information — T1027 (incl. Software Packing T1027.002)
- **What:** making a file or command harder to read/signature — encoding, encryption,
  packing, or splitting content — so static inspection doesn't match a known pattern.
- **Why:** defeat pre-execution AV signatures and slow analyst reverse-engineering.
- **Detection/mitigation:** entropy analysis flags packed/encrypted regions; unpacking at
  runtime still exposes behavior to EDR; command-line and script-block logging capture
  obfuscated commands for later decoding; detonation in a sandbox reveals runtime intent.

### Deobfuscate/Decode Files or Information — T1140
- **What:** the runtime counterpart to T1027 — content is decoded/decrypted in memory
  before use.
- **Why:** keep the on-disk artifact benign-looking while the real payload only exists
  transiently.
- **Detection/mitigation:** memory scanning and API telemetry around decode routines;
  correlating a decode step immediately followed by execution is a high-signal sequence.

### Masquerading — T1036
- **What:** making a malicious artifact appear legitimate — misleading file names, paths,
  icons, or metadata (e.g. naming something after a trusted system process/location).
- **Why:** blend into normal inventory and evade name/path-based allowlists and analyst review.
- **Detection/mitigation:** validate binaries by signature and expected path, not name;
  flag processes whose image path doesn't match the canonical location for that name;
  code-signing enforcement.

### Modify Registry — T1112
- **What:** changing registry values to weaken configuration, hide artifacts, or alter
  security tooling behavior.
- **Why:** reduce telemetry or persistence visibility.
- **Detection/mitigation:** registry-auditing on security-relevant keys; EDR alerts on
  modification of protection/telemetry configuration.

### Impair Defenses — T1562 (incl. Disable or Modify Tools T1562.001)
- **What:** the family that directly targets security controls — disabling or tampering
  with AV/EDR agents, logging, or in-process inspection interfaces (this is the family
  that includes in-memory inspection-bypass concepts such as AMSI/ETW tampering, described
  here only as a category).
- **Why:** blind the very sensors that would otherwise flag later activity.
- **Detection/mitigation:** tamper-protection features on the agent; monitor for the agent's
  own health/heartbeat going silent (absence-of-telemetry is itself a detection); protect
  logging pipelines; alert on modification of security-service state. Bring-Your-Own-
  Vulnerable-Driver (BYOVD) approaches to disable protection are caught by vulnerable-driver
  blocklists (e.g. Microsoft's driver blocklist) and driver-load auditing.

### Indicator Removal — T1070
- **What:** deleting or clearing evidence — event logs, files, command history — after activity.
- **Why:** frustrate incident response and break detection that relies on local artifacts.
- **Detection/mitigation:** ship logs off-host in real time (so local clearing is too late);
  alert on log-clear events themselves, which are high-signal.

### Process Injection — T1055 (family)
- **What:** running code in the context of another process rather than a new, obviously-
  malicious one. Named here as a **family** for awareness and ATT&CK mapping only — no
  technique-level implementation is provided.
- **Why:** hide execution under a trusted process and evade per-process reputation.
- **Detection/mitigation:** EDR instruments the memory and thread-manipulation APIs these
  techniques rely on; cross-process memory writes followed by remote thread creation is a
  classic detected sequence; monitor for unexpected executable memory in benign processes.

### System Binary Proxy Execution / LOLBins — T1218
- **What:** using legitimate, signed operating-system binaries to carry out actions, so a
  trusted-signer or allowlist check passes.
- **Why:** avoid dropping a new untrusted binary at all.
- **Detection/mitigation:** behavioral baselining of these binaries — the file is trusted
  but its *arguments and parent/child relationships* are anomalous; curated detections for
  known living-off-the-land invocation patterns.

### Reflective Code Loading — T1620
- **What:** loading and executing code from memory without a normal on-disk module load.
- **Why:** avoid file-based scanning and module-load telemetry.
- **Detection/mitigation:** memory-region scanning; detecting executable private memory
  that never corresponded to a mapped image on disk.

### Virtualization/Sandbox Evasion — T1497
- **What:** detecting an analysis environment (VM/sandbox artifacts, timing, lack of user
  interaction) and altering behavior to look benign.
- **Why:** defeat automated detonation and delay analysis.
- **Detection/mitigation:** harden and de-artifact analysis environments; use bare-metal or
  high-fidelity sandboxes; flag samples that behave differently under interaction. **See the
  companion skill `analyzing-malware-sandbox-evasion-techniques` for the detailed blue-team
  detection procedure.**

## Cross-references

- `analyzing-malware-sandbox-evasion-techniques` — detailed detection of T1497 in behavioral reports.
- `analyzing-threat-actor-ttps-with-mitre-attack` / `-navigator` — mapping observed TTPs onto ATT&CK.
- MITRE ATT&CK **TA0005 (Defense Evasion)** is the authoritative catalog for every ID above.

## References

- MITRE ATT&CK — Defense Evasion tactic (TA0005) and the individual technique pages (T1027,
  T1036, T1055, T1070, T1112, T1140, T1218, T1497, T1562, T1620). https://attack.mitre.org/tactics/TA0005/
- MITRE D3FEND — countermeasure mappings (process analysis, executable denylisting, file
  analysis, system-call filtering). https://d3fend.mitre.org/
- Microsoft — recommended vulnerable-driver blocklist (BYOVD mitigation).
- Vendor and detection-engineering literature on behavioral EDR telemetry (Sysmon, EDR
  process/memory events) for the detection anchors above.
