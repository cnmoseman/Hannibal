---
name: cobalt-strike-opsec-evasion
description: >
  Use this skill whenever a task involves Cobalt Strike OPSEC, Beacon configuration hardening,
  Kit customization (Artifact Kit, Resource Kit, Sleep Mask Kit), or in-memory evasion techniques
  such as reflective loading, UDRL, stage.obfuscate, and Beacon memory hygiene. Also covers
  process-level controls — spawnto, ppid spoofing, blockdlls, argue/argument spoofing, userwx,
  stomppe, and allocator selection — as well as AMSI/ETW bypass concepts, BeaconGate, syscalls,
  and thread stack spoofing. Reference this skill for any authorized red-team engagement where
  reducing Beacon detection surface, blending into process trees, or hardening post-exploitation
  comms are in scope. Cobalt Strike is commercial/licensed software; all techniques are
  educational and authorized-engagement-only.
---

# Cobalt Strike — OPSEC & Evasion

> **Scope guardrail**: Cobalt Strike is commercial, license-gated software not installed in
> Hannibal. Every item below is reference/advisory knowledge for **authorized engagements only**.
> Do not apply these controls outside a signed statement of work.

---

## OPSEC Philosophy

Red-team OPSEC is not about being invisible — it is about being **boring**. The goal is to blend
Beacon's behavior into the noise profile the target SOC already ignores, minimize dwell-surface,
and operate within the authorized scope at all times.

Core principles:
- **Assume monitored**: EDR, NDR, and SIEM are watching. Every default Cobalt Strike artifact is
  signatured; ship nothing default.
- **Minimize footprint**: prefer in-memory over on-disk; prefer existing trusted processes over
  spawning new ones; prefer short-lived actions over persistent beacons.
- **Authorized scope only**: watermark/license the team server; stay inside IP ranges, time
  windows, and exclusions defined in the rules of engagement.
- **Don't burn tradecraft needlessly**: reserve advanced controls for high-value pivots; noisy
  staging against a honeypot wastes capability.

---

## The Kits

Kits are source-level customization layers compiled and loaded into the team server.
They change *what gets generated*, not live Beacon behavior.

| Kit | What It Changes | Primary Evasion Goal | Detected by |
|-----|----------------|----------------------|-------------|
| **Artifact Kit** | On-disk loader/stager (EXE, DLL, svchost stub) template | Defeats static AV signature on the dropper; produces a unique binary per build | AV/EDR static scan of the compiled artifact; entropy analysis of the loader stub |
| **Resource Kit** | Script payload templates (PowerShell, VBA, HTA, Python) | Removes default macro/script signatures that AV knows by string | AMSI scanning the rendered script at runtime; YARA rules on `.hta`/`.vbs` content |
| **Sleep Mask Kit** | Encrypts/decrypts Beacon *in memory* during sleep intervals | Hides Beacon's PE image from memory scanners between tasking cycles | Scanning during active windows; detecting the decryption stub itself; hook-based triggers |
| **UDRL (User-Defined Reflective Loader)** | Replaces the default reflective DLL loader | Removes known reflective-loader shellcode signature; enables custom load paths | Unbacked executable memory regions; RWX memory with no mapped file backing |
| **Mimikatz Kit** | Recompiled Mimikatz source linked to Beacon | Bypasses static signatures on the credential harvesting module | Behavioral rules (LSASS handle acquisition, SAM hive access); ETW Threat Intel provider |

---

## Process Injection Controls

Beacon's `post-ex {}` and `process-inject {}` Malleable C2 blocks govern how post-exploitation
modules and injection are executed. These are the highest-value OPSEC levers.

| Control | Setting / Block | What It Does | Detected by |
|---------|----------------|--------------|-------------|
| **spawnto** | `post-ex { spawnto-x86/x64 }` | Target process Beacon forks for post-ex jobs (e.g., `svchost.exe -k netsvcs`) | Process ancestry — unexpected children of svchost; command-line analysis |
| **ppid spoofing** | `post-ex { ppid }` | Sets spoofed parent PID so spawned process appears to descend from a trusted parent | `PROCESS_CREATE_THREAD` telemetry; ETW process-create events include real vs. reported parent |
| **blockdlls** | `post-ex { blockdlls true }` | Spawned processes block unsigned DLL loads via policy; prevents EDR hooking DLLs | Absence of expected EDR DLL in child process modules; policy-load failure alerts |
| **argue** | `post-ex { argue "..." }` | Spoofs command-line arguments shown in telemetry; process runs with real args | Memory read of PEB command-line vs. telemetry mismatch; ETW cross-correlation |
| **userwx** | `stage { userwx false }` | Allocates Beacon memory RW, then flips to RX; avoids persistent RWX pages | RWX page scan catches the window; without this, RWX is a near-certain IOC |
| **stomppe** | `stage { stomppe true }` | Zeroes/mangles the PE header of loaded Beacon | Memory scanners that look for MZ/PE at private-memory base address |
| **cleanup** | `stage { cleanup true }` | Frees the reflective loader after loading | Loader stub left in memory; cleanup reduces post-load scan surface |
| **allocator** | `process-inject { allocator ... }` | Controls `VirtualAllocEx` vs `NtMapViewOfSection` for injection | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` triple is a classic EDR trigger |

---

## In-Memory Evasion

Once Beacon is loaded, the threat surface shifts from disk to memory. Key hygiene controls:

**Reflective DLL Injection (default loader)**
Beacon carries a self-loading shellcode stub. Default loader bytes are widely signatured.
Replace with a custom UDRL to present novel bytes.
_Detected by_: PE header in private memory; memory region with no file-backed mapping and
execute permission; known reflective-loader shellcode patterns.

**Sleep Mask**
Between sleep cycles Beacon encrypts its own image in memory using the Sleep Mask Kit.
During sleep the PE is not plaintext; scanners that sample asynchronously will miss it.
_Detected by_: the decryption stub must itself be unsignatured; scanning timed to task windows;
kernel-level callback hooks that trigger on `NtDelayExecution`.

**stage.obfuscate**
Randomizes and obfuscates the in-memory Beacon PE at load time.
_Detected by_: behavioral IOCs survive obfuscation; string/byte-level YARA rules are defeated
but network pattern and syscall sequence rules remain.

**stomppe + cleanup (combined)**
Mangling the PE header and freeing the loader leaves minimal static artifacts in memory.
_Detected by_: memory-forensic tools comparing virtual address space to expected loaded modules;
absence of a valid PE header at the base is itself anomalous in some EDR heuristics.

---

## AMSI / ETW

**Why they matter**
- `execute-assembly` / `powerpick` / inline .NET run inside a Beacon-spawned process.
  AMSI scans the buffer handed to the CLR; ETW Threat Intel logs the assembly being loaded.
- Without patching/disabling, default invocations of common .NET tools (Rubeus, SharpHound)
  are caught at the scripting layer regardless of on-disk AV status.

**Conceptual bypass categories** (authorized testing reference):
| Category | Mechanism | Detected by |
|----------|-----------|-------------|
| In-process patch | Overwrite `AmsiScanBuffer` return value in `amsi.dll` memory | Integrity scanning of `amsi.dll` in-memory; hook detection; ETW provider reporting patch |
| Provider disable | Unregister ETW Threat Intel provider session | Audit log gap; missing provider in `logman` output; ETW tamper detection |
| Obfuscated payload | String-concatenate or encrypt payload to defeat static AMSI scan | Behavioral rules on the executed assembly post-decode; runtime hook survives static bypass |
| `execute-assembly` large-buffer bypass | Supply oversized buffer triggering scan bypass path in some CLR versions | CLR version pinning; behavioral analysis of assembly execution pattern |

---

## Network / Comms OPSEC

_See the Malleable C2 Profile skill for full profile authoring. Key reminders:_

| Control | OPSEC Value | Detected by |
|---------|-------------|-------------|
| **Jitter + sleep** | Random sleep `%` variance breaks timing-based C2 beaconing detection | Statistical beaconing analysis with jitter still reveals pattern at scale; extend sleep in high-risk windows |
| **host_stage 0 / stageless** | Stageless payload embeds Beacon directly; no staging request to team server | Staging traffic is a known IOC; stageless removes that transaction at cost of larger initial payload |
| **Named pipe naming** | Custom pipe names for lateral movement / SMB Beacon | Default `\\.\pipe\msagent_*` pattern is signatured; use plausible system pipe names |
| **Domain fronting / redirectors** | Traffic exits to a CDN/proxy; team server IP never exposed | CDN ToS enforcement; TLS fingerprinting; JA3/JA3S mismatch between content and claimed host |
| **Listener type selection** | HTTPS > DNS > SMB by stealth; DNS most covert, slowest | DNS exfil entropy; high-frequency DNS queries to a young domain |

---

## Newer Evasion Concepts

| Technique | What It Does | Detected by |
|-----------|-------------|-------------|
| **BeaconGate** | Routes Beacon syscalls through a custom gate, bypassing user-land hooks placed by EDR in `ntdll.dll` | Kernel ETW (`EtwTi`); driver-level callbacks (e.g., `PsSetCreateProcessNotifyRoutine`); indirect syscall patterns in thread stack |
| **Direct / Indirect Syscalls** | Issue `NtAllocateVirtualMemory` etc. directly without calling through `ntdll`; "indirect" jumps into the real syscall stub to preserve stack frames | Kernel telemetry (syscall number from non-`ntdll` return address); stack unwinding anomaly |
| **Thread Stack Spoofing** | Fakes call-stack frames during sleep so memory scanners do not find Beacon's true stack | Legitimate stack depth and module presence checks; kernel stack walk at interrupt time |

These are high-sophistication controls. Use only where the engagement scope and authorization
explicitly cover advanced tradecraft, and document their use in your engagement log.

---

## Guardrails & Authorized-Use Reminders

1. **License and watermark**: Every team server should carry the operator's Cobalt Strike license.
   The watermark is logged on callback; unlicensed/cracked builds are IoCs in incident reports.
2. **Scope boundary**: Confirm IP ranges, domain names, and time windows before deploying any
   Beacon. OPSEC controls do not grant permission to exceed authorized scope.
3. **Rules of engagement logging**: Log which OPSEC controls are enabled, per engagement.
   Incident responders on your own team need to know what's yours vs. a real threat actor.
4. **Don't burn tradecraft**: Once the blue team triages a custom artifact, the signature is
   potentially shared. Use the most advanced controls against the most hardened targets; don't
   spend UDRL + BeaconGate on a low-security subnet.
5. **Deconfliction**: Coordinate with any concurrent blue-team or MSSP monitoring. False positives
   during a live engagement waste analyst time and may trigger client escalations.

---

## ATT&CK Mapping

| Technique | ID | Context |
|-----------|-----|---------|
| Obfuscated Files or Information | T1027 | stage.obfuscate, stomppe, Sleep Mask |
| Process Injection: Dynamic-link Library Injection | T1055.001 | Reflective DLL / UDRL |
| Process Injection: Thread Execution Hijacking | T1055.003 | CreateRemoteThread injection |
| Impair Defenses: Disable or Modify Tools | T1562.001 | AMSI/ETW bypass |
| Reflective Code Loading | T1620 | UDRL, execute-assembly |
| Deobfuscate / Decode Files | T1140 | Sleep Mask decryption loop |
| Virtualization / Sandbox Evasion | T1497 | Jitter, sleep, environment checks |
| Masquerading: Match Legitimate Name or Location | T1036.005 | spawnto process name selection |
| Access Token Manipulation: Parent PID Spoofing | T1134.004 | ppid spoofing |
