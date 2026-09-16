---
name: offensive-windows-mitigations
description: 'Maps every major Windows exploit mitigation — what it protects, how it
  works internally, and the known bypass techniques for each. Covers ASLR (user and
  kernel, high-entropy, ForceRelocateImages), DEP/NX (ROP/JOP to VirtualProtect or
  mprotect equivalent), stack canaries (/GS, shadow stacks, CET-SS), Control Flow Guard
  (CFG, XFG, bitmap validation, dispatch-call hijack), Control-flow Enforcement Technology
  (CET IBT + Shadow Stack hardware enforcement), SEHOP (exception-chain validation),
  Arbitrary Code Guard (ACG, W^X process policy), Code Integrity Guard (CIG, signed-image
  only), VBS/HVCI (hypervisor-enforced code integrity), and heap hardening (LFH, segment
  heap, nt heap integrity checks). For each mitigation, provides the query to check if it
  is enabled, the architectural constraint it imposes on exploitation, and the documented
  bypass class. Use when planning an exploit chain on a hardened Windows target, when
  assessing which mitigations block your primitive, or when researching bypass techniques
  for a specific defense. Activates for ASLR, DEP, NX, ROP, CFG, XFG, CET, shadow stack,
  SEHOP, ACG, CIG, HVCI, VBS, canary, /GS, and mitigation bypass.

  '
domain: cybersecurity
subdomain: binary-exploitation
tags:
- windows
- ASLR
- DEP
- CFG
- CET
- shadow-stack
- ACG
- HVCI
- ROP
- mitigation-bypass
- ATT&CK-T1068
- ATT&CK-T1211
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1068
- T1211
related_skills:
- offensive-windows-boundaries
- offensive-exploit-development
- offensive-mitigations
---
# Offensive: Windows Exploit Mitigations

## When to Use

Use this skill when you have a memory-corruption primitive on a Windows target and need to
determine which mitigations stand between your primitive and code execution — then plan the
bypass chain. Modern Windows stacks mitigations: a heap overflow must defeat the heap integrity
checks, then DEP forces ROP, ASLR requires a leak, CFG constrains the ROP target set, CET
validates the return chain, and ACG/CIG may forbid writable-executable memory entirely. Each
mitigation removes an exploitation shortcut; knowing the order and bypass class for each lets
you plan the chain.

This skill is also the reference when assessing a target's hardening posture: query each
mitigation, report which are absent or misconfigured, and estimate exploitation difficulty.

**Authorization:** mitigation research and bypass development against binaries you own, CTF
targets, or in-scope lab systems only. Testing bypasses can crash the target.

## Prerequisites

- A Windows lab VM with WinDbg (kernel-mode debugging for HVCI/CET), Process Hacker, and
  `dumpbin` (Visual Studio Build Tools).
- **checksec.py** (winchecksec) or `dumpbin /headers` for PE mitigation flags.
- **ROPgadget** / **ropper** for gadget enumeration.
- **frida** or **WinDbg scripting** for runtime mitigation testing.
- A test binary compiled with each mitigation enabled/disabled for controlled experiments.

## The Bypass Gate (read first — non-negotiable)

**A mitigation being present is not a finding, and a mitigation being absent is only an
observation — the finding is a demonstrated bypass or a demonstrated exploitation made possible
by the absence.** This is the grounding discipline: distinguish "the mitigation is on" from "I
can or cannot defeat it."

**NOT a bypass:**
- Noting that ASLR is enabled — that is the default. The bypass is an info leak that reveals
  the base address at runtime.
- A crash through a CFG-protected call — that means CFG is working, not bypassed.
- Disabling a mitigation in the registry and then exploiting the target — the target ran
  hardened in production.

**IS a bypass:**
- A working info leak that defeats ASLR and enables a ROP chain that calls VirtualProtect to
  defeat DEP, targeting only CFG-valid gadgets, on the production configuration.
- Demonstrating a data-only attack that achieves the objective without violating any
  control-flow policy (CFG/CET are irrelevant to data-only).

## Workflow

### Step 1 — Query the mitigation posture of the target
```cmd
:: PE-level mitigations (compile-time)
dumpbin /headers /loadconfig target.exe | findstr /i "DLL characteristics Guard"
:: look for: DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), GUARD_CF (CFG), /GS (canary),
:: HIGH_ENTROPY_VA, FORCE_INTEGRITY (CIG)
```
```powershell
# process-level mitigations (runtime policies)
Get-ProcessMitigation -Name target.exe
# key fields: DEP.Enable, ASLR.ForceRelocateImages, CFG.Enable,
#   UserShadowStack.Enable (CET-SS), AuditDynamicCode (ACG)
# system-wide: HVCI, VBS
Confirm-SecureBootUEFI
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -Class Win32_DeviceGuard |
  Select VirtualizationBasedSecurityStatus, CodeIntegrityPolicyEnforcementStatus
```

### Step 2 — ASLR: find the info leak
ASLR randomizes image bases, heap, and stack addresses. It is defeated by any info leak — a
format-string disclosure, an uninitialized-memory read, or a side channel:
```python
# pwntools pattern: leak a pointer, compute the base
from pwn import *
p = process("target.exe")
p.sendline(b"%p." * 20)    # format string leak
leak = int(p.recvuntil(b".").strip(b"."), 16)
base = leak - known_offset  # known_offset from static analysis
log.info(f"base @ {hex(base)}")
```
Kernel ASLR (KASLR) is defeated by `NtQuerySystemInformation(SystemModuleInformation)` from
Medium integrity (pre-Win10 1809), or by side channels on later builds.

### Step 3 — DEP/NX: ROP to executable memory
DEP marks the stack and heap non-executable. Bypass with ROP to a memory-protection API:
```python
# ROP chain: VirtualProtect(shellcode_addr, size, PAGE_EXECUTE_READWRITE, &old)
rop = ROP(exe)
rop.call(exe.symbols['VirtualProtect'], [sc_addr, 0x1000, 0x40, writable])
rop.call(sc_addr)
```
```bash
ROPgadget --binary target.exe --ropchain   # automated chain generation
ropper --file target.exe --chain execve     # alternative
```
Under ACG (Arbitrary Code Guard), VirtualProtect to RWX is blocked — pivot to a data-only
attack or find a signed RWX image to load (CIG-absent).

### Step 4 — Stack canaries (/GS): leak or overwrite around
The canary sits between local variables and the saved return address. Bypass classes:
```
1. Info leak (format string, adjacent read) reveals the canary value → include it in overflow.
2. Overwrite the SEH handler instead (if SEHOP is off and the binary uses SEH).
3. Overwrite a function pointer or vtable before the canary check runs.
4. Corrupt a local variable (e.g. a pointer used before the function returns).
```
Check: `dumpbin /headers target.exe | findstr "GS"` — `/GS` enables canaries.

### Step 5 — CFG / XFG: constrain indirect calls
CFG validates indirect-call targets against a bitmap of valid function entry points. It does
NOT protect return addresses (that is CET-SS) or direct calls:
```
Bypass classes:
1. Call a CFG-valid function that itself does something useful (e.g. a valid JMP gadget at a
   function entry, or VirtualProtect which is always CFG-valid).
2. Corrupt a non-CFG-protected pointer (data pointer, vtable entry in a non-CFG-compiled
   module, or a callback in a struct passed to a syscall).
3. Use a data-only attack (overwrite security-critical data without hijacking control flow).
```
```powershell
# check CFG status on the binary
dumpbin /loadconfig target.exe | findstr "Guard"
# GuardCFCheckFunctionPointer, GuardCFFunctionTable, GuardFlags
```
XFG (eXtended Flow Guard) adds per-call-site type hashing — harder to bypass, but not yet
universal; check `GuardXFGCheckFunctionPointer` in loadconfig.

### Step 6 — CET (Shadow Stack + Indirect Branch Tracking)
CET-SS maintains a hardware shadow stack; a ROP chain that corrupts the software stack fails
`RET` validation. CET-IBT validates indirect JMPs/CALLs land on an ENDBR instruction:
```
Bypass classes:
1. Shadow Stack not enforced process-wide → find a thread or module without it.
2. JOP (Jump-Oriented Programming) using ENDBR-prefixed gadgets.
3. Corrupt the shadow stack itself (requires kernel-level primitive).
4. Data-only attack that avoids all control-flow transfers.
```
```powershell
# check CET enforcement
Get-ProcessMitigation -Name target.exe | Select -Expand UserShadowStack
# AuditMode vs EnforcementMode
```

### Step 7 — ACG, CIG, and HVCI: the highest tier
```
ACG (Arbitrary Code Guard):
  - Blocks VirtualAlloc/VirtualProtect from creating RWX pages in the process.
  - Bypass: data-only attack, or abuse a JIT compiler that is ACG-exempt.

CIG (Code Integrity Guard):
  - Only Microsoft-signed (or WHQL) images can be loaded.
  - Bypass: find a signed binary with useful gadgets, or a signed DLL with a logic bug.

HVCI (Hypervisor-enforced Code Integrity):
  - The hypervisor enforces W^X on kernel memory — kernel RWX pages are impossible.
  - Bypass: data-only kernel attack (token overwrite, callback table swap).
```
```powershell
# check HVCI
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -Class Win32_DeviceGuard).CodeIntegrityPolicyEnforcementStatus
# 0 = off, 1 = audit, 2 = enforced
```

## Mitigation Stack Reference

| Mitigation | Protects | Bypass class | Hardest when |
|-----------|----------|-------------|--------------|
| ASLR | Address predictability | Info leak | High-entropy + ForceRelocateImages |
| DEP/NX | Stack/heap code exec | ROP/JOP → VirtualProtect | Combined with ACG |
| /GS (canary) | Stack smash → RIP | Leak canary, overwrite before check | Combined with CET-SS |
| CFG | Indirect call targets | CFG-valid gadget, data-only | XFG type-hash enforcement |
| CET-SS | Return addresses | JOP, shadow-stack corruption | Hardware-enforced, no exceptions |
| CET-IBT | Indirect JMP/CALL | ENDBR gadget chains | Thin ENDBR surface |
| ACG | W^X page creation | Data-only, JIT-exempt module | Full process coverage |
| CIG | Unsigned image load | Signed image with useful surface | WDAC + HVCI |
| HVCI | Kernel W^X | Data-only kernel attack | VBS-locked, no legacy drivers |
| SEHOP | SEH chain corruption | Rarely bypassed alone | Paired with /SAFESEH |

## Validation Gate (before reporting)

Confirm all three:

1. **What primitive survived the mitigations?** Show the exploit chain: which mitigations
   you bypassed (and how), and which were absent. A crash against a hardened target is DoS;
   code execution is the bar.
2. **What does the victim lose?** Code execution at what privilege level, on what
   mitigation configuration? State the OS build, the specific mitigations in play, and the
   exploit reliability.
3. **Reproducible?** Same OS build, same target binary, same mitigation policy — a second
   operator reproduces the chain.

## Key Concepts

| Term | Definition |
|------|-----------|
| **ASLR** | Address Space Layout Randomization; randomizes image/heap/stack addresses each load |
| **DEP/NX** | Data Execution Prevention; marks data pages non-executable, forcing ROP |
| **CFG** | Control Flow Guard; validates indirect-call targets against a compile-time bitmap |
| **CET** | Control-flow Enforcement Technology; hardware shadow stack + indirect-branch tracking |
| **ACG** | Arbitrary Code Guard; forbids creating writable-and-executable pages |
| **HVCI** | Hypervisor-enforced Code Integrity; the hypervisor prevents kernel RWX pages |

## Tools & Systems

- **dumpbin /headers /loadconfig** — read PE mitigation flags (ASLR, DEP, CFG, /GS, CIG).
- **Get-ProcessMitigation** — query runtime process mitigation policies (ACG, CET, CFG).
- **ROPgadget / ropper** — enumerate ROP/JOP gadgets in PE binaries.
- **WinDbg** — debug exploit chains, inspect shadow-stack state, and verify CET enforcement.
- **checksec.py (winchecksec)** — cross-platform PE mitigation checker.
- **Process Hacker** — inspect per-process mitigation policies at runtime.

## Common Pitfalls

- **Assuming ASLR is hard to bypass.** Any info leak (format string, uninitialized memory, OOB
  read) defeats it. ASLR only works when there is no leak — which is rare in practice.
- **Writing ROP chains without checking CFG.** If CFG is on, every gadget must start at a valid
  function entry point — blind ROP from ROPgadget output will crash.
- **Ignoring data-only attacks.** When CFG+CET+ACG are all on, the winning strategy is often to
  overwrite security-critical data (tokens, paths, flags) without ever hijacking control flow.
- **Testing with mitigations disabled.** An exploit that works with ASLR off, DEP off, CFG off
  proves nothing about the production target — always match the deployed configuration.
- **Confusing CET-SS with CFG.** CFG validates forward-edge calls; CET-SS validates backward-edge
  returns. They are complementary, not redundant — defeating one does not defeat the other.
- **Reporting a missing mitigation as a vulnerability.** "ASLR is off" is a configuration
  observation; the vulnerability is the memory corruption that ASLR would have made harder.

## Related Skills & Chains

- **offensive-windows-boundaries** — the boundary taxonomy determines which privilege level
  the exploit needs to reach; mitigations shape how it gets there.
- **offensive-exploit-development** — builds the exploit chain that navigates through the
  mitigations this skill maps.
- **offensive-mitigations** — the cross-platform (Linux/Windows) mitigation reference; this
  skill goes deeper on Windows-specific defenses.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Synthesized from Microsoft's
Process Mitigation documentation, MSRC blog posts, and public exploit-development research
(Project Zero, Exodus Intelligence, ret2 Systems).*
