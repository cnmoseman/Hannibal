---
name: offensive-mitigations
description: 'Detects the exploit mitigations on a target and supplies the corresponding
  bypass for each — the reference an exploit dev consults after checksec. Covers ASLR/PIE
  (info-leak recovery, partial-overwrite, 12-bit brute), NX/DEP (ROP/ret2libc/mprotect),
  stack canaries (leak, brute fork-servers byte-by-byte, __stack_chk_fail overwrite),
  RELRO (Partial → GOT overwrite vs Full → hooks/exit-handlers), Linux CET/IBT+shadow-stack
  and Windows CFG/ACG (call-target and JOP/COOP constraints and their gaps), Intel MPX/
  Fortify, and seccomp/sandbox enumeration. Uses checksec, gdb+pwndbg vmmap, ROPgadget,
  one_gadget, seccomp-tools, and readelf. Use when checksec shows hardening and you need
  the right leak-and-bypass path, or when assessing how hardened a target is. Activates for
  ASLR bypass, NX bypass, stack canary, RELRO, CET, shadow stack, CFG, seccomp, and checksec.

  '
domain: cybersecurity
subdomain: binary-exploitation
tags:
- ASLR
- NX
- stack-canary
- RELRO
- CET
- shadow-stack
- CFG
- seccomp
- checksec
- ATT&CK-T1203
- ATT&CK-T1068
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1203
- T1068
related_skills:
- offensive-basic-exploitation
- offensive-exploit-development
- offensive-crash-analysis
- offensive-exploit-dev-course
---
# Offensive: Exploit Mitigations & Bypasses

## When to Use

Use this skill after you have a memory-corruption primitive and `checksec` shows the target
is hardened — which, on any modern build, it is. Each mitigation removes a specific exploit
shortcut; each has a known bypass shape that costs you a leak, a brute, or a change of
control-target. This is the map from "what is enabled" to "what I now have to do." Consult it
when planning an exploit, when a chain that worked on a soft target fails on a hardened one,
or when you need to state, defensively, how much a given hardening actually buys.

The mitigations you will meet, in rough order of how often they stop people: **stack canary**
(needs a leak), **PIE + ASLR** (needs a leak), **Full RELRO** (moves your write target),
**NX** (forces ROP), and on newer stacks **CET shadow-stack/IBT** and Windows **CFG/ACG**.

**Authorization:** apply these techniques only to binaries you own, CTF targets, or software
inside an explicit written scope.

## Prerequisites

- `checksec` (pwntools) and `readelf`/`objdump` to read the actual hardening from the ELF.
- `gdb` + **pwndbg**/**GEF** with `vmmap`/`canary`/`checksec` commands.
- **ROPgadget**/**ropper**, **one_gadget**, and a matched libc for the leak math.
- **seccomp-tools** for syscall sandboxes; on Windows, WinDbg + the module's load config for
  CFG/ACG.

## The Detection Gate (read first — non-negotiable)

**A mitigation being present is not a bypass, and a version/flag being present is not a
mitigation being effective.** This is the grounding discipline: measure what is actually
enforced on the deployed binary, not what the compiler defaults suggest.

**NOT a real conclusion:**
- "It has PIE so it's unexploitable" — PIE is defeated by any single leak.
- "The source uses `-fstack-protector`" — canaries may be omitted on functions without arrays,
  and the check can be a partial-overwrite target; confirm at runtime.
- "CET is on so ROP is dead" — shadow-stack/IBT constrain but do not kill data-only, JOP-to-
  legal-target, or SROP-adjacent paths; and it must be enabled by *both* binary and kernel.

**IS a real conclusion:**
- `checksec` + `readelf -d` + a runtime `gdb` check agree on what is enforced.
- You have identified the specific leak/brute/target-swap that the enabled set requires, and
  the leak source actually exists in the target.

## Workflow

### Step 1 — Read the real hardening
```bash
checksec --file=./target            # RELRO / Canary / NX / PIE / FORTIFY
readelf -d ./target | grep -E 'BIND_NOW|FLAGS'   # BIND_NOW => Full RELRO
readelf -lW ./target | grep -E 'GNU_STACK|GNU_RELRO'
readelf -n ./target | grep -i -A2 'GNU_PROPERTY'  # IBT/SHSTK (CET) markers
cat /proc/sys/kernel/randomize_va_space           # 2 = full ASLR on the host
```
On Windows, read the PE load config: `dumpbin /loadconfig target.exe` (GuardCFFunctionTable ⇒
CFG). Record the enabled set — it drives every following choice.

### Step 2 — Stack canary → leak it, don't smash it
A canary sits between locals and the saved RIP; overwriting it blindly calls
`__stack_chk_fail`. Recover it, then include it verbatim in your overflow:
```python
# Format-string / OOB-read leak of the canary (ends in \x00 on x86_64):
io.sendline(b'%15$p')
canary = int(io.recvline(),16)
payload = b'A'*cookie_off + p64(canary) + b'B'*8 + p64(ret_target)
```
For a **forking** server the canary is constant per-process — brute it byte-by-byte (256 tries
max per byte, stop when the child does not crash):
```python
known = b''
for _ in range(8):
    for b in range(256):
        if not crashes(known + bytes([b])): known += bytes([b]); break
```

### Step 3 — ASLR/PIE → recover a base from one leak
Any leaked pointer defeats ASLR for its region: subtract the known symbol offset.
```python
# libc leak -> libc base; PIE code leak -> elf base
libc.address = leaked_libc_ptr - libc.sym['puts']
elf.address  = leaked_code_ptr - elf.sym['main']   # sets PIE base for all elf.sym/got
```
No leak available? **Partial overwrite**: only the low 12 bits of an address are ASLR-invariant
(page offset), so overwriting the last 1.5–2 bytes of a saved pointer redirects within the same
page with a small (4-bit) brute. On 32-bit, a full-base brute is ~8–16 bits — feasible on a
forking service.

### Step 4 — NX/DEP → return-oriented, not injected
NX means your data pages are not executable; reuse existing code. Build ROP (see
`offensive-basic-exploitation`); if you need executable memory, ROP a call to `mprotect`:
```bash
ROPgadget --binary ./libc.so.6 --re "pop rdi"    # rdi=addr
# chain: mprotect(page, len, RWX) then jump to shellcode you wrote via a read() ROP
```

### Step 5 — RELRO → pick the write target the level allows
```
No RELRO / Partial RELRO  -> GOT is writable: overwrite a GOT entry (e.g. free@got=system)
Full RELRO (BIND_NOW)     -> GOT is read-only: pivot to __free_hook/__malloc_hook (glibc<2.34),
                             FSOP/_IO vtable, __exit_funcs, or a saved return on the stack
```
Confirm with `readelf -d | grep BIND_NOW`. Full RELRO does not stop exploitation; it moves your
write off the GOT (see `offensive-exploit-development`).

### Step 6 — CET (Linux) / CFG (Windows) → constrained, not closed
- **Linux CET**: **IBT** requires every indirect *call/jmp* target to be `endbr64`; **shadow
  stack** cross-checks return addresses, breaking classic ROP `ret` chains. Bypass surface:
  data-only attacks (no control-flow hijack), calls to legal `endbr64` entry points (JOP/
  call-oriented into whole functions), and targets where the kernel or binary did **not** opt
  in (CET is off unless both the `GNU_PROPERTY` note and the kernel enable it — Step 1 tells
  you). Check: `readelf -n ./target | grep -i shstk`.
- **Windows CFG**: valid indirect-call targets are bitmap-checked. Bypasses historically used
  non-CFG modules, un-instrumented function pointers, return-address (CFG does not protect
  returns — that is what CET/RFG addresses), and JOP into valid CFG targets. **ACG** blocks
  making memory executable, forcing pure ROP/data-only.

### Step 7 — Sandbox (seccomp) → enumerate, then pick a syscall-legal payload
```bash
seccomp-tools dump ./target      # prints the BPF filter: which syscalls are allowed
```
If `execve`/`execveat` are blocked, drop the shell plan and ROP an **open/read/write** (ORW)
chain to exfil the flag, or use allowed syscalls only.

## Bypass Reference

| Mitigation | Detect | Bypass |
|-----------|--------|--------|
| Stack canary | `checksec` Canary=yes; `readelf -s` `__stack_chk_fail` | Leak it (fmtstr/OOB read); byte-brute on forking servers; overwrite `__stack_chk_fail@got` |
| PIE + ASLR | `checksec` PIE=yes; `randomize_va_space=2` | One leak → `elf.address`/`libc.address`; partial overwrite; 32-bit base brute |
| NX / DEP | `checksec` NX=enabled; `GNU_STACK` no-X | ROP / ret2libc; `mprotect`+shellcode; ret2dlresolve |
| Partial RELRO | `readelf -d` no BIND_NOW | Overwrite a GOT entry (`free@got`, `printf@got`) |
| Full RELRO | `readelf -d` BIND_NOW | GOT read-only → hooks (glibc<2.34) / FSOP / `__exit_funcs` / stack ret |
| CET (IBT+SHSTK) | `readelf -n` IBT/SHSTK note + kernel on | Data-only; call `endbr64` entries; targets where CET not opted in |
| Windows CFG/ACG | `dumpbin /loadconfig` GuardCF | Non-CFG module / unguarded ptr; return hijack; ACG → ROP-only |
| seccomp | `seccomp-tools dump` | ORW chain; use only allowed syscalls |
| FORTIFY_SOURCE | `checksec` FORTIFY; `_chk` symbols | Target non-fortified paths; the `%n` fmtstr guard blocks positional `%n` |

## Validation Gate (before reporting)

Confirm all three:

1. **What can the attacker do now?** For each enabled mitigation, show the concrete bypass you
   executed — the leaked canary/base, the write target you chose given RELRO, the ORW under
   seccomp — ending in control/impact. "Mitigations are on" is not a finding.
2. **What does the victim lose?** State the residual risk accurately: a fully hardened target
   where you have no leak may genuinely be non-exploitable *with this bug* — say so rather than
   overclaiming.
3. **Reproducible against the deployed build?** The detection matches the shipped binary and
   host (`checksec` + `readelf` + runtime), and the bypass lands with all mitigations enabled.

## Key Concepts

| Term | Definition |
|------|-----------|
| **ASLR/PIE** | Randomized module/heap/stack bases; defeated by leaking any one pointer per region |
| **Stack canary** | Random guard before saved RIP; overwrite triggers `__stack_chk_fail` — leak or brute it |
| **RELRO** | Partial = writable GOT (overwrite target); Full/BIND_NOW = read-only GOT (pivot targets) |
| **NX/DEP** | Non-executable data pages — forces code reuse (ROP) instead of injected shellcode |
| **CET (IBT + shadow stack)** | Enforces `endbr64` indirect-call targets and return-address integrity |
| **CFG / ACG (Windows)** | Bitmap-validated indirect-call targets; ACG forbids making memory executable |
| **seccomp** | Kernel BPF syscall filter — dictates whether `execve` or only ORW is possible |

## Tools & Systems

- **checksec / readelf / objdump** — the ground truth of what is enabled on the ELF
- **gdb + pwndbg/GEF** — `vmmap`, `canary`, runtime confirmation of ASLR/CET
- **ROPgadget / ropper / one_gadget** — build the NX-bypass chain
- **seccomp-tools** — dump the syscall filter to choose shell vs ORW
- **dumpbin / WinDbg** — read PE load config for CFG/ACG on Windows targets

## Common Pitfalls

- **Reading defaults, not the binary.** Compiler flags vary per function/build — confirm the
  canary/PIE/RELRO on the actual shipped file at runtime.
- **Smashing the canary.** Overflowing past it without leaking it just calls
  `__stack_chk_fail` — leak or brute first.
- **Assuming CET/CFG is total.** Both constrain indirect control flow but leave data-only and
  legal-target paths; and both require opt-in — verify it is actually enforced.
- **Overwriting a read-only GOT.** Under Full RELRO the GOT write silently fails — pivot targets.
- **Ignoring the sandbox.** A perfect ret2libc `system` is useless if seccomp blocks `execve`.
- **Declaring "unexploitable" too early.** No leak with *this* bug is not the same as no leak
  anywhere — hunt for an info leak before giving up.

## Related Skills & Chains

- **offensive-basic-exploitation** — provides the ROP/ret2libc mechanics this skill invokes for
  NX and PIE bypasses.
- **offensive-exploit-development** — consumes the chosen write-target (from the RELRO/hook
  analysis here) to build the heap/FSOP exploit.
- **offensive-crash-analysis** — an OOB **read** it classifies becomes the info leak that
  defeats canary/ASLR here.
- **offensive-exploit-dev-course** — the curriculum context; this is its mitigations module.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit; source: github.com/SnailSploit/offensive-checklist/blob/main/mitigations.md),
re-authored into Hannibal's skill format. Synthesized from public sources: the Linux ABI/CET
specification, Intel CET docs, Microsoft's CFG/ACG documentation, and the checksec/pwntools
projects.*
