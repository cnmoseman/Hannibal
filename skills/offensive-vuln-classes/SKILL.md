---
name: offensive-vuln-classes
description: 'A grounded field guide to the vulnerability classes that matter for exploit
  development, each mapped to its CWE and a real, recent CVE case study you can study end to
  end. Covers memory-safety bugs (stack/heap overflow CWE-121/122, use-after-free CWE-416,
  out-of-bounds read CWE-125, uninitialized memory CWE-457, reference-count/refcount errors
  CWE-911), integer and type bugs (integer overflow/underflow CWE-190/191, signed-unsigned
  confusion CWE-195, type confusion CWE-843), logic and concurrency (race/TOCTOU CWE-362/367,
  double-fetch, auth-logic bypass CWE-287), and format-string CWE-134. For each class it gives
  the root-cause code pattern, how it becomes a primitive, and a CVE (libWebP CVE-2023-4863,
  netfilter CVE-2022-32250, V8 CVE-2024-7971, Windows TCP/IP CVE-2024-38063, and more). Use
  when identifying, teaching, or researching a bug class or a specific CVE pattern. Activates
  for buffer overflow, use-after-free, type confusion, integer overflow, TOCTOU, format string,
  and CVE case study.

  '
domain: cybersecurity
subdomain: vulnerability-research
tags:
- vulnerability-classes
- memory-corruption
- use-after-free
- type-confusion
- integer-overflow
- TOCTOU
- CWE
- CVE-case-study
- ATT&CK-T1587.004
- ATT&CK-T1588.006
- ATT&CK-T1203
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
source: https://github.com/SnailSploit/offensive-checklist/blob/main/1-vulnerability-classes.md
mitre_attack:
- T1587.004
- T1588.006
- T1203
related_skills:
- offensive-bug-identification
- offensive-fuzzing
- offensive-crash-analysis
- offensive-exploit-dev-course
---
# Offensive: Vulnerability Classes

## When to Use

Use this skill to put a name, a CWE, and an exploitation shape to a bug — whether you are
teaching the foundations of exploit development, triaging a crash from a fuzzer, reversing a
patch, or deciding whether a candidate from an audit is worth chasing. Each class here is
paired with the root-cause code pattern and a real, recent CVE so the abstract class maps onto
something you can read the patch for. This is the "week 1" knowledge base that
`offensive-bug-identification` and `offensive-fuzzing` feed into: once you know the class, you
know the primitive it yields and the mitigations that stand in the way.

The high-value classes, in the order attackers usually value them:

- **Memory-safety corruption** — heap overflow and use-after-free lead most RCE chains
  (browsers, media parsers, kernel).
- **Type confusion** — the dominant JIT/browser bug class; clean read/write primitives.
- **Integer/signed-unsigned bugs** — the upstream cause of many "overflow" CVEs.
- **Logic/concurrency** — auth bypass, TOCTOU, and double-fetch that need no memory corruption.

**Authorization:** studying CVE writeups and patches is unrestricted; *reproducing* a bug on a
system requires authorization and a disposable lab. Build the vulnerable version yourself; do
not test against anything you do not own or have written scope for.

## Prerequisites

- A disposable VM matching each case study's platform (Linux/Windows/browser).
- Debugging + oracle stack: GDB+GEF or WinDbg; ASan/UBSan/MSan (userland), KASAN (kernel).
- Source or symbols for the vulnerable version, plus the vendor patch to diff against.
- Reference set: MITRE CWE, the CVE's advisory + public PoC, and the class primers below.

## The Class Gate (read first — non-negotiable)

**A crash or a code pattern only becomes a "class" once you can name what primitive it yields.**
This is the grounding discipline: labeling a bug is not the same as understanding it.

**NOT a classification:**
- "It's an overflow" with no idea whether it is stack vs heap, read vs write, or bounded.
- Matching a CWE from the crash signal alone (a `SIGSEGV` is not automatically a write bug).
- Assuming exploitability from the class name — many OOB reads are info-leak-only; many
  overflows are unreachable or already mitigated.

**IS a classification:**
- The class + CWE, the corrupted object/lifetime, and the primitive (write-what-where, OOB
  read/info-leak, arbitrary-free, control-flow hijack) it provides.
- The mitigations in the way (ASLR/DEP/CET/CFI/safe-linking/PAC/MTE) and whether the class
  supplies the info leak needed to defeat them.

## Workflow (per-class identification -> primitive)

### Step 1 — Memory-safety corruption classes
Recognize the pattern, then name the primitive.
```c
// Stack overflow (CWE-121): unbounded copy into a fixed stack buffer
char buf[64]; strcpy(buf, attacker_input);      // overwrites saved RIP/RBP
// Heap overflow (CWE-122): write past a heap allocation -> corrupt adjacent object/metadata
char *p = malloc(n); memcpy(p, src, m);         // m > n
// Use-after-free (CWE-416): dangling pointer after free -> reclaim with attacker object
free(obj); obj->vtable->fn();                    // fn() now attacker-controlled
// Out-of-bounds read (CWE-125): leak adjacent memory (pointers, KASLR) -> info leak
// Uninitialized memory (CWE-457): stale stack/heap contents copied to output -> info leak
```
Case studies to read end to end:
- **Heap overflow — libWebP CVE-2023-4863**: `BuildHuffmanTable()` writes past its buffer on
  malformed Huffman data; zero-click RCE across every app that decodes WebP.
- **UAF — netfilter nf_tables CVE-2022-32250**: a `NFT_STATEFUL_EXPR` refcount error frees a
  live expression; unprivileged LPE via user namespaces (an example of CWE-911 driving CWE-416).
- **OOB read — AMDGPU EDID parsing CVE-2024-53108**: slab-OOB read leaking kernel memory.
- **Uninitialized memory — netfilter `nft_pipapo_walk` CVE-2024-26581**: stack variable leaked
  to userspace -> KASLR bypass, the first stage of many LPE chains.

### Step 2 — Integer and type bugs (the upstream cause)
Integers feed sizes and indices; getting them wrong manufactures the memory bug above.
```c
// Integer overflow (CWE-190): size wraps small -> under-allocation -> heap overflow
size_t sz = a + b;  char *p = malloc(sz);  memcpy(p, src, real_len);
// Signed->unsigned (CWE-195): negative signed size becomes huge unsigned
int size = f1 - f2;             // f2 > f1 -> -6
gst_buffer_new_and_alloc((guint64)size);   // 0xFFFFFFFFFFFFFFFA
```
Case studies:
- **Signed->unsigned — GStreamer CVE-2024-47606**: `qtdemux_parse_theora_extension` underflow
  -> huge size -> alloc-add wraps to a tiny block -> `memcpy` overflow -> function-pointer hijack.
- **Integer underflow — Windows TCP/IP CVE-2024-38063**: IPv6 extension-header size math
  underflows -> kernel heap overflow -> unauthenticated, potentially wormable RCE (CVSS 9.8).
- **Type confusion — V8 TurboFan CVE-2024-7971**: `CheckBounds` elimination confuses SMI vs
  HeapNumber -> fake JSArray -> OOB r/w -> WASM RWX -> sandbox escape. Type confusion is the
  browser bug class: it yields `addrof`/`fakeobj` directly.

### Step 3 — Logic and concurrency (no memory corruption required)
These bypass security without touching a byte of the heap.
```
Race / TOCTOU (CWE-362/367):
  1. check: kernel validates resource permission/state
  2. [race window] attacker swaps the resource (symlink swap, object replace)
  3. use:   kernel operates on the now-changed resource
Double-fetch: kernel reads user memory twice; attacker changes it between reads
Auth-logic bypass (CWE-287): missing/incorrect check -> access without credentials
```
Case studies:
- **TOCTOU — Windows kernel CVE-2024-26218**: check/use gap in a kernel resource -> LPE to SYSTEM.
- **Double-fetch — KVM SEV `VMGEXIT` CVE-2023-4155**: reason code read twice -> recursive handler
  -> hypervisor stack overflow (guest-to-host DoS, escape without stack guard pages).
- **Auth-logic — PAN-OS CVE-2024-0012**: management-interface auth bypass -> unauthenticated admin.
- **Arbitrary write — AppLocker `appid.sys` CVE-2024-21338**: IOCTL calls an arbitrary kernel
  function pointer; corrupt `KTHREAD.PreviousMode` -> kernel r/w. Write-what-where is the
  canonical ultimate primitive, however it is reached.

### Step 4 — Format string (CWE-134), the self-contained class
```c
syslog(LOG_INFO, user_input);   // VULNERABLE: user controls the format string
printf(user_input);             // %p/%x = arbitrary read; %n = arbitrary write
```
- **ASUS router CVE-2023-35086**: `logmessage_normal` passes user input as the `syslog` format
  string; `%p` leaks the stack (defeats ASLR), `%n` overwrites a pointer -> root RCE.

### Step 5 — Confirm the class and its exploitability
For any candidate: name the class + CWE, identify the corrupted object and lifetime, state the
primitive, and list the mitigations that must fall (and whether the same or a paired bug
supplies the info leak to defeat them). Then hand off to crash-analysis/exploit-dev.

## CWE / CVE Class Matrix

| Class | CWE | Primitive | Case study |
|-------|-----|-----------|------------|
| Stack buffer overflow | CWE-121 | Overwrite saved RIP -> control flow | QNAP QTS CVE-2024-27130 |
| Heap buffer overflow | CWE-122 | Corrupt adjacent object/metadata -> RCE | libWebP CVE-2023-4863 |
| Use-after-free | CWE-416 | Reclaim freed object -> control/r-w | netfilter CVE-2022-32250 |
| Out-of-bounds read | CWE-125 | Info leak (pointers/KASLR) | AMDGPU CVE-2024-53108 |
| Uninitialized memory | CWE-457 | Info leak -> ASLR bypass | netfilter CVE-2024-26581 |
| Integer overflow/underflow | CWE-190/191 | Under-alloc -> heap overflow | Windows TCP/IP CVE-2024-38063 |
| Signed/unsigned confusion | CWE-195 | Huge size -> overflow | GStreamer CVE-2024-47606 |
| Type confusion | CWE-843 | addrof/fakeobj -> OOB r/w | V8 CVE-2024-7971 |
| Race / TOCTOU | CWE-362/367 | State desync -> privilege | Windows CVE-2024-26218 |
| Auth-logic bypass | CWE-287 | Access without credentials | PAN-OS CVE-2024-0012 |
| Write-what-where | CWE-123 | Arbitrary kernel write | AppLocker CVE-2024-21338 |
| Format string | CWE-134 | Arbitrary read (%x) / write (%n) | ASUS CVE-2023-35086 |

## Validation Gate (before reporting)

1. **What did you actually establish?** The class + CWE, the corrupted object/lifetime, and the
   concrete primitive — not just "a crash" or a CWE guessed from the signal.
2. **What does the victim lose?** Map primitive to impact: control-flow hijack -> RCE, kernel
   write -> LPE, OOB/uninit read -> info leak/ASLR defeat, TOCTOU/logic -> privilege/auth bypass.
3. **Reproducible / groundable?** A PoC or a patch-diff on a named version that demonstrates the
   pattern, and the list of mitigations the exploit must defeat.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Primitive** | The capability a bug yields: write-what-where, OOB read, arbitrary free, control-flow hijack |
| **Info leak** | An OOB/uninitialized read that discloses addresses to defeat ASLR/KASLR |
| **Type confusion** | Treating an object as the wrong type; different layouts expose r/w primitives (JITs) |
| **TOCTOU** | Time-of-check to time-of-use race: resource changes between validation and use |
| **Double-fetch** | Privileged code reads user memory twice, assuming it is unchanged |
| **Refcount error** | Incorrect increment/decrement/overflow of a lifetime counter -> premature free (UAF) |

## Tools & Systems

- **MITRE CWE** — the canonical taxonomy each class maps to; use it to name findings precisely.
- **ASan/UBSan/MSan, KASAN** — the oracles that reveal which class a crash actually is.
- **GDB+GEF / WinDbg** — inspect corrupted objects, lifetimes, and the achieved primitive.
- **BinDiff / Ghidriff** — read the vendor patch to confirm the class and the missing check.
- **Public PoCs / advisories** — study the referenced CVEs end to end (bug -> primitive -> RCE).

## Common Pitfalls

- **Naming the class from the crash signal.** A `SIGSEGV` does not tell you read vs write, stack
  vs heap — inspect the access and the object before labeling.
- **Assuming exploitability from the class.** Many OOB reads are info-leak-only; many overflows
  are unreachable or fully mitigated. State the primitive, not the label.
- **Ignoring the info-leak requirement.** Modern chains need an info leak to beat ASLR/CET/PAC;
  a write primitive alone is often not enough.
- **Treating logic bugs as second-class.** Auth bypass and TOCTOU (no memory corruption) can be
  as impactful as RCE and are often easier to weaponize reliably.
- **Missing the upstream integer bug.** The "heap overflow" is frequently a symptom; the root
  cause (and the right fix to diff for) is the integer/signed-unsigned error.

## Related Skills & Chains

- **offensive-bug-identification** — finds candidates; this skill names their class and primitive.
- **offensive-fuzzing** — a triaged crash is classified here before exploitation.
- **offensive-crash-analysis** — root-causes the crash and confirms the primitive named here.
- **offensive-exploit-dev-course** — the surrounding curriculum; this is its foundational module.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit) and the offensive-checklist vulnerability-classes notes, re-authored into
Hannibal's skill format. Class taxonomy from MITRE CWE; case studies from the cited public CVE
advisories and PoCs.*
