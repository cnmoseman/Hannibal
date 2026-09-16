---
name: offensive-crash-analysis
description: 'Triages memory-corruption crashes (usually fuzzer output) and decides the
  one question that matters: is this crash exploitable, or is it only a denial of service?
  Covers reproducing and minimizing a crashing input, reading the fault in gdb+pwndbg/GEF
  and WinDbg (registers, faulting instruction, backtrace), interpreting AddressSanitizer
  and MemorySanitizer reports (heap/stack-buffer-overflow, use-after-free, double-free,
  SEGV on unknown address), classifying with the exploitable heuristics (PC control,
  write-what-where, near-NULL read), de-duplicating by crash bucket, and root-causing to
  the offending source line. Uses gdb/pwndbg, the exploitable classifier, ASAN/MSAN,
  WinDbg !exploitable, and afl-collect/casr. Use when a fuzzer produced crashing inputs
  and you must sort DoS from a real bug before writing an exploit. Activates for crash
  triage, ASAN report, use-after-free, exploitability, !exploitable, WinDbg, and SIGSEGV.

  '
domain: cybersecurity
subdomain: binary-exploitation
tags:
- crash-triage
- exploitability
- AddressSanitizer
- use-after-free
- WinDbg
- pwndbg
- casr
- afl-collect
- ATT&CK-T1203
- ATT&CK-T1068
- ATT&CK-T1499
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1203
- T1068
- T1499
related_skills:
- offensive-basic-exploitation
- offensive-exploit-development
- offensive-mitigations
- offensive-exploit-dev-course
---
# Offensive: Crash Triage & Exploitability Analysis

## When to Use

Use this skill the moment a fuzzer (AFL++, honggfuzz, libFuzzer, Syzkaller) hands you a pile
of crashing inputs, or when a target dies on a hand-crafted input and you need to know
whether it is worth an exploit. Triage is the gate between "the program crashed" and "I can
make the program do what I want." Most crashes are duplicates or non-exploitable
NULL-dereferences; the job is to find the few that give you a controllable primitive and to
prove it, cheaply, before spending days on a PoC.

A crash is high-value when the faulting instruction is a **write** to an attacker-influenced
address, when the **program counter** is loaded from attacker data, or when it is a
use-after-free/heap overflow (which usually generalize into strong primitives). It is
low-value when it is a read of a near-NULL pointer with no attacker influence over the
address.

**Authorization:** analyze only crashes from software you own, a CTF target, or a binary in
an explicit engagement scope. Reproducing a crash against a live third-party service to
"triage" it is unauthorized.

## Prerequisites

- The crashing input(s) and the exact target build (ideally one build **with** ASAN and a
  symbolized build for debugging).
- `gdb` + **pwndbg**/**GEF** and the **exploitable** classifier
  (`git clone https://github.com/jfoote/exploitable`), or **WinDbg** for Windows targets.
- **AddressSanitizer/UBSan/MSAN**-instrumented build (`clang -fsanitize=address,undefined`)
  and `llvm-symbolizer` on `PATH`.
- De-dup/triage tooling: **casr** (`cargo install casr`), **afl-collect** (`afl-utils`),
  and the original fuzzer's crash dir.

## The Triage Gate (read first — non-negotiable)

**A crash is a hypothesis about exploitability, not a conclusion. "Crashes" and "is
exploitable" are different claims — never merge them.** This is the grounding discipline:
classify against evidence, and label a DoS as a DoS.

**NOT evidence of exploitability:**
- A `SIGSEGV` reading a **near-NULL** address (`0x0`, `0x18`) with no attacker control over
  the pointer — that is a NULL-deref DoS.
- An `abort()` / assertion / stack-exhaustion (infinite recursion) crash — availability
  impact only.
- A single `!exploitable`/`exploitable` verdict trusted blindly — the classifiers are
  heuristics with known false "EXPLOITABLE" and false "NOT" calls; corroborate.

**IS evidence:**
- The faulting instruction is a **write** to an address you influence (`mov [rax], rbx`,
  `rax` = your data) → write-what-where candidate.
- `RIP`/`PC` is loaded from attacker bytes (corrupted return address, clobbered vtable/
  function pointer) → direct control.
- An ASAN `heap-use-after-free` / `heap-buffer-overflow` **WRITE** with a controllable size
  or freed-object contents.

Anything that is only a NULL read or an assert: log it as **DoS (T1499)** and move on. Do not
promote it to "vulnerability."

## Workflow

### Step 1 — Reproduce deterministically
```bash
ulimit -c unlimited
./target < crash-0001            # confirm it dies the same way every run
dmesg | tail                     # kernel: segfault at ADDR ip IP sp SP error CODE
```
If it only crashes intermittently, suspect uninitialized memory / a race — see
`offensive-toctou` and rebuild with MSAN.

### Step 2 — Get the ground truth from a sanitizer build
ASAN tells you the bug class, the exact access, and the source line for free:
```bash
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0
export ASAN_SYMBOLIZER_PATH=$(command -v llvm-symbolizer)
./target_asan < crash-0001
# Read the header line: e.g.
#  ==1234==ERROR: AddressSanitizer: heap-buffer-overflow ... WRITE of size 8
#  READ vs WRITE and the class (UAF / overflow / double-free) decide priority
```
`WRITE` overflow/UAF outranks `READ`; note the size and whether it is heap or stack.

### Step 3 — Inspect the fault in the debugger
```bash
gdb -q ./target
pwndbg> run < crash-0001
pwndbg> context                  # registers + faulting insn + backtrace in one view
pwndbg> x/i $pc                  # is the faulting instruction a read or a write?
pwndbg> bt                       # call path to the bug
pwndbg> vmmap                    # is the fault address near NULL, or in a mapped region?
```
The decisive facts: (a) is `$pc` attacker-controlled? (b) if it is a `mov [dst], src`, are
`dst`/`src` attacker-influenced? (c) how far is the fault address from a page boundary
(adjacent overflow vs wild pointer)?

### Step 4 — Run the exploitability classifier (as a hint, not a verdict)
```bash
gdb -q -batch \
  -ex "run < crash-0001" \
  -ex "exploitable" \
  -ex "quit" ./target
# Linux: jfoote/exploitable prints EXPLOITABLE / PROBABLY_EXPLOITABLE / UNKNOWN / NOT
```
Windows equivalent under WinDbg:
```
windbg -g -G -c "g; !exploitable -v; q" target.exe crash-0001
```
Treat the label as a bucket, then confirm it against your Step 3 reading.

### Step 5 — De-duplicate the crash corpus
Thousands of fuzzer crashes usually collapse to a handful of bugs. Bucket by call stack:
```bash
# casr: cluster by stack hash, keep one representative per bug
casr-san -o report.casrep -- ./target_asan @@ < crash-0001
casr-cluster -c casr_reports/ clustered/
# or afl-collect for AFL++ output
afl-collect -r -j 8 --crashdir crashes -- ./target_asan @@
```

### Step 6 — Minimize the winning input
Shrink to the smallest input that still triggers the same bucket — it makes root-cause and
PoC trivial:
```bash
afl-tmin -i crash-0001 -o crash-min -- ./target @@
# libFuzzer: ./target -minimize_crash=1 -runs=100000 crash-0001
```

### Step 7 — Root-cause to a line and pick the primitive
Map the ASAN allocation/free/access backtrace to source, name the bug (e.g. "UAF: object
freed in `handle_close()`, reused in `flush()`"), and state the primitive it yields
(controlled write / PC control / info leak). Hand a controllable overflow to
`offensive-basic-exploitation`; hand a heap UAF/double-free to `offensive-exploit-development`.

## Exploitability Classification Reference

| Faulting signature | Class | Verdict |
|--------------------|-------|---------|
| `mov [attacker_ptr], attacker_val` | write-what-where | High — PC control usually follows |
| `RIP`/`PC` = attacker bytes (bad `ret`, clobbered fn ptr) | control-flow hijack | High |
| ASAN `heap-use-after-free` **WRITE** | UAF write | High |
| ASAN `heap-buffer-overflow` **WRITE**, controllable size | linear/OOB write | High–Medium |
| ASAN `*-buffer-overflow` **READ** | info leak candidate | Medium (leak → defeats ASLR) |
| `SIGSEGV` read at near-NULL, no attacker control | NULL-deref | Low — DoS (T1499) |
| `abort`/assert/stack-exhaustion | logic/DoS | Low — DoS (T1499) |

## Validation Gate (before reporting)

Confirm all three:

1. **What can the attacker do now?** Name the primitive with evidence — "controlled write of
   0x8 bytes to `rax` (attacker-set) at `parse.c:212`", or "PC = `0x4141414141414141`". Not
   "it segfaults."
2. **What does the victim lose?** Code-execution path (write/PC control → RCE/LPE) vs. a
   crash-only DoS (availability). State which, and set severity accordingly — do not inflate a
   NULL-deref into "memory corruption RCE."
3. **Reproducible from a minimized input?** The bucket reproduces from `crash-min` on the
   real build, the class matches ASAN and the debugger, and a second analyst reaches the same
   verdict.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Exploitability triage** | Deciding whether a crash yields a usable primitive or is only a DoS |
| **Write-what-where** | A primitive letting you write a chosen value to a chosen address — the strongest generic |
| **Use-after-free (UAF)** | Access to freed memory; reallocating the slot lets the attacker control object contents |
| **Crash bucket** | A set of crashes sharing a root cause (grouped by stack hash) — de-dup unit |
| **near-NULL deref** | Fault at a small address from a NULL/offset pointer — almost always non-exploitable DoS |
| **exploitable / !exploitable** | GDB (Linux) and WinDbg heuristic classifiers — hints, not proofs |

## Tools & Systems

- **AddressSanitizer / MSAN / UBSan** — bug class, exact access (R/W + size), and source line
- **gdb + pwndbg/GEF** — registers, faulting instruction, backtrace, `vmmap` for fault locality
- **WinDbg + !exploitable** — the Windows equivalent triage and classifier
- **exploitable (jfoote)** — GDB plugin that buckets a crash into EXPLOITABLE/…/NOT
- **casr / afl-collect** — cluster and de-duplicate large crash corpora
- **afl-tmin / libFuzzer -minimize_crash** — shrink the trigger to its essence

## Common Pitfalls

- **Trusting the classifier blindly.** `EXPLOITABLE`/`!exploitable` are heuristics; a
  near-NULL write can be tagged high and a real UAF tagged unknown — corroborate in the debugger.
- **Reporting duplicates.** 3,000 crashes are often 5 bugs; de-dup by stack before triaging or
  you drown in noise.
- **Confusing READ and WRITE.** An OOB read is (at best) an info leak; an OOB write is the
  exploit primitive — the ASAN header says which.
- **Promoting a NULL-deref.** A crash at `0x0` with no pointer control is a DoS, not memory
  corruption — label it T1499.
- **Skipping minimization.** A 4 MB crashing input hides the root cause; `afl-tmin` first.
- **Analyzing the non-sanitized build only.** Without ASAN you miss the allocation/free
  backtraces that make UAF/overflow obvious.

## Related Skills & Chains

- **offensive-basic-exploitation** — receives a confirmed controllable overflow / PC-control
  crash and turns it into a shell.
- **offensive-exploit-development** — receives a UAF/double-free/heap-overflow and grooms the
  heap into a weaponized exploit.
- **offensive-mitigations** — an OOB **read** here becomes the info leak that skill uses to
  defeat ASLR/canaries.
- **offensive-exploit-dev-course** — the curriculum context (crash analysis is its Week 4)
  that this skill operationalizes.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit; source: github.com/SnailSploit/offensive-checklist/blob/main/4-crash-analysis.md),
re-authored into Hannibal's skill format. Methodology synthesized from public sources: the
AddressSanitizer docs, jfoote/exploitable, Microsoft's !exploitable, and the CASR project.*
