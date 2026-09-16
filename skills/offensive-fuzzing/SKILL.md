---
name: offensive-fuzzing
description: 'Runs coverage-guided and generation fuzz campaigns to find memory-safety and
  logic bugs in file parsers, network protocols, libraries, language runtimes, and kernel
  drivers. Covers fuzzer selection (AFL++ greybox with CmpLog, in-process libFuzzer,
  honggfuzz persistent mode, boofuzz for stateful network protocols, syzkaller for the
  Linux kernel), harness authoring, seed-corpus curation and minimization (afl-cmin /
  afl-tmin), sanitizer oracles (ASan/UBSan/MSan/TSan), coverage measurement (lcov,
  SanitizerCoverage), and crash triage/dedup (crashwalk, casr) that turns a raw crash
  into a ranked, reproducible bug. Use when standing up a fuzzing harness, choosing a
  fuzzer for a target, curating a corpus, or triaging fuzzer output. Activates for
  afl-fuzz, afl-cc, CmpLog, LLVMFuzzerTestOneInput, honggfuzz, boofuzz, ASAN_OPTIONS,
  crashwalk, and crashes/ directories.

  '
domain: cybersecurity
subdomain: vulnerability-research
tags:
- fuzzing
- AFL++
- libFuzzer
- honggfuzz
- boofuzz
- coverage-guided
- crash-triage
- AddressSanitizer
- ATT&CK-T1587.004
- ATT&CK-T1588.006
- ATT&CK-T1203
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
source: https://github.com/SnailSploit/Claude-Red
mitre_attack:
- T1587.004
- T1588.006
- T1203
related_skills:
- offensive-fuzzing-course
- offensive-bug-identification
- offensive-vuln-classes
- offensive-crash-analysis
---
# Offensive: Fuzzing

## When to Use

Use this skill when you have a target that parses attacker-influenced input and you want a
crash-finding engine pointed at it: a file-format parser (image/media/document/archive), a
network protocol implementation, a library exposing a well-defined entry point, a language
runtime, or a kernel driver. Fuzzing throws mutated inputs at that entry point at thousands
of executions per second and detects when one drives the target into memory corruption,
an assertion, a hang, or a sanitizer trap.

A target is high-value for fuzzing when it is:

- **Pure input-to-output** — bytes in, result out, no network/filesystem side effects
  (image/media decoders are the canonical example).
- **Deterministic** — the same input reproduces the same path (non-determinism wrecks
  coverage feedback and crash reproduction).
- **Complex and untrusted** — hand-written parsers with many optional fields, length
  prefixes, and nested structures, especially recently changed or previously patched code.

**Authorization:** fuzz only code you are authorized to test. Fuzzing can corrupt data,
exhaust disk/RAM on the fuzzing host, and (for network/kernel targets) crash live services
or the host OS — run it in a disposable VM/container, never against production.

## Prerequisites

- **AFL++** (`afl-fuzz`, `afl-cc`/`afl-clang-fast`/`afl-clang-lto`, `afl-cmin`, `afl-tmin`,
  `afl-showmap`, `afl-whatsup`, `afl-cov`) — the greybox workhorse.
- **LLVM/Clang** with libFuzzer and sanitizer runtimes (ASan, UBSan, MSan, TSan).
- **honggfuzz** (`honggfuzz`, `hfuzz-clang`) — persistent mode, hardware-assisted feedback.
- **boofuzz** (`pip install boofuzz`) — stateful network-protocol generation fuzzing.
- **Triage/coverage:** `crashwalk` (`cwtriage`, `cwdump`), `casr`, `lcov` + `genhtml`, `gdb`.
- A source build where possible; for binary-only targets, AFL++ QEMU/frida mode.
- A disposable Linux VM with `kernel.core_pattern=core` and CPU governor pinned.

## The Fuzzing Gate (read first — non-negotiable)

**A crash is not a vulnerability, and coverage is not a bug.** This is the grounding
discipline for fuzzing: raw fuzzer output is a lead, not a finding.

**NOT a result:**
- A `crashes/` directory with 4,000 files — that is one bug hit 4,000 times until you
  dedup, or noise from a broken harness (e.g. the harness itself leaks/aborts).
- Rising edge coverage — it means the fuzzer is exploring, not that it found anything.
- A crash that only fires under the fuzzer's instrumentation and never reproduces on a
  clean build — likely a harness artifact, not a target bug.

**IS a result:**
- A **minimized** input (`afl-tmin`) that **reproduces** a sanitizer report (ASan/UBSan)
  on a clean, standalone build of the target, with a stack trace in the target's code.
- A deduplicated crash bucket with a distinct root-cause stack (crashwalk/casr), classified
  by bug type (heap-overflow / UAF / OOB-read / assertion / hang).

If it does not reproduce outside the fuzzer with a minimized input, retract it and fix the
harness first.

## Workflow

### Step 1 — Pick the fuzzer and write the harness
Choose from the Fuzzer Selection Reference below. For a source-available library, an
in-process harness gives the highest exec/s:
```cpp
// harness.cc — libFuzzer / AFL++ persistent entry point
#include <cstdint>
#include <cstddef>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_target(data, size);   // the one function under test — no I/O, no globals leaking
    return 0;                   // non-zero is reserved; always return 0
}
```
Keep the harness deterministic and stateless: reset any global state each call, cap input
size if the parser allocates proportionally, and do the minimum work to reach the parser.

### Step 2 — Build with instrumentation + a sanitizer oracle
```bash
# AFL++ greybox build (source)
export CC=afl-cc CXX=afl-c++
export AFL_USE_ASAN=1 AFL_USE_UBSAN=1
./configure && make -j"$(nproc)"

# A second CmpLog build to defeat magic-byte / checksum comparisons
AFL_LLVM_CMPLOG=1 CC=afl-cc make -j"$(nproc)" -o target.cmplog

# In-process libFuzzer build (Clang)
clang++ -g -O1 -fsanitize=fuzzer,address,undefined harness.cc target.c -o target_libfuzzer
```
The sanitizer is the oracle: without ASan, a heap overflow often runs silently and the
fuzzer never records a crash.

### Step 3 — Build and minimize the seed corpus
```bash
# Seed from the target's own test suite / real samples — never /dev/urandom
mkdir raw seeds
cp /path/to/valid_samples/* raw/
afl-cmin -i raw -o seeds -- ./target @@       # drop seeds that add no coverage
for f in seeds/*; do afl-tmin -i "$f" -o "$f.min" -- ./target @@ && mv "$f.min" "$f"; done
```
Corpus quality beats corpus size: a handful of minimized, diverse valid inputs reaches deep
parser code that random bytes never will.

### Step 4 — Launch an AFL++ parallel campaign
```bash
echo core | sudo tee /proc/sys/kernel/core_pattern
# Main instance (deterministic + havoc), with a format dictionary
afl-fuzz -M main -i seeds -o findings -x target.dict -- ./target @@
# Secondaries: one bound to the CmpLog build, others havoc-only (separate terminals/tmux)
afl-fuzz -S cmp -c ./target.cmplog -i seeds -o findings -- ./target @@
afl-fuzz -S s1  -i seeds -o findings -- ./target @@
afl-whatsup findings          # aggregate speed, paths, unique crashes across the fleet
```

### Step 5 — In-process libFuzzer (fast, source-available)
```bash
mkdir corpus && cp seeds/* corpus/
./target_libfuzzer corpus/ -jobs=$(nproc) -max_len=65536 -timeout=10
# Reproduce a saved crash and print the ASan report
./target_libfuzzer crash-<sha1>
```

### Step 6 — honggfuzz (persistent, hardware feedback)
```bash
# Compile persistent-mode harness
hfuzz-clang -fsanitize=address harness.c target.c -o target_hf
# ___FILE___ is honggfuzz's input placeholder; -P = persistent, -n = threads
honggfuzz -i corpus -P -n "$(nproc)" -- ./target_hf ___FILE___
```

### Step 7 — Stateful network protocols with boofuzz
```python
# proto_fuzz.py — generation fuzzing of a length-prefixed protocol
from boofuzz import Session, Target, TCPSocketConnection, Request, Block, Size, String, Static
session = Session(target=Target(connection=TCPSocketConnection("10.10.10.20", 9999)))
req = Request("cmd", children=(
    Static("verb", default_value="LOGIN "),
    Size("len", block_name="body", length=4, endian=">"),
    Block("body", children=(String("user", default_value="admin"),)),
))
session.connect(req)
session.fuzz()      # web UI + crash log at http://127.0.0.1:26000
```
boofuzz drives the protocol state machine (handshake → auth → command), which coverage-only
byte fuzzers cannot reach on their own.

### Step 8 — Measure coverage and unstick a stalled campaign
```bash
afl-cov -d findings --coverage-cmd "./target_gcov @@" --code-dir . # lcov/genhtml report
genhtml coverage.info -o cov_html                                  # inspect cold paths
```
If `pending_favs` hits zero and coverage plateaus: add a dictionary (`-x`), bind a secondary
to the CmpLog build (Step 4), enable the MOpt scheduler (`-L 0`), grow `AFL_MAP_SIZE`, or
seed new inputs that reach the cold code the coverage report exposed.

### Step 9 — Triage, dedup, and classify crashes
```bash
# crashwalk: replay every crash under GDB+exploitable, bucket by root cause
cwtriage -root findings -match crashes -- ./target @@
cwdump ./crashwalk.db | less           # ranked, deduped, with exploitability heuristic
# Or casr for ASan-native dedup
casr-afl -i findings -o casr_reports && casr-cluster -c casr_reports casr_unique
# Confirm on a clean build with the minimized input
ASAN_OPTIONS=abort_on_error=1:symbolize=1 ./target_clean crash.min 2>asan.log
```

## Fuzzer Selection Reference

| Target | First choice | Why |
|--------|--------------|-----|
| Source-available library / parser | libFuzzer or AFL++ persistent | In-process, highest exec/s, precise coverage |
| Whole binary, source available | AFL++ (`afl-cc` + CmpLog secondary) | Coverage + magic-byte/checksum solving |
| Binary-only executable | AFL++ QEMU (`-Q`) or frida mode | No source needed; slower |
| Stateful network daemon | boofuzz (generation) | Drives handshake/auth state machine |
| Hard checksums / magic headers | AFL++ CmpLog (`-c`) | Instruments comparisons, splits multi-byte checks |
| Linux kernel syscalls / drivers | syzkaller | Syscall descriptions, KASAN, multi-threaded races |
| Windows/snapshot targets | wtf / Nyx (AFL++) | Full-VM snapshot reset for stateful targets |

## Validation Gate (before reporting)

Confirm all three — this is the grounding gate that separates a bug from fuzzer noise:

1. **What did you actually recover?** A minimized input plus a sanitizer report whose stack
   lands in the target's code — name the bug class (heap-buffer-overflow, UAF, OOB-read,
   integer-overflow, assertion, hang) and the faulting function.
2. **What does the victim lose?** Triage impact: does the crash give a write primitive
   (potential RCE), a read primitive (info leak), or only a DoS? A hang/OOM is availability
   only — do not inflate it to RCE without an exploitability path.
3. **Reproducible from scratch?** The minimized input reproduces on a clean, non-fuzzer
   build of a named version, and a second person can rebuild and hit the same trace.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Coverage-guided** | Fuzzer keeps inputs that reach new edges (AFL++ bitmap), evolving toward deeper code |
| **Harness** | Target-specific glue that feeds fuzzer input into one entry point (`LLVMFuzzerTestOneInput`) |
| **CmpLog** | AFL++ instrumentation that logs comparison operands to solve magic bytes/checksums |
| **Persistent mode** | Loop the harness in one process (no fork per input) for a large exec/s gain |
| **Sanitizer oracle** | ASan/UBSan/MSan turn silent corruption into an immediate, symbolized crash |
| **Corpus minimization** | `afl-cmin` (drop redundant files) + `afl-tmin` (shrink each file) preserving coverage |

## Tools & Systems

- **AFL++** — greybox coverage-guided fuzzing, CmpLog, MOpt, QEMU/frida binary-only modes.
- **libFuzzer** — in-process, coverage-guided fuzzing for source-available entry points.
- **honggfuzz** — persistent mode with hardware (Intel PT) feedback and built-in crash dedup.
- **boofuzz** — generation/protocol fuzzing that walks a stateful network protocol.
- **AddressSanitizer / UBSan / MSan / TSan** — the crash oracles; ASan is the default.
- **crashwalk / casr** — replay, dedup, and classify crashes with exploitability heuristics.
- **lcov + genhtml / afl-cov** — coverage reports to find cold paths and guide seeds.

## Common Pitfalls

- **No sanitizer = missed bugs.** Without ASan, heap overflows run silently and never crash;
  always build the fuzzing binary with a sanitizer oracle.
- **Reporting the crash count, not the bug count.** 4,000 crash files are usually one bug —
  dedup with crashwalk/casr before you count anything.
- **Random-byte seeds.** They die in the format validator; seed from valid samples so the
  fuzzer mutates real structure and reaches deep code.
- **Non-deterministic harness.** Leaked global state, time/PRNG, or threads make coverage
  meaningless and crashes non-reproducible — reset state every call.
- **Harness bugs mistaken for target bugs.** A crash that only fires in-harness and not on a
  clean standalone build is your bug, not theirs — reproduce before reporting.
- **Fuzzing on the host OS.** Kernel/network fuzzing crashes the machine; always use a
  disposable VM with a saved snapshot.

## Related Skills & Chains

- **offensive-fuzzing-course** — the step-by-step curriculum (AFL++/FuzzTest/honggfuzz/
  syzkaller labs) that teaches the workflow this skill operationalizes.
- **offensive-bug-identification** — recon/attack-surface mapping that picks *what* to fuzz
  and where the harness entry point should sit.
- **offensive-vuln-classes** — names the bug class a triaged crash belongs to and its
  exploitation shape (UAF, integer overflow, type confusion, etc.).
- **offensive-crash-analysis** — takes a deduped crash from Step 9 through root-cause and
  exploitability analysis toward a working primitive.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Methodology synthesized from public
research — AFL++/libFuzzer/honggfuzz documentation, Google OSS-Fuzz, and Zeller et al.'s
"The Fuzzing Book".*
