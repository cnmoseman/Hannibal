---
name: offensive-bug-identification
description: 'Systematic vulnerability identification: mapping an attack surface, then hunting
  bugs across static analysis (manual source review, weggli/Semgrep/CodeQL/Joern semantic
  queries, Ghidra decompilation), binary patch diffing (BinDiff, Ghidriff, winbindex,
  symchk) to reverse n-days from vendor patches, dynamic analysis (DynamoRIO/Frida coverage,
  dynamic taint, symbolic execution with angr/Triton), and coverage-first fuzzing recon that
  routes findings to a fuzzer. Covers where to look (Windows user/kernel, io_uring, eBPF,
  browser JIT, TEEs, containers, network protocol parsers) and a post-crash triage rubric.
  Use when auditing a codebase or binary, triaging a bug-bounty target, reversing a patch,
  or building a vulnerability-research pipeline. Activates for code audit, taint analysis,
  patch diffing, weggli, CodeQL, Ghidra, BinDiff, drcov, and attack-surface mapping.

  '
domain: cybersecurity
subdomain: vulnerability-research
tags:
- vulnerability-research
- code-review
- patch-diffing
- taint-analysis
- symbolic-execution
- CodeQL
- weggli
- Ghidra
- ATT&CK-T1587.004
- ATT&CK-T1588.006
- ATT&CK-T1203
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
source: https://github.com/SnailSploit/offensive-checklist/blob/main/bug-identification.md
mitre_attack:
- T1587.004
- T1588.006
- T1203
related_skills:
- offensive-fuzzing
- offensive-vuln-classes
- offensive-crash-analysis
- offensive-exploit-development
---
# Offensive: Bug Identification

## When to Use

Use this skill at the start of a vulnerability-research effort, before you point a fuzzer or
a debugger at anything: you have a target (a codebase, a binary, a device, a bug-bounty
scope) and you need to decide *where* the bugs are and *which technique* will surface them.
Bug identification is the funnel — recon and attack-surface mapping, then the right mix of
static analysis, patch diffing, dynamic analysis, and fuzzing — that turns "this product" into
"this function processes attacker-controlled length fields without a bounds check."

A target is high-value when it:

- **Parses untrusted input in a memory-unsafe language** — C/C++ parsers for files, network
  protocols, or IPC (the recurring source of memory-corruption CVEs).
- **Exposes a privileged boundary** — kernel drivers (IOCTL), setuid binaries, hypervisor
  hypercalls, TEE/secure-enclave calls, container/namespace edges.
- **Ships frequent patches** — vendors that release monthly updates give you a steady supply
  of n-days to reverse via patch diffing.

**Authorization:** analyzing binaries you own or open source is generally fine; *testing*
findings against a live system requires written scope. Reverse engineering may also be
constrained by license/EULA — confirm before you begin.

## Prerequisites

- **Static:** Ghidra 11+ or IDA, `weggli`, Semgrep, CodeQL, Joern; `rhabdomancer`/`haruspex`
  for headless IDA triage.
- **Patch diffing:** BinDiff, `ghidriff`, Diaphora, `winbindex`, `symchk` (Debugging Tools),
  `expand`/UUP for Windows updates; `debuginfod` for Linux.
- **Dynamic:** GDB+GEF or WinDbg, DynamoRIO (`drrun -t drcov`), Frida, `lcov`+`genhtml`.
- **Taint/symbolic:** Triton, angr, KLEE; `driller` to combine symbolic execution with fuzzing.
- **Oracles:** ASan/UBSan/MSan (userland), KASAN/KCOV (kernel).
- A disposable VM matching the target OS/arch; two VM snapshots (pre- and post-patch) for diffing.

## The Grounding Gate (read first — non-negotiable)

**A candidate is a hypothesis until an attacker-controlled input reaches the dangerous sink.**
This is the discipline that separates real bug identification from grep hits.

**NOT a vulnerability:**
- A `strcpy`/`memcpy`/`sprintf` grep hit — most are on constant or already-bounded data.
- A function that *changed* in a patch — patches bundle features and refactors, not just fixes.
- A static-analyzer "warning" with no traced path from an input source to the sink.
- A version banner that maps to a CVE — that is a lead for diffing, not a confirmed bug.

**IS a lead worth escalating:**
- A traced data-flow path: a named **source** (syscall/IOCTL/parser entry/network read) to a
  named **sink** (unbounded copy, size arithmetic, pointer deref) with no adequate check.
- A patch-diff delta that *adds a check* (bounds, size, privilege) on a path reachable from
  attacker input — the removed-precondition tells you the bug.

If you cannot name the source, the sink, and the missing check, keep analyzing; do not report.

## Workflow

### Step 1 — Map the attack surface
Enumerate every place attacker-influenced data enters, then rank by privilege and reachability.
```bash
# Windows user-mode: shared memory, RPC, named pipes, ALPC, window messages, file/network I/O
# Kernel: driver IOCTLs and their DeviceIoControl entry points
#   List device objects a low-priv user can open:
accesschk.exe -w \Device               # (Sysinternals; find writable device objects)
# Linux modern hotspots: io_uring (SQE size/offset confusions), userfaultfd (TOCTOU),
#   seccomp user-notifier (confused deputy), eBPF verifier/JIT (bpf() syscall)
grep -rniE 'copy_from_user|copy_to_user|get_user|__get_user' drivers/ | head
# Network/parsers: QUIC/HTTP2/HTTP3 (RFC 9000/7540/9114), gRPC/protobuf varints, GraphQL
```
Produce a ranked list: for each surface, note privilege gained on compromise and how directly
attacker input reaches parsing code.

### Step 2 — Static analysis: hunt dangerous patterns with semantic queries
`grep` finds strings; use semantic tools that understand C/C++ structure.
```bash
# weggli: unbounded copy into a fixed-size struct field
weggli '{ _ $buf[_]; memcpy($buf, _, $len); }' ./src
# weggli: pointer advanced by an attacker-controlled 'next' with no prior bounds check
weggli '{ $e = (_ *)((char *)$e + $next); }' ./src
# Semgrep: format-string sink taking a non-literal
semgrep -e 'printf($FMT)' --lang c ./src
```
```yaml
# CodeQL: taint from a network/parser source to a size-arithmetic sink (variant analysis)
# codeql database create db --language=cpp --command="make"
# codeql database analyze db cpp-security-and-quality.qls --format=sarifv2.1.0 -o out.sarif
```
Joern's code property graph (`joern-parse` + CPGQL) is the heavier option for cross-function
data-flow. Prioritize parsers, length/offset arithmetic, and recently added code.

### Step 3 — Patch diff to reverse n-days
When a vendor patches, the diff *is* the vulnerability disclosure. Windows example:
```powershell
# Grab pre/post versions of a driver, fetch matching symbols, diff
winbindex download tcpip.sys 10.0.22631.3447 10.0.22631.3525
symchk /r .\pre  /s SRV*https://msdl.microsoft.com/download/symbols
symchk /r .\post /s SRV*https://msdl.microsoft.com/download/symbols
```
```bash
# Headless diff with ghidriff (or load both IDBs in BinDiff)
ghidriff pre/tcpip.sys post/tcpip.sys -o tcpip.diff
```
Sort by similarity ascending; investigate < 95%. Focus on functions named `Validate`, `Parse`,
`Copy`, `Check`, `Reassemble`. A newly *added* bounds/size/privilege check reveals the missing
precondition (the EvilESP CVE-2022-34718 diff showed exactly two changed functions,
`IppReceiveEsp` and `Ipv6pReassembleDatagram`, each adding an ESP/offset bounds check). Linux:
use `debuginfod` + `extract-vmlinux`, diff `vmlinux`/`.ko` pairs, or diff source trees directly.

### Step 4 — Dynamic analysis: confirm reachability and flow
Prove attacker input actually reaches the candidate, and watch it move.
```bash
# Collect lightweight coverage, convert to lcov, find cold paths reachable from input
drrun -t drcov -- ./target crafted_input
python3 drcov2lcov.py drcov.*.log > cov.info && genhtml cov.info -o cov_html
```
```
# WinDbg: break on a network read, hardware-bp the input buffer, follow it to the sink
bp wsock32!recv
ba w4 <input_buffer_addr>      # break when the tainted buffer is touched
k                             # callstack at each hit -> the parsing path
```
Dynamic taint (Triton/DynamoRIO): mark bytes at the source, track propagation, alert when
tainted data reaches a size/copy/deref sink.

### Step 5 — Symbolic execution for hard branches
When a check has a narrow satisfying input (magic values, checksums), let a solver find it.
```bash
# angr: find an input that reaches the vulnerable block, avoiding the "safe" block
python3 - <<'PY'
import angr
p = angr.Project("./target", auto_load_libs=False)
s = p.factory.entry_state()
sm = p.factory.simulation_manager(s)
sm.explore(find=0x401337, avoid=0x401300)   # addresses of vuln / safe blocks
print(sm.found[0].posix.dumps(0) if sm.found else "no path")
PY
```
Mind path explosion: constrain to the target function, or use `driller` to hand hard branches
from a fuzzer to a concolic engine and back.

### Step 6 — Route the surviving candidates to a fuzzer
Coverage-first recon (Step 4) tells you which cold paths attacker input can reach; build a
minimal seed corpus that traverses the candidate parser and hand it to `offensive-fuzzing`
with an ASan/KASAN oracle. Static leads sharpen the harness entry point and the dictionary.

### Step 7 — Post-crash triage rubric
When a crash arrives (from Step 6 or a live repro), classify the root cause before celebrating:
```
Buffer overflow vs UAF -> access type, allocation lifetime, ASan/KASAN red-zone report
Integer issue          -> trace size/length arithmetic; look for truncation/signed casts
Logic bug              -> unexpected state transition, no memory error; check auth/flags
Info leak              -> uninitialized read, OOB read, pointer/string in output
```

## Attack-Surface Reference

| Surface | Entry point | Why it is high-value |
|---------|-------------|----------------------|
| Windows kernel driver | `DeviceIoControl` IOCTL handlers | User->kernel; unchecked IOCTLs give r/w primitives |
| Linux io_uring / userfaultfd | `io_uring_enter`, `userfaultfd` | SQE confusions, TOCTOU write-what-where |
| eBPF | `bpf()` syscall, verifier/JIT | Verifier bypass -> kernel r/w; reachable from pods |
| Browser JIT | JS/WASM engine (V8 Maglev/TurboFan) | Type confusion -> addrof/fakeobj -> RCE |
| Network protocol parser | QUIC/HTTP2/gRPC/TLS record layer | Unauthenticated, remote, length/offset bugs |
| TEE / hypervisor | SMC/hypercall, `VMGEXIT`, IOMFB | Crosses the strongest trust boundary |
| Container / micro-VM | overlayfs, Firecracker hypercalls | Namespace/cgroup escape to host |

## Validation Gate (before reporting)

1. **What did you actually establish?** A named source-to-sink path with the specific missing
   check (from review/taint), or a patch-diff delta that adds that check on a reachable path —
   not a grep hit or a changed-function list.
2. **What does the victim lose if it is real?** Map the surface to impact: kernel r/w (LPE),
   unauthenticated remote parser bug (RCE), info leak (KASLR/ASLR defeat), or DoS only.
3. **Reproducible / confirmable?** Either a crashing input on a named version, or a diff a
   second analyst can regenerate and reach the same conclusion from.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Attack surface** | Every point attacker-influenced data enters, ranked by privilege and reachability |
| **Source / sink** | Where tainted data originates vs. the dangerous operation it must not reach unchecked |
| **Patch diffing** | Comparing pre/post binaries to recover the vulnerability from the added check (n-day) |
| **Taint analysis** | Marking input bytes and tracking their propagation to sinks |
| **Variant analysis** | Using a known bug's shape (CodeQL query) to find its siblings across the codebase |
| **Coverage-first recon** | Measuring which code attacker input reaches before choosing fuzz targets |

## Tools & Systems

- **weggli / Semgrep / CodeQL / Joern** — semantic static search and taint/variant analysis.
- **Ghidra / IDA** (+ `rhabdomancer`, `haruspex`) — decompilation and dangerous-call triage.
- **BinDiff / Ghidriff / Diaphora** — binary patch diffing to reverse n-days.
- **winbindex / symchk / debuginfod** — fetch matched pre/post binaries and symbols.
- **DynamoRIO / Frida / lcov** — dynamic coverage and instrumentation for reachability.
- **Triton / angr / KLEE / driller** — dynamic taint and symbolic/concolic execution.
- **ASan/UBSan/MSan, KASAN/KCOV** — the crash oracles for the fuzzing hand-off.

## Common Pitfalls

- **Grep-driven "bugs."** A `memcpy`/`strcpy` hit is not a finding without a traced path from
  an input source and a missing bound.
- **Treating every changed function as the fix.** Patches bundle features and refactors; filter
  to the delta that adds a security check on a reachable path.
- **Symbol/version mismatch in diffs.** Diffing the wrong builds or without PDBs produces noise;
  minimize the version delta and resolve symbols first.
- **Path explosion in symbolic execution.** Unconstrained angr/KLEE runs never terminate;
  scope to the target function or pair with a fuzzer (driller).
- **Ignoring the oracle.** Reachability without ASan/KASAN misses silent corruption; always
  fuzz/repro with a sanitizer.
- **CFI/KCFI stub noise.** Clang-built binaries show many tiny thunk diffs; filter to real
  function-body deltas.

## Related Skills & Chains

- **offensive-fuzzing** — the destination for Step 6: candidates and corpora become harnesses.
- **offensive-vuln-classes** — names and shapes the bug class a candidate/crash belongs to.
- **offensive-crash-analysis** — root-causes and assesses exploitability of a triaged crash.
- **offensive-exploit-development** — turns a confirmed, root-caused bug into a working primitive.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit) and the offensive-checklist bug-identification notes, re-authored into Hannibal's
skill format. Methodology synthesized from public research — CodeQL/weggli/Ghidra docs,
Project Zero writeups, and the referenced CVE patch analyses (EvilESP CVE-2022-34718 et al.).*
