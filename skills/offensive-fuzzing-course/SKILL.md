---
name: offensive-fuzzing-course
description: 'A structured, hands-on curriculum for learning to find vulnerabilities with
  fuzzing — the fuzzing week of an exploit-development course, rebuilt as runnable labs.
  Walks from an AFL++ install and a first coverage-guided crash, through corpus curation
  and sanitizer-backed campaigns against real parsers (a GStreamer qtdemux run that
  rediscovers CVE-2024-47606, a libWebP CVE-2023-4863-class heap overflow), in-process
  fuzzing with Google FuzzTest, persistent-mode honggfuzz on OpenSSL, and Linux-kernel
  fuzzing with syzkaller (KASAN/KCOV). Each lab is fuzz -> crash -> triage -> root cause.
  Use when learning fuzzing from scratch, teaching a fuzzing module, or building a lab
  progression for a target class. Activates for fuzzing curriculum, AFL++ setup, FuzzTest,
  honggfuzz, syzkaller, corpus minimization, and coverage-guided fuzzing labs.

  '
domain: cybersecurity
subdomain: vulnerability-research
tags:
- fuzzing
- curriculum
- AFL++
- FuzzTest
- honggfuzz
- syzkaller
- coverage-guided
- crash-triage
- ATT&CK-T1587.004
- ATT&CK-T1588.006
- ATT&CK-T1203
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
source: https://github.com/SnailSploit/offensive-checklist/blob/main/2-fuzzing.md
mitre_attack:
- T1587.004
- T1588.006
- T1203
related_skills:
- offensive-fuzzing
- offensive-vuln-classes
- offensive-crash-analysis
- offensive-exploit-dev-course
---
# Offensive: Fuzzing Course

## When to Use

Use this skill when you are *learning* to fuzz (or teaching it) and want a sequenced set of
labs that each end in a real crash you triaged yourself, rather than a tool cheat-sheet. It
is the fuzzing week of an exploit-development curriculum: you install the toolchain, watch a
coverage-guided fuzzer rediscover a planted bug, then point the same workflow at production
parsers and the Linux kernel. For the day-to-day operational reference once you know the
mechanics, use `offensive-fuzzing`; use this skill to build the intuition first.

High-value practice targets (each lab below uses one):

- **File/media parsers** — GStreamer `qtdemux`, libWebP, dlib `imglab`: pure input-to-output,
  deterministic, complex, and full of historical CVEs to rediscover.
- **Crypto/protocol parsers** — OpenSSL x509/privkey/server: ASN.1 and TLS state machines.
- **The Linux kernel** — netfilter/nf_tables via syzkaller: syscall sequences and races.

**Authorization:** every lab pins a *specific vulnerable version* of open-source software and
runs it inside a disposable VM. Only fuzz code you are authorized to test, and never point
these harnesses at a live service or a machine you cannot throw away.

## Prerequisites

- Ubuntu 24.04 VM, >= 8 GB RAM and >= 8 vCPUs (kernel labs want more), snapshot-capable.
- Toolchain: `build-essential`, `cmake`, `ninja-build`, `meson`, LLVM/Clang 19, Rust, Go.
- AFL++ (built from source), honggfuzz, Google FuzzTest, syzkaller, QEMU/KVM.
- GDB + GEF, `casr` (triage), `lcov`/`genhtml` (coverage).
- Reading spine: Zeller et al., *The Fuzzing Book*; AFL++ "Fuzzing in Depth"; OSS-Fuzz docs.

## The Learning Gate (read first — non-negotiable)

**The goal of a lab is a root cause, not a red crash line.** This is the discipline the
course enforces so the skill transfers to real targets:

**NOT understanding a bug:**
- Seeing AFL++'s status screen turn a crash counter non-zero.
- A `crashes/` folder — until you minimize one input and read the sanitizer stack.
- "It crashed after 48 hours" with no idea which function or why.

**IS understanding a bug:**
- A minimized input, a symbolized ASan/UBSan stack in a named function, and a one-sentence
  root cause (e.g. "signed `size` underflows, huge unsigned value drives a bad allocation").
- The ability to *fix* the bug (add the bounds check) and confirm the crash disappears.

If you cannot explain why the input crashes the target, the lab is not done.

## Workflow

### Lab 1 — Install AFL++ and catch a first crash
```bash
sudo apt update && sudo apt install -y build-essential cmake ninja-build meson \
    python3-dev libglib2.0-dev git wget
wget https://apt.llvm.org/llvm.sh && chmod +x llvm.sh && sudo ./llvm.sh 19 all
git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus.git
cd AFLplusplus && make distrib && sudo make install && afl-fuzz --version
# Instrument and fuzz a tiny planted-bug program
CC=afl-clang-fast cmake -S vuln_demo -B build && make -C build
echo core | sudo tee /proc/sys/kernel/core_pattern
mkdir seeds && head -c 64 /dev/urandom > seeds/s0
afl-fuzz -i seeds -o out -m none -- ./build/simple_crash   # crashes land in out/default/crashes/
```
Watch the status screen: `paths` rising is exploration; a non-zero `crashes` is the goal.

### Lab 2 — Real parser + sanitizers: GStreamer qtdemux (CVE-2024-47606)
```bash
# Structured MP4 seed corpus from GitHub Security Lab's generator
git clone --depth 1 https://github.com/github/securitylab.git
make -C securitylab/Fuzzing/GStreamer && mkdir -p corpus/mp4
securitylab/Fuzzing/GStreamer/generator -o corpus/mp4
# Build a vulnerable GStreamer (<1.24.10) with AFL++ + ASan
git clone --branch 1.24.9 --depth 1 https://gitlab.freedesktop.org/gstreamer/gstreamer.git
cd gstreamer && export CC=afl-clang-fast CXX=afl-clang-fast++ CFLAGS="-O1 -g"
meson setup build-afl --buildtype=debug -Db_sanitize=address && ninja -C build-afl
# Fuzz the QuickTime demux pipeline
afl-fuzz -i ../corpus/mp4 -o findings -m none -- \
  ./build-afl/subprojects/gstreamer/tools/gst-launch-1.0 filesrc location=@@ ! qtdemux ! fakesink
```
Root cause to confirm: a 32-bit signed `size` in `qtdemux_parse_theora_extension` underflows
to a huge unsigned value, the alignment add wraps to a tiny allocation, and the following
`memcpy` overflows the heap and corrupts `GstMapInfo` function pointers.

### Lab 3 — Corpus curation is the multiplier (libWebP, CVE-2023-4863 class)
```bash
git clone --depth 1 --branch 1.0.0 https://chromium.googlesource.com/webm/libwebp && cd libwebp
export CC=afl-clang-fast AFL_USE_ASAN=1 AFL_USE_UBSAN=1
./autogen.sh && ./configure && make -j"$(nproc)"
afl-clang-fast -I./src -o fuzz_webp fuzz_webp.c -L./src/.libs -lwebp -fsanitize=address
# Diverse valid seeds beat random bytes; then minimize
mkdir corpus && wget -q -O corpus/1.webp https://www.gstatic.com/webp/gallery/1.webp
afl-cmin -i corpus -o corpus_min -- ./fuzz_webp @@
for f in corpus_min/*; do afl-tmin -i "$f" -o "$f.min" -- ./fuzz_webp @@; done
afl-fuzz -i corpus_min -o findings -m none -- ./fuzz_webp @@
```
Compare a random-byte corpus against the curated one: the curated run reaches Huffman
decoding (where the bug lives); the random run dies in format validation. The overflow is in
`BuildHuffmanTable()` on malformed Huffman data.

### Lab 4 — In-process fuzzing with Google FuzzTest
```bash
git clone --branch main --depth 1 https://github.com/google/fuzztest.git
# In first_fuzz_test.cc: a deliberately vulnerable, unit-test-shaped target
cat > vuln.cc <<'EOT'
#include <cstring>
#include <string>
#include "fuzztest/fuzztest.h"
#include "gtest/gtest.h"
void VulnerableHeaderCopy(const std::string& input) {
  char header[32];
  std::memcpy(header, input.data(), input.size());  // overflow when size() > 32
}
FUZZ_TEST(OverflowSuite, VulnerableHeaderCopy);
EOT
# Build with fuzzing mode + ASan, then run one property
CC=clang-19 CXX=clang++-19 cmake -DFUZZTEST_FUZZING_MODE=on -S . -B build && cmake --build build
./build/first_fuzz_test --fuzz=OverflowSuite.VulnerableHeaderCopy --max_total_time=20
```
FuzzTest turns GoogleTest unit tests into coverage-guided fuzzers; ideal when you have source
and want to fuzz individual functions (parsers, decoders) with properties like "never crash"
or "length field matches payload."

### Lab 5 — Persistent-mode honggfuzz on OpenSSL
```bash
git clone --depth 1 https://github.com/google/honggfuzz.git && cd honggfuzz
make -j"$(nproc)" && sudo make install
git clone --branch openssl-3.1.2 --depth 1 https://github.com/openssl/openssl.git && cd openssl
CC=hfuzz-clang ./config -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION enable-asan \
  enable-weak-ssl-ciphers no-shared -g && make -j"$(nproc)"
# Build and run one of honggfuzz's OpenSSL example fuzzers (x509 / privkey / server)
hfuzz-clang -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -I. -I../honggfuzz/examples/openssl \
  ../honggfuzz/examples/openssl/x509.c ./libssl.a ./libcrypto.a -lz -fsanitize=address -o fuzz_x509
honggfuzz -i ../honggfuzz/examples/openssl/corpus_server -P -n "$(nproc)" -- ./fuzz_x509 ___FILE___
```
Crypto parsers (ASN.1, X.509, PEM) are fragile; honggfuzz's `--timeout` also surfaces
algorithmic-complexity/DoS bugs (the CVE-2022-0778 `BN_mod_sqrt` infinite loop is the classic).

### Lab 6 — Kernel fuzzing with syzkaller (KASAN + KCOV)
```bash
# Build a KASAN/KCOV kernel, a rootfs image, and syzkaller, then point a manager config at them
git clone --branch v6.8 --depth 1 git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git kernel
cd kernel && make defconfig && make kvm_guest.config
scripts/config -e KCOV -e KASAN -e KASAN_INLINE -e DEBUG_INFO_DWARF4 && make olddefconfig
make -j"$(nproc)"
git clone --depth 1 https://github.com/google/syzkaller.git && make -C syzkaller
sudo ./syzkaller/bin/syz-manager -config=my.cfg   # dashboard at http://127.0.0.1:56741
```
syzkaller finds what byte fuzzers cannot: multi-syscall sequences and races (e.g. the
netfilter nf_tables UAF CVE-2022-32250). KASAN is the oracle; the manager auto-generates a C
reproducer for each crash.

### Lab 7 — Triage every lab's output the same way
```bash
CRASH=$(ls findings/default/crashes/id* 2>/dev/null | head -n1)
afl-tmin -i "$CRASH" -o crash.min -- ./target @@                 # minimize
ASAN_OPTIONS=abort_on_error=1:symbolize=1 ./target crash.min 2>asan.log   # symbolize
casr-afl -i findings -o casr_reports && casr-cluster -c casr_reports casr_unique  # dedup
```

## Curriculum Map

| Lab | Tool | Target | Bug class rediscovered |
|-----|------|--------|------------------------|
| 1 | AFL++ | planted demo | stack/integer overflow |
| 2 | AFL++ + ASan | GStreamer qtdemux | signed->unsigned underflow -> heap overflow (CVE-2024-47606) |
| 3 | AFL++ + ASan/UBSan | libWebP | heap overflow in Huffman table (CVE-2023-4863 class) |
| 4 | Google FuzzTest | in-process C++ fn | stack-buffer-overflow via property |
| 5 | honggfuzz | OpenSSL x509/privkey | ASN.1 parser bugs / DoS (CVE-2022-0778 class) |
| 6 | syzkaller | Linux nf_tables | use-after-free / race (CVE-2022-32250) |

## Validation Gate (before "lab complete")

1. **What did you actually find?** A minimized input + symbolized sanitizer stack in a named
   function, and a one-line root cause you can state without the writeup.
2. **What is the impact?** Classify it: write primitive (RCE candidate), read primitive (info
   leak), or DoS/hang (availability). Do not label a hang an "RCE".
3. **Reproducible + fixable?** The minimized input reproduces on a clean build of the pinned
   version, and adding the missing check makes the crash go away.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Coverage-guided fuzzing** | Keep inputs that reach new edges; evolve toward deep code (AFL++, libFuzzer) |
| **In-process fuzzing** | Fuzz one function in the harness process (FuzzTest/libFuzzer) for max exec/s |
| **Persistent mode** | Loop the harness without fork-per-input; honggfuzz `-P`, AFL++ `__AFL_LOOP` |
| **Seed corpus** | Valid sample inputs the fuzzer mutates; quality (diversity, minimality) > quantity |
| **KASAN / KCOV** | Kernel AddressSanitizer (oracle) and kernel coverage (feedback) for syzkaller |
| **Reproducer** | Minimal input/program that re-triggers the crash on a clean build |

## Tools & Systems

- **AFL++** — the greybox workhorse used in Labs 1-3; instrumentation, CmpLog, minimization.
- **Google FuzzTest** — unit-test-style in-process fuzzing for source-available functions.
- **honggfuzz** — persistent-mode fuzzing with timeout-based DoS detection (Lab 5).
- **syzkaller** — coverage-guided Linux-kernel syscall fuzzer with auto reproducers (Lab 6).
- **ASan/UBSan + KASAN/KCOV** — the crash oracles that make silent corruption visible.
- **casr / afl-tmin** — minimize and dedup crashes into distinct root causes.

## Common Pitfalls

- **Skipping minimization/triage.** Watching the crash counter is not learning; the lab is
  the root cause, reached via `afl-tmin` + a sanitizer stack.
- **Random-byte corpora.** Labs 2-3 exist to show curated seeds reach deep code and random
  bytes do not — do not shortcut the corpus step.
- **Fuzzing without a sanitizer.** Every lab builds with ASan/UBSan (or KASAN); without an
  oracle the planted bugs run silently.
- **Chasing patched code.** Each lab pins a *vulnerable* version tag; fuzzing HEAD often finds
  nothing because the bug is fixed — check out the specified tag.
- **Kernel fuzzing on the host.** Lab 6 crashes the kernel; run it in QEMU/KVM with a snapshot,
  never on your workstation.
- **Confusing a hang with RCE.** Timeout/OOM findings are availability bugs until an
  exploitability path is shown.

## Related Skills & Chains

- **offensive-fuzzing** — the operational reference; use it once these labs have built the
  intuition (fuzzer selection, harness patterns, triage at scale).
- **offensive-vuln-classes** — the prior "week": the bug classes (UAF, integer overflow,
  type confusion) that each lab's crash belongs to.
- **offensive-crash-analysis** — takes a Lab-7 deduped crash through exploitability analysis.
- **offensive-exploit-dev-course** — the surrounding curriculum this fuzzing week sits inside.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit) and the offensive-checklist fuzzing week, re-authored into Hannibal's skill
format. Labs synthesized from public research — AFL++/FuzzTest/honggfuzz/syzkaller docs,
GitHub Security Lab, Google OSS-Fuzz, and the referenced CVE disclosures.*
