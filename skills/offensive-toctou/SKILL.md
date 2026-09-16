---
name: offensive-toctou
description: 'Exploits Time-of-Check / Time-of-Use (TOCTOU) race conditions — any code
  that validates a property (file owner, path target, symlink, token, balance) and then
  acts on it as if it still holds. Covers filesystem symlink races on privileged/SUID
  binaries (the access()/open() split, fopen/realpath traversal, /proc and procfs races),
  file-descriptor and double-fetch kernel races (userspace pointer re-read), ptrace/signal
  races, and container/orchestrator escapes (runc symlink, /proc/self/exe, bind-mount swap).
  Crucially it covers window widening — FUSE-backed slow filesystems, cgroup freeze,
  scheduler shaping, and the single-packet attack for near-simultaneous requests — because a
  race you cannot win is not a finding. Uses a tight C/Python swap loop, inotify, strace,
  and userland_execve-style primitives. Use when you spot a check-then-act pattern in a
  privileged binary, kernel path, or container runtime. Activates for TOCTOU, race condition,
  symlink race, double-fetch, and single-packet attack.

  '
domain: cybersecurity
subdomain: binary-exploitation
tags:
- TOCTOU
- race-condition
- symlink-race
- double-fetch
- container-escape
- single-packet-attack
- FUSE
- privilege-escalation
- ATT&CK-T1068
- ATT&CK-T1611
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1068
- T1611
related_skills:
- offensive-basic-exploitation
- offensive-exploit-development
- offensive-crash-analysis
- offensive-mitigations
---
# Offensive: TOCTOU Race-Condition Exploitation

## When to Use

Use this skill when you find a **check-then-act** pattern operating across a trust boundary: a
privileged (SUID/root) binary that validates a path and then opens it, a kernel syscall that
copies a userspace pointer twice, a container runtime that resolves a path before mounting it,
or a web/gateway that authorizes on one snapshot and acts on another. The bug exists whenever
the check and the use do **not** operate on the same underlying kernel object, leaving a window
in which you swap the object out from under the program.

A TOCTOU is high-value when winning the race grants privilege the check was meant to deny —
writing a root-owned file, reading a secret, or escaping a container to the host. The
practical difficulty is almost never *finding* the pattern; it is *winning* the window, which
is why widening it is half of this skill.

**Authorization:** race against binaries/kernels/runtimes you own, a CTF target, or systems in
an explicit written scope. Winning a filesystem race on a real host modifies privileged state —
confirm scope first.

## Prerequisites

- Local access to run the racing process(es) against the target binary/syscall, or request
  concurrency against a target service.
- A fast swap primitive: `renameat2(RENAME_EXCHANGE)` for atomic path swaps, `symlink()`,
  `mount`/`unshare` for namespaces, and threads/`fork` for parallel check-vs-use.
- **strace**/**ltrace** to see the check and use syscalls, `inotify`/`fanotify` to fire the
  swap the instant the check runs, and (for web) an HTTP/2 client for the single-packet attack.
- For window-widening: **FUSE** (`libfuse`), the ability to `cgroup freeze`, or scheduler
  controls (`taskset`, `nice`, `sched_setaffinity`).

## The Win Gate (read first — non-negotiable)

**A check-then-act pattern is a candidate, not a vulnerability. A demonstrated win — the
privileged action landing on your swapped object — is the finding.** This is the grounding
discipline: races are probabilistic; prove you actually won, repeatably.

**NOT proof:**
- Source that "looks racy" (`access()` then `open()`) with no demonstrated swap — that is a
  hypothesis. Many such patterns are unwinnable (window too small) or already fixed
  (`O_NOFOLLOW`, `openat`, FD-based re-check).
- A single lucky success you cannot reproduce — could be coincidence, not a controlled race.
- A crash under concurrency — that may be a different bug (a data-race memory corruption); route
  it to `offensive-crash-analysis`.

**IS proof:**
- The privileged action verifiably operated on your swapped target — e.g. `/etc/shadow` (or a
  root cron/authorized_keys) now contains your bytes, or you read a file the check forbade.
- A reproducible win rate (even 1-in-N) with the loop that produced it, ideally after widening
  the window to make it reliable.

## Workflow

### Step 1 — Locate the check and the use (they must differ)
Trace the privileged binary and pair the validating syscall with the acting one:
```bash
strace -f -e trace=access,faccessat,stat,lstat,open,openat,rename,link,symlink,mount \
  -T ./suid_target /tmp/victimpath
```
Confirm the two operate on a **path** (re-resolved each time), not the same **FD**/inode. The
classic vulnerable pair:
```c
if (access(path, W_OK) == 0) {   // CHECK: resolves path now (as real uid)
    fd = open(path, O_WRONLY);   // USE:   re-resolves path later (as euid=root)
    write(fd, data, n);
}
```

### Step 2 — Build the swap primitive
Alternate the path between a benign file (passes the check) and a symlink to the target
(captured by the use). Atomic exchange beats unlink+symlink (no missing-file window):
```c
// prepare: "bait" is a real file you own; "evil" -> /etc/shadow
symlink("/etc/shadow", "evil");
// in a tight loop, swap "path" between bait and evil:
renameat2(AT_FDCWD, "bait", AT_FDCWD, "path", RENAME_EXCHANGE);  // atomic
renameat2(AT_FDCWD, "evil", AT_FDCWD, "path", RENAME_EXCHANGE);
```

### Step 3 — Run the race loop (two processes/threads)
```bash
# Terminal A: hammer the victim
while :; do ./suid_target path; done
# Terminal B: flip the swap as fast as possible
while :; do renameat2 ... RENAME_EXCHANGE; done   # (compiled C loop, not shell)
```
Pin them to different cores so check and use interleave (`taskset -c 0` vs `-c 1`). Watch the
target for the post-condition (root-owned bytes, secret read).

### Step 4 — Widen the window (the part that makes it reliable)
A sub-microsecond window becomes winnable when you stall the program *between* check and use:
- **FUSE slow filesystem**: serve `path` from a FUSE mount whose `getattr`/`open` blocks; when
  the victim's `open` calls into your FUSE handler you have unbounded time to swap. This is the
  single most reliable widener for file-path races.
- **Resource starvation / scheduler shaping**: `cgroup freeze` the victim's cgroup at the right
  moment, or oversubscribe CPUs so it is descheduled mid-window.
- **Path-depth inflation**: a very deep symlink chain / long path makes `open` re-resolution
  take longer, enlarging the window (`.../a/a/a/.../target`).
- **Web/service races — single-packet attack**: send N HTTP/2 requests in one TCP packet
  (last-byte-sync) so they arrive simultaneously, defeating network-jitter and maximizing
  overlap. Turbo Intruder / a raw HTTP/2 client implements this.

### Step 5 — Kernel double-fetch races
When a syscall copies a userspace struct twice (validate then use), place the struct on a page
you flip from a second thread between the two `copy_from_user` reads:
```c
// thread B mutates *shared between the kernel's two reads of it
// use a fault-driven (userfaultfd) page to deterministically pause the kernel mid-copy
```
`userfaultfd` turns a probabilistic double-fetch into a near-deterministic one by trapping the
kernel on the second access.

### Step 6 — Container / runtime escapes
Race the runtime's path resolution against a swap into the host namespace:
- **runc/symlink**: swap a mount source or `/proc/self/exe` target during container start so a
  host path is bind-mounted or executed (the CVE-2019-5736 shape overwrites the runc binary via
  `/proc/self/exe`).
- **Bind-mount swap**: exchange a directory for a symlink to `/` between the runtime's check and
  mount so the container gets host root mounted in.
Confirm the escape by touching a host-only path from inside the container.

### Step 7 — Confirm and stabilize
Verify the post-condition (Step-1 target changed / secret obtained / host reached), then repeat
to establish a win rate. If it is 1-in-thousands, apply Step 4 wideners until it is reliable
enough to demonstrate on demand.

## Race-Widening Reference

| Layer | Window-widening primitive |
|-------|---------------------------|
| File path (SUID binary) | FUSE-backed slow `open`/`getattr`; deep symlink chains; `renameat2(RENAME_EXCHANGE)` |
| Kernel double-fetch | `userfaultfd` page trap between the two `copy_from_user` reads |
| Scheduler | `taskset` core pinning; oversubscription; `cgroup freeze` at the window |
| Web / gateway | HTTP/2 single-packet attack (last-byte sync); connection warming |
| Container runtime | swap mount source / `/proc/self/exe` during resolve→mount/exec |

## Validation Gate (before reporting)

Confirm all three:

1. **What can the attacker do now?** Show the won race's effect — a root-owned file you wrote,
   a forbidden file you read, a host path reached from a container. Not "this pattern is racy."
2. **What does the victim lose?** Privilege escalation (local user → root), a secret disclosure,
   or a container escape to the host. State the crossing, and the win rate you achieved.
3. **Reproducible in scope?** The race is winnable repeatably with your loop (ideally widened to
   reliable), on the deployed binary/kernel/runtime, and a second operator reproduces it.

## Key Concepts

| Term | Definition |
|------|-----------|
| **TOCTOU** | A check and a later use bound to different objects, leaving a swap window between them |
| **Symlink race** | Swapping a path to a symlink after the check so the privileged use follows it |
| **Double-fetch** | A kernel reading a userspace value twice; mutate it between reads to bypass validation |
| **Window widening** | Stalling the victim between check and use (FUSE, userfaultfd, freeze) to win reliably |
| **Single-packet attack** | Delivering many HTTP/2 requests simultaneously to race a web/gateway TOCTOU |
| **RENAME_EXCHANGE** | `renameat2` flag that atomically swaps two paths — no missing-file gap |

## Tools & Systems

- **strace / ltrace** — pair the check syscall with the use syscall and confirm they differ
- **renameat2 / symlink / a compiled swap loop** — the object-swap primitive (C, not shell, for speed)
- **FUSE (libfuse)** — a slow filesystem that pauses the victim inside `open` — the key widener
- **userfaultfd** — deterministic kernel double-fetch pausing
- **inotify/fanotify** — fire the swap the instant the check touches the path
- **HTTP/2 single-packet client (Turbo Intruder)** — for web/service TOCTOU

## Common Pitfalls

- **Calling a pattern a bug.** `access()`+`open()` in source is a candidate; without a
  demonstrated, reproducible win it is not a finding.
- **Racing an FD-safe program.** If the use re-checks the FD (`fstat`), uses `O_NOFOLLOW`, or
  `openat`+`AT_SYMLINK_NOFOLLOW`, the classic swap fails — the code is already fixed.
- **No window widening.** A tight `access/open` race can be microseconds; without FUSE/
  userfaultfd/starvation you will "never" win and wrongly conclude it is safe.
- **Non-atomic swaps.** `unlink`+`symlink` leaves a missing-file gap that fails the check —
  use `renameat2(RENAME_EXCHANGE)`.
- **One lucky win reported as reliable.** Establish a win rate; a single unreproducible success
  is coincidence, not proof.
- **Confusing a data race with TOCTOU.** A concurrency-induced memory-corruption crash is a
  different bug — hand it to `offensive-crash-analysis`.

## Related Skills & Chains

- **offensive-crash-analysis** — receives concurrency crashes that turn out to be data-race
  memory corruption rather than a logical TOCTOU.
- **offensive-exploit-development** — a won kernel double-fetch often yields a memory-corruption
  primitive that skill then weaponizes.
- **offensive-mitigations** — kernel hardening (namespaces, LSM, `protected_symlinks`) shapes
  which races remain winnable.
- **offensive-basic-exploitation** — a TOCTOU write primitive can plant the payload a memory-
  corruption chain then executes.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit; source: github.com/SnailSploit/Claude-Red), re-authored into Hannibal's skill
format. Synthesized from public research: the classic TOCTOU literature (Bishop & Dilger),
Jann Horn / Project Zero double-fetch work, CVE-2019-5736 (runc), and James Kettle's
single-packet-attack technique.*
