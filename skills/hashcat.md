---
name: hashcat
description: Use this skill whenever a task involves cracking password hashes, GPU password cracking, recovering plaintext from a hash, dictionary/wordlist attacks, brute-force or mask attacks, rule-based attacks, cracking NTLM/MD5/SHA/bcrypt/Kerberoast/NetNTLMv2/WPA hashes, or any use of hashcat. Trigger on phrases like "crack these hashes", "crack the password", "recover the plaintext", "run a dictionary attack", "brute force this hash", "GPU cracking", "crack NTLM", "crack the kerberoast ticket", "crack WPA handshake", or any mention of hashcat directly — even if the user doesn't name hashcat, when the task is offline hash cracking on a GPU.
---

# Hashcat

## What It Is

Hashcat is a GPU-accelerated (and CPU-capable) offline password recovery tool that cracks hundreds of hash types using dictionary, brute-force/mask, combinator, hybrid, and rule-based attacks. It is the fastest general-purpose cracker when a compatible GPU and OpenCL/CUDA drivers are present.

**Check installed:** `hashcat --version`
**No root required.** Hashcat needs working GPU drivers (CUDA/OpenCL/HIP) for acceleration; without a usable device it can run on CPU with `--force` (slow). `-I` lists detected compute devices.

---

## How It Works

1. **Identify the hash mode** — every hash type has a numeric `-m` mode (0 = MD5, 1000 = NTLM, etc.). Wrong mode = no cracks. Use `--example-hashes` / `--identify` to match.
2. **Pick an attack mode** — `-a 0` dictionary, `-a 1` combinator, `-a 3` mask/brute-force, `-a 6`/`-a 7` hybrid.
3. **Feed candidates** — wordlist(s), mask(s), and optional rules generate password guesses on the GPU.
4. **Hash + compare** — each candidate is hashed in the chosen mode and compared against the target hashes in parallel across GPU cores.
5. **Store cracks** — recovered `hash:plaintext` pairs are written to the **potfile** (`~/.local/share/hashcat/hashcat.potfile` on modern builds; `~/.hashcat/hashcat.potfile` historically) and shown with `--show`.

**Default behavior** (`hashcat -m <mode> -a 0 <hashfile> <wordlist>`): straight dictionary attack, GPU if available, results appended to the potfile. Already-cracked hashes are skipped on re-run.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `hashcat -m <mode> -a <attack> <hashfile> <wordlist|mask> [options]`. Run non-interactively; add `--quiet` to reduce noise and `--status --status-timer 10` for periodic machine-readable progress.
- **Privileges:** none. Needs GPU drivers; on headless/VM/WSL boxes without GPU passthrough, expect CPU-only — pass `--force` and budget far longer, or hand the job to john instead.
- **Avoid interactive prompts:** add `--potfile-disable` or pre-answer; use `-o <outfile>` to capture cracks deterministically rather than relying on the potfile.
- **Timeouts:** dictionary on a fast hash (MD5/NTLM) ~seconds–minutes; rules multiply runtime; full brute-force on slow hashes (bcrypt, sha512crypt, WPA) can run hours–days. Always bound long runs (`--runtime <seconds>`) so the agent doesn't hang.
- **Exit codes:** `0` = all hashes cracked; `1` = exhausted (ran fine, not everything cracked); `2` = aborted (e.g. by `--runtime`/checkpoint); negative/other = error (bad mode, no devices, malformed hash). Treat `1` as "ran successfully, partial/no cracks", NOT a failure.
- **Nothing-cracked vs failure:** exit `1` with no new potfile entries = candidates exhausted without a match (legit negative). A startup error (wrong `-m`, unreadable hashfile, no OpenCL) exits with an error and prints to stderr.
- **Cleanup:** cracks persist in the potfile across runs (re-runs skip them) — delete the potfile or use `--potfile-disable` for a clean measurement. No target-side state. Session/restore files (`--session`) and `-o` outputs remain on disk.
- **Chain output to:** cracked creds feed hydra/crackmapexec (validate against live services), or downstream lateral-movement. Use hash-identifier / `hashcat --identify` to choose `-m` first; john is the CPU-friendly alternative.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Crack with a wordlist | `hashcat -m <mode> -a 0 hashes.txt rockyou.txt` |
| Wordlist + mangling rules | add `-r /usr/share/hashcat/rules/best64.rule` |
| Brute-force a known pattern | `hashcat -m <mode> -a 3 hashes.txt ?u?l?l?l?d?d?d?d` |
| Brute-force all lengths | `-a 3 --increment hashes.txt ?a?a?a?a?a?a` |
| Combine two wordlists | `hashcat -m <mode> -a 1 hashes.txt left.txt right.txt` |
| Hybrid word + appended digits | `-a 6 hashes.txt rockyou.txt ?d?d?d?d` |
| Hybrid prepended chars + word | `-a 7 hashes.txt ?d?d?d?d rockyou.txt` |
| Show already-cracked | `hashcat -m <mode> hashes.txt --show` |
| Input is `user:hash` | add `--username` |
| Don't know the hash type | `hashcat --identify hashes.txt` or `--example-hashes \| grep` |
| No GPU / driver warnings | add `--force` (CPU, slow) |
| Bound runtime | add `--runtime <seconds>` |
| Resume an aborted run | `--session <name>` then `--restore` |

---

## Attack Modes (`-a`)

| Mode | Name | Input | Use case |
|------|------|-------|----------|
| `0` | Straight (dictionary) | wordlist | Most common; pair with rules |
| `1` | Combinator | two wordlists | Concatenate every word of A with B |
| `3` | Brute-force / Mask | mask | Known length/charset pattern |
| `6` | Hybrid wordlist + mask | wordlist + mask | Word followed by mask (e.g. `word?d?d`) |
| `7` | Hybrid mask + wordlist | mask + wordlist | Mask followed by word |
| `9` | Association | per-hash hint | Crack with hash-specific candidates |

## Mask Charsets (for `-a 3`)

| Token | Matches |
|-------|---------|
| `?l` | a–z |
| `?u` | A–Z |
| `?d` | 0–9 |
| `?s` | special characters / symbols |
| `?a` | all of `?l?u?d?s` |
| `?b` | 0x00–0xff (raw bytes) |
| `?1`–`?4` | custom charset defined with `-1`…`-4` |

`--increment` walks mask length from 1 up; `--increment-min`/`--increment-max` bound it. Example custom set: `-1 ?l?d ?1?1?1?1` = 4 chars of lowercase+digits.

---

## Common Hash Modes (`-m`)

| Mode | Hash type |
|------|-----------|
| `0` | MD5 |
| `100` | SHA1 |
| `1400` | SHA-256 |
| `1700` | SHA-512 |
| `900` | MD4 |
| `1000` | NTLM |
| `3000` | LM |
| `5500` | NetNTLMv1 |
| `5600` | NetNTLMv2 |
| `1800` | sha512crypt `$6$` (Linux shadow) |
| `500` | md5crypt `$1$` |
| `7400` | sha256crypt `$5$` |
| `3200` | bcrypt `$2*$` |
| `13100` | Kerberoast TGS-REP (RC4) |
| `18200` | AS-REP Roast (RC4) |
| `22000` | WPA-PBKDF2-PMKID+EAPOL (replaces 2500/16800) |
| `1100` | Domain Cached Credentials (DCC) |
| `2100` | DCC2 / mscash2 |
| `13400` | KeePass |
| `16500` | JWT (HS256/384/512) |

> This is a small subset. Run `hashcat --example-hashes` to see the canonical format string for ANY mode, or `hashcat --identify <hashfile>` to let hashcat suggest modes. If unsure, confirm with `hashcat --help`.

---

## Rules

Rules mutate each wordlist word (capitalize, append digits, leetspeak, etc.), massively expanding a dictionary cheaply. Apply with `-r <rulefile>` (stackable: multiple `-r`).

| Rule file (under `/usr/share/hashcat/rules/`) | Purpose |
|-----------------------------------------------|---------|
| `best64.rule` | The go-to: 64 high-yield transforms |
| `rockyou-30000.rule` | Large, derived from rockyou patterns |
| `dive.rule` | Very large, aggressive coverage |
| `d3ad0ne.rule` | Large general-purpose set |
| `leetspeak.rule` | Character substitutions (a→@, e→3) |
| `toggles1`–`toggles5.rule` | Case-toggling variants |

`-g <n>` generates N random rules on the fly. `-j`/`-k` apply a single rule to left/right in combinator mode.

---

## Key Options Reference

| Flag | Description |
|------|-------------|
| `-m <n>` | Hash mode (type) — required |
| `-a <n>` | Attack mode (0/1/3/6/7) |
| `-o <file>` | Write cracked `hash:plain` to file |
| `--show` | Print already-cracked hashes from potfile and exit |
| `--left` | Print uncracked hashes |
| `--username` | Input lines are `user:hash` (strip the username) |
| `-r <file>` | Rules file (repeatable) |
| `-1`…`-4 <set>` | Define custom charsets for masks |
| `--increment` | Walk mask length up |
| `-w <n>` | Workload profile 1–4 (4 = max, less responsive desktop) |
| `-O` | Optimized kernels (faster, caps password length) |
| `-I` | List compute devices |
| `-d <ids>` | Restrict to specific device(s) |
| `--force` | Ignore driver warnings, run on CPU |
| `--runtime <s>` | Abort after N seconds |
| `--status --status-timer <s>` | Periodic machine-readable status |
| `--session <name>` | Name the session (for `--restore`) |
| `--restore` | Resume a previous session |
| `--potfile-disable` | Don't read/write the potfile |
| `--quiet` | Suppress banner/prompts |
| `--example-hashes` | Show example format for each mode |
| `--identify <file>` | Suggest `-m` modes for given hashes |

---

## Common Commands

```bash
# MD5 dictionary attack
hashcat -m 0 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt

# NTLM with best64 rules (very common AD workflow)
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best64.rule

# NTLM mask brute-force: 1 upper, 3 lower, 4 digits
hashcat -m 1000 -a 3 ntlm.txt ?u?l?l?l?d?d?d?d

# Brute-force all lengths up to 8, full charset
hashcat -m 0 -a 3 --increment --increment-max 8 hashes.txt ?a?a?a?a?a?a?a?a

# Kerberoast TGS ticket
hashcat -m 13100 -a 0 kerberos.txt rockyou.txt -r best64.rule

# AS-REP roast
hashcat -m 18200 -a 0 asrep.txt rockyou.txt

# WPA/WPA2 (22000 format from hcxpcapngtool)
hashcat -m 22000 -a 0 handshake.22000 rockyou.txt

# Linux shadow (sha512crypt) — slow, bound the runtime
hashcat -m 1800 -a 0 shadow.txt rockyou.txt --runtime 3600

# Hybrid: word + 4 trailing digits
hashcat -m 0 -a 6 hashes.txt rockyou.txt ?d?d?d?d

# user:hash input format
hashcat -m 1000 -a 0 --username domain_hashes.txt rockyou.txt

# Show what's been cracked, write to file
hashcat -m 1000 ntlm.txt --show -o cracked.txt

# Identify an unknown hash type
hashcat --identify hashes.txt

# List GPU/CPU devices
hashcat -I
```

---

## Caveats

- **Only crack hashes you are authorized to recover.** Offline cracking of stolen or third-party hashes is illegal without written permission — keep engagement scope on hand.
- **Wrong `-m` mode = zero cracks** even with the right password in your wordlist; verify the type first (`--identify`, hash-identifier, or `--example-hashes`).
- **GPU drivers are required for speed.** On headless servers/VMs/WSL without GPU passthrough, hashcat may find no devices — `--force` runs on CPU but is orders of magnitude slower; consider john.
- **The potfile silently skips already-cracked hashes** — a re-run can look like "nothing happened". Use `--show` to retrieve them or `--potfile-disable` for a fresh run.
- **`-O` optimized kernels cap maximum password length** (often 31 chars) — long passphrases (WPA, diceware) may be missed; drop `-O` for full length.
- **Slow hashes are genuinely slow.** bcrypt/scrypt/sha512crypt/WPA have low candidate rates by design — scope wordlists/rules accordingly and bound with `--runtime`.
- **Salts and formats must match exactly.** Many modes expect a specific delimited input (e.g. `22000`, `13100`); malformed lines are rejected — follow `--example-hashes` precisely.
