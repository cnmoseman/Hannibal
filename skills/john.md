---
name: john
description: Use this skill whenever a task involves cracking password hashes offline, recovering plaintext passwords with John the Ripper, auto-detecting a hash format, dictionary or incremental/brute-force cracking, cracking Linux shadow files, ZIP/RAR/PDF/SSH-key/KeePass passwords via the *2john tools, showing already-cracked passwords, or any use of john. Trigger on phrases like "crack these hashes", "crack the password", "crack the shadow file", "run john on this", "what's the password for this hash", "crack the zip/pdf/ssh key", "use john the ripper", "show cracked passwords", or any mention of john / john the ripper / JtR directly — even if not named, when the task is CPU-based offline hash cracking, especially without a GPU.
---

# John the Ripper

## What It Is

John the Ripper (JtR) is a classic offline password cracker that recovers plaintext from password hashes using dictionary, rule-based, incremental (brute-force), and mask attacks. It auto-detects most hash formats and ships a large family of `*2john` helpers that convert encrypted files (ZIP, RAR, PDF, SSH keys, KeePass, etc.) into crackable hashes.

**Check installed:** `john --version` (the actively maintained build is "jumbo" — `john --list=build-info` confirms)
**No root required** to crack. Root is only needed to READ protected inputs like `/etc/shadow`. JtR is CPU-first; the jumbo build adds OpenCL formats (`--format=*-opencl`) for some GPU acceleration.

---

## How It Works

1. **Prepare the hash file** — one hash per line, optionally `user:hash`. For files/services use the matching `*2john` helper to produce a john-format hash (e.g. `zip2john secret.zip > zip.hash`).
2. **Detect or set the format** — john auto-detects, but `--format=<fmt>` removes ambiguity (and false "no hashes loaded" errors).
3. **Choose a cracking mode** — single (`--single`), wordlist (`--wordlist`), incremental (`--incremental`), or mask (`--mask`). With no mode, john runs a sensible default sequence.
4. **Crack** — candidates are hashed in the detected format and compared; mangling rules (`--rules`) expand wordlists.
5. **Store + show** — cracked pairs go to the **pot file** (`~/.john/john.pot`); retrieve them anytime with `--show`.

**Default behavior** (`john <hashfile>`): runs "single crack" → wordlist (default list + rules) → incremental, auto-detecting the format. Already-cracked hashes are skipped on re-run; `--show` reveals them.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `john [options] <hashfile>`. Run non-interactively; john cracks in the background printing status. To always retrieve results deterministically, follow any crack run with `john --show <hashfile>` rather than scraping live output.
- **Privileges:** none to crack; root only to read `/etc/shadow` (then combine with `unshadow /etc/passwd /etc/shadow > hashes.txt`).
- **Bound the run:** john's default mode (especially `--incremental`) runs effectively forever. **Always cap it** with `--max-run-time=<seconds>` (or wrap in `timeout`) so the agent doesn't hang; press-key status is unavailable headless.
- **Timeouts:** wordlist on fast hashes (raw-MD5/NT) ~seconds–minutes; `--rules` multiplies it; `--incremental` is unbounded. Set `--max-run-time` on every long job.
- **Exit codes:** `0` = ran successfully (whether or not anything cracked); non-zero = error (no hashes loaded, unknown format, unreadable file). Found-nothing with exit `0` is a legitimate negative.
- **Nothing-found vs failure:** "No password hashes loaded" / "No password hashes left to crack" with a non-detect = format/file problem (wrong `--format`, malformed input) — investigate. A clean finish with `--show` listing zero cracks = candidates exhausted, a real negative.
- **Resume:** john auto-saves session state (`~/.john/john.rec`); resume an interrupted run with `john --restore`. Name sessions with `--session=<name>` for parallel jobs.
- **Cleanup:** cracks persist in the pot file across runs (re-runs skip them) — clear/point `--pot=<file>` for a fresh measurement. Session/`.rec` files remain on disk. No target state.
- **Chain output to:** hydra/crackmapexec (validate recovered creds against live services), lateral movement. Use hash-identifier / `john --list=formats` to set `--format`; hand GPU-heavy/fast-hash jobs to hashcat, keep john for CPU-only boxes and the `*2john` file formats.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Auto-crack, default modes | `john hashes.txt` |
| Dictionary attack | `john --wordlist=rockyou.txt hashes.txt` |
| Dictionary + mangling rules | add `--rules` (or `--rules=Jumbo`) |
| Force a known format | `john --format=<fmt> hashes.txt` |
| Brute-force all candidates | `john --incremental hashes.txt` |
| Mask (known pattern) | `john --mask='?u?l?l?l?d?d' hashes.txt` |
| Show cracked passwords | `john --show hashes.txt` |
| Crack `/etc/shadow` | `unshadow passwd shadow > h.txt; john h.txt` |
| Crack a ZIP/RAR/PDF/SSH key | `<fmt>2john file > f.hash; john f.hash` |
| List supported formats | `john --list=formats` |
| Bound runtime | add `--max-run-time=<seconds>` |
| Resume interrupted run | `john --restore` |
| Name a session | `--session=<name>` |

---

## Cracking Modes

| Mode | Flag | What it does |
|------|------|-------------|
| Single crack | `--single` | Uses login/GECOS info as candidates + rules; fast, high-yield first pass |
| Wordlist | `--wordlist=<file>` | Try each word; combine with `--rules` for mangling |
| Incremental | `--incremental[=<mode>]` | Exhaustive brute-force by charset/frequency (unbounded) |
| Mask | `--mask=<pattern>` | Targeted brute-force by pattern (see charsets below) |
| External | `--external=<name>` | Custom mode defined in `john.conf` |
| (default) | (none) | Runs single → wordlist → incremental automatically |

### Mask charsets (`--mask`)
| Token | Matches |
|-------|---------|
| `?l` | a–z |
| `?u` | A–Z |
| `?d` | 0–9 |
| `?s` | special characters |
| `?a` | all printable |
| `?1`–`?9` | custom set via `-1`…`-9` |

---

## Key Options

| Flag | Description |
|------|-------------|
| `--wordlist=<file>` | Wordlist/dictionary attack |
| `--rules[=<name>]` | Apply mangling rules (e.g. `--rules=Jumbo`, `=KoreLogic`) |
| `--format=<fmt>` | Force the hash format (disables autodetect) |
| `--incremental[=<mode>]` | Incremental brute-force |
| `--mask=<pattern>` | Mask attack |
| `--single` | Single-crack mode |
| `--show` | Show already-cracked passwords from the pot |
| `--show=left` | Show hashes NOT yet cracked |
| `--users=<list>` | Only crack these users (`-` to exclude) |
| `--groups=<list>` | Only these groups |
| `--pot=<file>` | Use a specific pot file |
| `--session=<name>` | Name the session (for `--restore`) |
| `--restore[=<name>]` | Resume a saved session |
| `--max-run-time=<sec>` | Stop after N seconds — **set this for agents** |
| `--fork=<n>` | Run n parallel processes (multi-core) |
| `--node=<a-b/total>` | Distribute work across hosts |
| `--list=formats` | List all supported hash formats |
| `--list=build-info` | Show build (confirms "jumbo") |
| `--test` | Benchmark formats |

---

## Common Hash Formats (`--format`)

| Format | Hash type |
|--------|-----------|
| `raw-md5` | Raw MD5 |
| `raw-sha1` | Raw SHA1 |
| `raw-sha256` / `raw-sha512` | Raw SHA-256 / SHA-512 |
| `NT` | Windows NTLM |
| `lm` | Windows LM |
| `md5crypt` | Linux `$1$` |
| `sha256crypt` | Linux `$5$` |
| `sha512crypt` | Linux `$6$` (modern shadow) |
| `bcrypt` | `$2*$` |
| `descrypt` | Traditional DES crypt |
| `krb5tgs` | Kerberoast TGS-REP |
| `krb5asrep` | AS-REP Roast |
| `netntlmv2` | NetNTLMv2 (responder captures) |
| `ZIP` / `RAR` / `7z` | Archive passwords (via `*2john`) |
| `PDF` | PDF passwords |
| `ssh` | Encrypted SSH private keys |
| `keepass` | KeePass databases |

> Run `john --list=formats` for the full list on your build, and use `--format=` to avoid autodetect ambiguity (many types share a length). Confirm uncertain names with `john --help`.

---

## The `*2john` Helpers

JtR converts encrypted files into crackable hashes. The pattern is always `<thing>2john <file> > out.hash`, then `john out.hash`.

| Helper | Input |
|--------|-------|
| `unshadow <passwd> <shadow>` | Combine `/etc/passwd` + `/etc/shadow` |
| `zip2john <file.zip>` | Password-protected ZIP |
| `rar2john <file.rar>` | RAR archive |
| `7z2john <file.7z>` | 7-Zip archive |
| `pdf2john <file.pdf>` | Encrypted PDF |
| `ssh2john <id_rsa>` | Encrypted SSH private key |
| `keepass2john <db.kdbx>` | KeePass database |
| `office2john <file.docx>` | MS Office document |
| `gpg2john <file.gpg>` | GnuPG secret key |
| `bitlocker2john -i <image>` | BitLocker volume |

> Helper names/availability depend on the jumbo build; `ls $(dirname $(which john))` or `compgen -c | grep 2john` to see what's installed.

---

## Output Parsing

Cracked passwords are written to the pot file and shown with `--show`:

```bash
# After cracking, retrieve results deterministically
john --show hashes.txt
# -> user:password:...   (one cracked entry per line)

# Show what remains uncracked
john --show=left hashes.txt

# Pot file location (default)
cat ~/.john/john.pot          # hash:plaintext pairs
```

---

## Common Commands

```bash
# Auto-detect and crack with default modes
john hashes.txt

# Dictionary attack with rockyou
john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt

# Dictionary + mangling rules (much higher yield)
john --wordlist=rockyou.txt --rules=Jumbo hashes.txt

# Force NTLM, wordlist
john --format=NT --wordlist=rockyou.txt ntlm_hashes.txt

# Crack a Linux shadow file (needs root to read it)
sudo cp /etc/passwd /etc/shadow .
unshadow passwd shadow > linux_hashes.txt
john linux_hashes.txt

# Crack a password-protected ZIP
zip2john secret.zip > zip.hash
john --wordlist=rockyou.txt zip.hash

# Crack an encrypted SSH private key
ssh2john id_rsa > ssh.hash
john --wordlist=rockyou.txt ssh.hash

# Mask: capitalized word-like 8-char (1 upper, 5 lower, 2 digit)
john --mask='?u?l?l?l?l?l?d?d' hashes.txt

# Bounded incremental brute-force (cap runtime for the agent)
john --incremental hashes.txt --max-run-time=3600

# Multi-core: fork 8 processes
john --wordlist=rockyou.txt --rules --fork=8 hashes.txt

# Show cracked results
john --show hashes.txt

# Resume an interrupted session
john --restore

# List supported formats / confirm jumbo build
john --list=formats | grep -i sha
john --list=build-info
```

---

## Caveats

- **Only crack hashes you are authorized to recover.** Offline cracking of third-party or stolen hashes is illegal without written permission (ATT&CK T1110.002) — keep engagement scope on hand.
- **Autodetect can guess wrong.** Many formats share a length; if you see "No password hashes loaded" or odd results, set `--format=` explicitly (use hash-identifier / `--list=formats` to choose).
- **The pot file silently skips cracked hashes** — a re-run can look like it "did nothing". Use `--show` to retrieve them or `--pot=<file>` for a clean run.
- **Default/incremental modes run unbounded.** Always set `--max-run-time` (or `timeout`) in automation so the agent doesn't hang forever.
- **john is CPU-first.** For fast hashes at scale, a GPU with hashcat is far quicker; keep john for CPU-only environments, the `*2john` file formats, and its strong default/single modes.
- **The jumbo build matters.** Many formats and every `*2john` helper exist only in the community "jumbo" edition — confirm with `--list=build-info`; stock upstream john supports far fewer types.
- **Reading `/etc/shadow` needs root**, and you must `unshadow` it first — john won't crack a bare shadow file directly.
