---
name: binwalk
description: Use this skill whenever a task involves firmware analysis, embedded-device reverse engineering, extracting files from a binary blob, identifying file types/signatures inside a binary, carving filesystems out of firmware images, entropy analysis to find encryption/compression, unpacking router/IoT firmware, or any mention of binwalk directly. Trigger on phrases like "analyze this firmware", "extract the firmware", "what's inside this .bin", "unpack the image", "find embedded files", "carve the filesystem", or any task handed a firmware/binary blob to dissect.
---

# Binwalk

## What It Is

Binwalk scans a binary (typically firmware) for embedded file signatures, filesystems, and compressed/encrypted regions, then optionally extracts what it finds. It is the standard first move when handed a firmware image: it tells you what's inside (bootloader, kernel, squashfs/jffs2 filesystem, certificates) and can recursively carve those pieces out for further analysis.

**Check installed:** `binwalk --help` (version prints in the banner; `which binwalk`)
**No root required** for analysis. Extraction may need extra utilities (`sasquatch`, `jefferson`, `ubi_reader`, etc.); recursive extraction of attacker-supplied images is a code-exposure risk — sandbox it.

---

## How It Works

1. **Signature scan** — walks the file matching byte patterns against a magic-signature database, reporting offset + description for each hit (this is the default).
2. **Extraction** — with `-e`, known signatures are carved to an output dir; `-M` (Matryoshka) recurses into extracted artifacts.
3. **Entropy analysis** — `-E` plots/reports entropy so you can spot encrypted or compressed regions (high, flat entropy ≈ encrypted).
4. **Filesystem/utility dispatch** — for recognized filesystems it invokes external extractors (squashfs, jffs2, cramfs, etc.).
5. **Reporting** — results print as an offset table; `-l`/log options persist them.

**Default behavior** (`binwalk firmware.bin`): a read-only signature scan — prints the offset table of everything it recognizes, **extracts nothing** until you add `-e`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `binwalk [options] <file>`. For agents, run a signature scan first, then a separate `-e` extraction so output is parseable in stages.
- **Privileges:** none for scanning. Extraction writes a `_<filename>.extracted/` directory in the CWD — run in a scratch dir.
- **Timeouts:** signature scan seconds–~1 min; `-E` entropy on large images longer; recursive `-Me` on a big firmware can take many minutes and produce huge trees — bound it.
- **Exit codes:** generally `0` even when nothing is found. Don't rely on exit code — parse the offset table (empty table = no recognized signatures).
- **Nothing found vs failure:** an empty result often means the image is encrypted or uses an unknown format — pivot to `-E` entropy analysis rather than concluding failure.
- **Cleanup:** delete the `_*.extracted/` tree when done (it can be large and contains nested copies). Recursive extraction can fill disk.
- **Chain output to:** strings/grep (hunt secrets in carved files), ghidra/radare2 (reverse extracted binaries), foremost (alternative carving), exiftool (metadata on extracted assets), git/grep for hardcoded creds in extracted filesystems.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Identify what's inside | `binwalk <file>` |
| Extract known signatures | `binwalk -e <file>` |
| Recursively extract everything | `binwalk -Me <file>` |
| Find encrypted/compressed regions | `binwalk -E <file>` |
| Raw signature scan (bytes) | `binwalk -B <file>` |
| Scan for opcodes/architecture | `binwalk -A <file>` |
| Search for a specific string/hex | `binwalk -R '<bytes>' <file>` |
| Limit extraction file size | `binwalk -e --size <n> <file>` |
| Only extract matching types | `binwalk -D '<type>:<ext>' <file>` |

---

## Key Options

| Flag | Description |
|------|-------------|
| (none) | Signature scan (default, read-only) |
| `-e` / `--extract` | Extract files using built-in extraction rules |
| `-M` / `--matryoshka` | Recurse into extracted files (use with `-e`) |
| `-B` / `--signature` | Signature scan (explicit) |
| `-E` / `--entropy` | Entropy analysis (find encryption/compression) |
| `-A` / `--opcodes` | Scan for common executable opcode signatures (arch ID) |
| `-R` / `--raw '<str>'` | Search for a raw byte/hex string |
| `-D '<type>:<ext>[:<cmd>]'` | Custom dissect/extract rule |
| `-y` / `--include <filter>` | Only show results matching filter |
| `-x` / `--exclude <filter>` | Exclude results matching filter |
| `--dd '<type>:<ext>'` | Carve matching signatures to files |
| `-l` / `--log <file>` | Log results to a file |
| `-q` / `--quiet` | Suppress the header/footer |
| `--run-as=<user>` | Drop privileges for external extractors |

> Binwalk v3 (Rust rewrite) changed some flags/output from the classic Python v2.x — confirm with `binwalk --help` on the installed build.

---

## Common Commands

```bash
# 1) Identify contents (always start here)
binwalk firmware.bin

# 2) Entropy: spot encrypted/compressed regions
binwalk -E firmware.bin

# 3) Extract recognized signatures into _firmware.bin.extracted/
binwalk -e firmware.bin

# 4) Recursively extract everything (deep unpack)
binwalk -Me firmware.bin

# 5) Find the filesystem, then explore it
binwalk firmware.bin | grep -iE 'squashfs|jffs2|cramfs|ubi'
binwalk -e firmware.bin && find _firmware.bin.extracted -type d -name '*root*'

# 6) Hunt secrets in an extracted filesystem
grep -rIn --binary-files=without-match -E 'password|api[_-]?key|BEGIN .*PRIVATE KEY' _firmware.bin.extracted/

# 7) Search for a specific marker
binwalk -R 'U-Boot' firmware.bin
```

---

## Caveats

- **Authorization / licensing.** Only analyze firmware you are permitted to (own device, authorized engagement, or properly licensed). Redistribution of extracted proprietary firmware can violate license/law.
- **Recursive extraction is a security risk** — it runs external extractors on untrusted data and can be exploited or zip-bomb your disk. Run `-Me` in a sandbox/scratch dir.
- Extraction needs helper tools (`sasquatch`, `jefferson`, `ubi_reader`); missing helpers silently skip those filesystems — check the scan output vs. what actually extracted.
- An empty scan usually means **encrypted/unknown format**, not absence of content — confirm with `-E`.
- v2 (Python) vs v3 (Rust) differ in flags/output; verify with `binwalk --help`.
