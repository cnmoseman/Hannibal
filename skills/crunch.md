---
name: crunch
description: Use this skill whenever a task involves generating a wordlist, building a custom password list, creating candidate passwords from a character set or pattern, producing brute-force/dictionary input for cracking, "make a wordlist", "generate passwords matching a pattern", "company name plus digits", "all combinations of X length", building a mask/keyspace list, or any use of crunch. Trigger on phrases like "generate a wordlist", "create a password list", "build candidates for hashcat/john/hydra", "all 6-char combos of these chars", "wordlist for the pattern Company@##", or any mention of crunch directly — even without the name when the task is producing custom password/keyspace candidates to feed a cracker.
---

# Crunch

## What It Is

Crunch is a wordlist generator that produces every string within a length range from a given character set, or following a pattern template. It is used to build targeted password/keyspace lists to feed crackers and brute-forcers (hashcat, john, hydra, medusa).

**Check installed:** `crunch --version` (or `which crunch`)
**No root required.** Crunch only writes to stdout or a file you choose. The real constraint is **disk space** — output grows exponentially with length and charset size.

---

## How It Works

1. **Bounds** — you give a `min` and `max` length (both required, positional, in that order).
2. **Character set** — an explicit charset string, or a named set from `charset.lst`, defines which characters appear.
3. **Generation** — crunch enumerates the full keyspace for that length range (or the pattern), in order.
4. **Pattern overlay** — with `-t`, fixed characters and placeholders (`@ , % ^`) shape each candidate.
5. **Output** — streamed to stdout, written with `-o`, or split into chunks (`-b`/`-c`); can pipe straight into a cracker.

**Default behavior** (`crunch <min> <max> <charset>`): prints to stdout every combination from length `min` to `max` using `charset`. With no charset, crunch defaults to lowercase a–z. It first prints the total size and byte count so you can abort before filling the disk.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `crunch <min> <max> [charset] [options]`. `min` and `max` are mandatory positional arguments.
- **ALWAYS bound the size.** Estimate `charset_len ^ max` before running. Anything beyond ~8 chars of full alphanumeric is gigabytes-to-terabytes. Prefer `-t` patterns or pipe directly to a cracker (`| hashcat ...`) instead of writing huge files.
- **Privileges:** none. Disk and time are the limits, not permissions.
- **Timeouts:** generation is CPU/IO-bound and proportional to output size — a small pattern list is instant; a large keyspace can run for hours and never "finish" usefully. Cap scope, don't cap with a wall-clock timeout alone.
- **Exit codes:** `0` on success; non-zero on bad arguments (e.g. `min > max`, malformed pattern).
- **Nothing-found vs failure:** crunch always "finds" — it generates. An empty/tiny output usually means the pattern/charset was wrong, not that there was nothing to make.
- **Cleanup:** delete generated `.txt`/split files when done — they can be massive. Piping avoids leaving files at all.
- **Chain output to:** hashcat (`-a 0` straight wordlist, or use crunch via stdin), john (`--stdin`), hydra/medusa (`-P`), or `-w` inputs of other crackers. For huge keyspaces, prefer hashcat mask attack (`-a 3`) over materializing crunch output.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| All combos, fixed length | `crunch 8 8 <charset> -o out.txt` |
| Length range | `crunch 6 8 <charset> -o out.txt` |
| Lowercase only (default charset) | `crunch 6 6` |
| Specific known format | `crunch 8 8 -t Company%%` |
| Use a named charset | `crunch 8 8 -f /usr/share/crunch/charset.lst lalpha-numeric` |
| Pipe straight into a cracker | `crunch 8 8 <charset> | hashcat -m 0 hash.txt` |
| Split a huge list into files | `crunch 6 6 <charset> -o START -b 100mb` |
| Start/stop at a specific string | `crunch 4 4 abc -s baa -e ccc` |
| Limit repeated characters | `crunch 8 8 <charset> -d 2@` |
| Permute a set of words | `crunch 1 1 -p word1 word2 word3` |
| Insert a literal placeholder char | use `-l` to mark which `@,%^` are literal |

---

## Positional Arguments

| Position | Meaning |
|----------|---------|
| 1st | `min` — minimum length (required) |
| 2nd | `max` — maximum length (required) |
| 3rd | `charset` — characters to use (optional; defaults to lowercase a–z). May be one string for the whole list, or up to four strings to map to `@ , % ^` placeholders when using `-t` |

---

## Pattern Placeholders (`-t`)

With `-t <pattern>`, literal characters stay fixed and these placeholders vary:

| Placeholder | Expands to |
|-------------|-----------|
| `@` | Lowercase letters |
| `,` | Uppercase letters |
| `%` | Numbers / digits |
| `^` | Special characters / symbols |

Example: `-t Pass@@%%^` = `Pass` + 2 lowercase + 2 digits + 1 symbol.
Use `-l` to mark a placeholder position as a **literal** `@`/`,`/`%`/`^` instead of a wildcard.

---

## Key Options

| Flag | Description |
|------|-------------|
| `-o <file>` | Write to file instead of stdout (`-o START` with `-b`/`-c` auto-names splits) |
| `-t <pattern>` | Pattern template using `@ , % ^` placeholders |
| `-b <size>` | Max bytes per output file (`kb`/`mb`/`gb`, or `kib`/`mib`/`gib`) — requires `-o START` |
| `-c <number>` | Max lines per output file — requires `-o START` |
| `-d <n[charset]>` | Limit consecutive duplicate characters (e.g. `-d 2@` = max 2 repeated lowercase) |
| `-s <string>` | Start generating at this specific string (resume) |
| `-e <string>` | Stop generating at this specific string |
| `-f <file> <name>` | Use a named charset from a charset file (e.g. `charset.lst`) |
| `-p <word1 word2 ...>` | Permutation mode — permute words/characters (no min/max repetition) |
| `-i` | Invert output order |
| `-z <type>` | Compress each output file (`gzip`, `bzip2`, `lzma`, `7z`) — needs `-o START` |
| `-l <mask>` | Mark which `@,%^` in `-t` are literal vs wildcard |

> The named-charset file ships at `/usr/share/crunch/charset.lst` (e.g. `lalpha`, `ualpha`, `numeric`, `lalpha-numeric`, `mixalpha-numeric-all`). Confirm exact names with `cat /usr/share/crunch/charset.lst`.

---

## Output Size — Estimate Before You Run

Crunch prints the total line count and byte size before generating. Rough size = `charset_length ^ password_length`.

| Charset size | Length | Combinations |
|--------------|--------|--------------|
| 26 (lowercase) | 6 | ~309 million |
| 36 (alnum) | 8 | ~2.8 trillion (≈ tens of TB) |
| 62 (mixed alnum) | 8 | ~218 trillion (impractical) |
| 95 (full ASCII) | 8 | ~6.6 quadrillion (do not materialize) |

Beyond ~7–8 chars, **do not write to disk** — pipe to a cracker or use a hashcat mask attack instead.

---

## Common Commands

```bash
# 8–10 char alphanumeric to a file
crunch 8 10 abcdefghijklmnopqrstuvwxyz0123456789 -o wordlist.txt

# Known format: company name + 2 digits (e.g. Company12)
crunch 9 9 -t Company%%

# Pattern with mixed placeholders: 4 lowercase + 2 digits + 1 symbol
crunch 7 7 -t @@@@%%^

# 6-char list split into 50 MB files
crunch 6 6 ABC123 -o START -b 50mb

# Use a named charset from charset.lst
crunch 8 8 -f /usr/share/crunch/charset.lst mixalpha-numeric -o out.txt

# Limit consecutive duplicate lowercase letters to 2
crunch 8 8 abcdefghijklmnopqrstuvwxyz -d 2@ -o out.txt

# Resume / bound the keyspace with start and end strings
crunch 5 5 abcdefghijklmnopqrstuvwxyz -s pass1 -e pzzzz

# Pipe directly into hashcat (no giant file on disk)
crunch 8 8 0123456789 | hashcat -m 0 -a 0 hashes.txt

# Pipe directly into john
crunch 6 6 abcdef0123 | john --stdin --format=raw-md5 hashes.txt

# Permute a small set of known words
crunch 1 1 -p admin root password 2025

# Confirm flags / named charsets on the installed build
crunch --help
cat /usr/share/crunch/charset.lst
```

---

## Caveats

- **Authorization.** Generated lists are for cracking credentials you are authorized to test. Wordlist generation itself is harmless, but using the output against systems you don't own is illegal.
- **Output explodes.** Size is `charset ^ length`. Always read crunch's printed size estimate and abort if it exceeds your disk/time budget. Beyond ~8 chars, pipe to a cracker or use a hashcat mask instead of writing files.
- **Always set `-o`** (or pipe) for non-trivial runs — flooding stdout into a terminal is slow and unusable.
- **Targeted beats exhaustive.** A `-t` pattern matching the org's known password policy (name + year + symbol) cracks far faster than a full keyspace.
- **Splitting needs `-o START`.** `-b` and `-c` only work with `-o START` so crunch can auto-name the chunks.
- **Clean up** large generated files after use.
- If a placeholder/flag behaves unexpectedly, confirm with `crunch --help` and check the named sets in `/usr/share/crunch/charset.lst`.
