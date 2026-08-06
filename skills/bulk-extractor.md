---
name: bulk-extractor
description: Use this skill whenever a task involves digital forensics on a disk image or memory dump, bulk extraction of artifacts (emails, credit-card numbers, URLs, domains, IPs, credentials, crypto keys), scanning raw media for sensitive data, recovering features from unallocated/slack space without parsing a filesystem, triaging a disk image fast, or any mention of bulk_extractor / bulk-extractor directly. Trigger on phrases like "pull emails/URLs out of this image", "scan the disk for credit cards", "forensic triage", "find secrets in this dump", "extract artifacts from disk.img", or any task that scans raw bytes of an image for interesting features.
---

# bulk_extractor

## What It Is

bulk_extractor is a high-speed digital-forensics scanner that reads a disk image, memory dump, or any file **byte-by-byte** — ignoring the filesystem — and pulls out "features" of interest: email addresses, URLs, domains, IPs, credit-card numbers, phone numbers, EXIF, crypto keys, and more. Because it never parses the filesystem, it recovers data from deleted files, slack space, and partially corrupted media, writing each feature type to its own report file.

**Check installed:** `bulk_extractor -V` (binary is `bulk_extractor`, package is `bulk-extractor`)
**No root required** to scan a file/image you can read. It is read-only on the input — it never writes to the evidence.

---

## How It Works

1. **Read raw input** — splits the image into pages and scans bytes directly; no filesystem mounting.
2. **Run scanners** — many feature scanners run in parallel (email, url, ccn, domain, exif, json, net, aes, etc.); each recognizes its own patterns.
3. **Recurse into compressed/encoded data** — built-in decompressors unpack zip/gzip/base64 regions and re-scan them.
4. **Write feature files** — every scanner writes `<feature>.txt` (e.g. `email.txt`, `url.txt`) into the output dir, plus a `histogram` of the most common values.
5. **Report** — `report.xml` records the run; histograms rank artifacts by frequency for fast triage.

**Default behavior** (`bulk_extractor -o out/ disk.img`): runs the default scanner set over the whole image and fills `out/` with per-feature `.txt` files and histograms.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `bulk_extractor -o <outdir> <image>`. The output dir **must not already exist** (it errors otherwise) — generate a fresh path per run.
- **Privileges:** none beyond read access to the image. Read-only on evidence.
- **Timeouts:** scales with image size — small images seconds–minutes; multi-GB/TB images can run a long time. It's multi-threaded (`-j <n>`); for an agent, bound large runs or scope with `-e`/`-x` to specific scanners.
- **Exit codes:** `0` on a completed scan. Success ≠ artifacts found — an empty `email.txt` just means none matched.
- **Nothing found vs failure:** check the individual feature files / `report.xml`. Empty feature files = nothing of that type present, not a failure. A missing output dir or error means the run didn't complete.
- **Cleanup:** the output dir can be large (histograms + per-feature files); remove when ingested. Never delete or modify the source evidence image.
- **Chain output to:** grep/awk (filter the feature `.txt` files), john/hashcat (any recovered hashes/keys), exiftool (follow up on EXIF hits), reporting (dradis/faraday) for findings, manual review of `*_histogram.txt` for the highest-value artifacts.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Full default scan | `bulk_extractor -o out/ disk.img` |
| Only one scanner (e.g. email) | `bulk_extractor -E email -o out/ disk.img` |
| Enable an extra scanner | `bulk_extractor -e <scanner> -o out/ disk.img` |
| Disable a scanner | `bulk_extractor -x <scanner> -o out/ disk.img` |
| Faster (more threads) | add `-j <n>` |
| Scan a specific region | `-Y <start>` / `-Y <start>-<end>` |
| Use a banner/alert word list | `-w words.txt` / `-f <regex>` |
| List available scanners | `bulk_extractor -h` (scanners shown in help) |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-o <dir>` | Output directory (must NOT already exist) |
| `-E <scanner>` | Disable all scanners except this one |
| `-e <scanner>` | Enable a (non-default) scanner |
| `-x <scanner>` | Disable a specific scanner |
| `-j <n>` | Number of worker threads |
| `-f <regex>` | Add a regex find pattern (custom feature) |
| `-F <file>` | Read find regexes from a file |
| `-w <file>` | Stop list / alert word list |
| `-Y <start[-end]>` | Scan only this byte range |
| `-S name=value` | Set a scanner-specific setting |
| `-R` | Recurse into a directory of files |
| `-V` | Print version |

---

## Notable Scanners / Feature Files

| Scanner | Produces |
|---------|----------|
| `email` | `email.txt` — email addresses (+ histogram) |
| `url` | `url.txt` — URLs (+ histogram of domains) |
| `domain` | `domain.txt` — domain names |
| `ccn` | `ccn.txt` — credit-card numbers (Luhn-validated) |
| `accts` | phone numbers, account-like numbers |
| `net` | `ip.txt` — IP/MAC addresses, packet artifacts |
| `exif` | `exif.txt` — embedded image metadata |
| `json` | `json.txt` — JSON fragments |
| `aes` | in-memory AES key schedules |
| `gps` | GPS coordinates from EXIF |
| `wordlist` | candidate password wordlist for cracking |

> Exact scanner names/availability depend on build options — list them with `bulk_extractor -h`.

---

## Common Commands

```bash
# Full triage scan of a disk image
bulk_extractor -o be_out disk.img

# Emails only (fast, targeted)
bulk_extractor -E email -o emails_out disk.img

# Credit-card numbers (DLP / PCI triage)
bulk_extractor -E ccn -o ccn_out disk.img

# Many threads on a big image
bulk_extractor -j 8 -o be_out big_disk.raw

# Build a wordlist from the media, feed a cracker
bulk_extractor -E wordlist -o wl_out disk.img
sort -u wl_out/wordlist*.txt > candidates.txt
# hashcat -a 0 -m <mode> hashes.txt candidates.txt

# Triage by frequency: review the histograms first
ls be_out/*_histogram.txt
head -50 be_out/url_histogram.txt
head -50 be_out/email_histogram.txt

# Scan a directory of carved files
bulk_extractor -R -o be_out ./carved_files/
```

---

## Caveats

- **Authorization / chain of custody.** Disk images frequently contain real PII (emails, card numbers, credentials). Only process evidence you are authorized to, handle output as sensitive, and preserve the original image unchanged.
- **Output dir must not pre-exist** — bulk_extractor refuses to write into an existing directory; create unique paths per run.
- **High false-positive rate by design** — raw byte scanning flags patterns out of context (e.g. random digits matching CCN before Luhn filtering). Validate hits before reporting.
- **Output can be very large** on big media; ensure disk space and clean up afterward.
- It does **not** parse filesystems or carve whole files — pair with binwalk/foremost/autopsy when you need reconstructed files rather than features.
- Verify scanner names and flags with `bulk_extractor -h` for your build.
