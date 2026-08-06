---
name: ddrescue
description: Use this skill whenever a task involves disk imaging, cloning a failing or damaged drive, forensic acquisition of media, recovering data from a disk with bad sectors, making a bit-for-bit copy of a device, salvaging a dying SSD/HDD/USB/SD card, "image this disk", "clone the drive", "recover data from a failing disk", "make a forensic image", resuming an interrupted rescue, or any use of ddrescue. Trigger on phrases like "clone /dev/sda", "image a failing drive", "recover a dead disk", "forensic copy of this device", "rescue data from bad sectors", or any mention of ddrescue / gddrescue directly — even without the name when the task is salvaging or imaging media that may have read errors.
---

# GNU ddrescue

## What It Is

GNU ddrescue copies data from one block device or file to another, intelligently working around read errors. Unlike `dd`, it tracks progress in a **mapfile** so it reads the good areas first, retries the bad areas later, and can resume an interrupted copy — making it the standard tool for salvaging failing drives and for forensic imaging of unreliable media.

**Check installed:** `ddrescue --version` (Debian/Kali package is `gddrescue`; the binary is `ddrescue`)
**Requires root** to read/write raw block devices (`/dev/sdX`). Run with `sudo`. Do not confuse with the unrelated, inferior `dd_rescue` (different tool/syntax).

---

## How It Works

1. **Phase 1 — Copying:** reads large blocks fast, copying every area that reads cleanly and marking error areas as "non-tried" in the mapfile. With `-n` it stops here.
2. **Phase 2 — Trimming:** approaches the edges of each bad region to recover as much adjacent good data as possible.
3. **Phase 3 — Scraping:** reads the remaining bad areas in small chunks to claw back partial data.
4. **Phase 4 — Retrying:** with `-r<n>`, re-reads still-failing sectors up to n more times (failing drives sometimes return data on a later attempt).
5. **Mapfile bookkeeping:** every success/failure is recorded, so the run can stop and resume at any time without re-reading good areas.

**Default behavior** (`ddrescue infile outfile mapfile`): runs all phases (copy → trim → scrape), no extra retries unless you add `-r`, prioritizing recovering the most data with the fewest stressful reads on the dying drive.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `sudo ddrescue [options] <source> <dest> <mapfile>`. The mapfile (3rd argument) is effectively mandatory — always pass it.
- **Privileges:** root/sudo required for raw devices.
- **DESTRUCTIVE-DIRECTION HAZARD:** ddrescue **overwrites** the destination. Triple-check argument order (source first, dest second). Never point dest at the source or at a mounted partition you need.
- **Non-interactive:** runs to completion without prompts (it warns and proceeds when the mapfile is new). Agent-safe, but long.
- **Timeouts:** highly variable — a healthy 500 GB disk images in tens of minutes; a failing drive with many bad sectors can take hours to days. Use `-n` for a fast first pass, and `--timeout`/`-I` style limits or run in the background; do not impose a short wall-clock kill that abandons a recoverable disk.
- **Exit codes:** `0` = finished (even if some sectors were unrecoverable); non-zero = fatal error (bad args, I/O setup, permissions). "Some bad sectors remain" is NOT a non-zero exit.
- **Nothing-found vs failure:** check the final summary — `rescued:` vs `errsize:`/`bad areas:`. A copy that completes with residual `errsize` is a partial-but-valid image, not a tool failure. Inspect the mapfile to see what's missing.
- **Cleanup:** none on the source. The image and mapfile persist by design — keep the mapfile with the image so the rescue can be resumed.
- **Chain output to:** mount the image read-only (`mount -o ro,loop`), or hand it to forensic/analysis tools — `testdisk`/`photorec` (recover files), `foremost`/`scalpel` (carving), `autopsy`/`sleuthkit` (`fls`, `icat`), `binwalk`, or `fdisk -l image.img` to read the partition table.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Clone a drive (standard) | `ddrescue -d /dev/sdX image.img rescue.map` |
| Fast first pass, skip retries | `ddrescue -n -d /dev/sdX image.img rescue.map` |
| Aggressively retry bad sectors | `ddrescue -d -r3 /dev/sdX image.img rescue.map` |
| Resume an interrupted rescue | re-run the **same** command with the same mapfile |
| Recovery on a very flaky drive | `ddrescue -n` first, then `ddrescue -d -r3` (same mapfile) |
| Reverse direction (read backwards) | add `-R` |
| Clone device-to-device | `ddrescue -d /dev/sdX /dev/sdY rescue.map` |
| Image only part of a disk | `-i <pos>` (input offset) + `-s <size>` |
| Force write to an existing/larger dest | `-f` (required when dest is a device) |
| Exit after first phase quickly | `-n` (no scraping/trimming/retry) |
| Quiet/verbose | `-q` / `-v` |

---

## Phase Control & Retry Options

| Flag | Description |
|------|-------------|
| `-n`, `--no-scrape` | First pass only — copy good areas, skip trimming/scraping. Fast; run before deep retries. |
| `-N`, `--no-trim` | Skip the trimming phase |
| `-r <n>`, `--retry-passes=<n>` | Retry bad sectors n more times (`-r3`; `-r-1` = infinite) |
| `-R`, `--reverse` | Copy in reverse (helps some failing heads/sectors) |
| `-d`, `--idirect` | Direct I/O on the input — bypass OS cache (recommended for real disks) |
| `-D`, `--odirect` | Direct I/O on the output |
| `-C`, `--complete-only` | Only process areas already marked in the mapfile (don't read new "non-tried") |

---

## Scope & Position Options

| Flag | Description |
|------|-------------|
| `-i <pos>`, `--input-position=<pos>` | Start reading at this byte offset of the source |
| `-o <pos>`, `--output-position=<pos>` | Start writing at this byte offset of the dest |
| `-s <size>`, `--size=<size>` | Copy at most this many bytes |
| `-a <rate>`, `--min-read-rate=<rate>` | Skip ahead if read rate drops below this (avoid stalling on bad zones) |
| `-b <bytes>`, `--sector-size=<bytes>` | Sector size of input (e.g. `512`, `4096`) |
| `-c <n>`, `--cluster-size=<n>` | Sectors copied per block |

Sizes accept suffixes: `KiB`, `MiB`, `GiB`, and SI `kB`, `MB`, `GB`.

---

## Behavior & Output Options

| Flag | Description |
|------|-------------|
| `-f`, `--force` | Allow writing to a destination that already exists / is a device |
| `-v`, `--verbose` | Verbose progress (repeat `-vv` for more) |
| `-q`, `--quiet` | Suppress messages |
| `-p <bytes>`, `--preallocate` | Preallocate space for the output file |
| `--ask` | Prompt before overwriting (interactive — avoid in automation) |
| `-T <interval>`, `--timeout=<interval>` | Give up if no data is rescued within this interval |

---

## The Mapfile (formerly "logfile")

The third positional argument. It is the heart of ddrescue:

- Records which areas are rescued, non-tried, non-trimmed, non-scraped, or bad.
- Lets you **stop and resume** — re-running the same command picks up where it left off; nothing already-good is re-read.
- Enables the two-stage strategy: a fast `-n` pass writes the easy data, then a `-r3` pass uses the same mapfile to grind only the remaining bad areas.
- Inspect coverage/regions with `ddrescuelog` (e.g. `ddrescuelog -t rescue.map`).

> Older docs/builds call this the "logfile." Same concept. Always provide it — without it you lose all resume/retry intelligence and behave like plain `dd`.

---

## Common Commands

```bash
# Standard clone of a failing drive (direct I/O, mapfile)
sudo ddrescue -d /dev/sdb image.img rescue.map

# Recommended two-stage recovery:
# 1) fast pass — grab all easily-readable data first
sudo ddrescue -n -d /dev/sdb image.img rescue.map
# 2) deep pass — retry the bad areas using the SAME mapfile
sudo ddrescue -d -r3 /dev/sdb image.img rescue.map

# Resume an interrupted rescue (identical command + same mapfile)
sudo ddrescue -d -r3 /dev/sdb image.img rescue.map

# Reverse-read pass for stubborn sectors
sudo ddrescue -d -R -r3 /dev/sdb image.img rescue.map

# Skip fast when read rate collapses (avoid hammering a dying zone)
sudo ddrescue -d -n -a 1MiB /dev/sdb image.img rescue.map

# Device-to-device clone (force needed to write a device)
sudo ddrescue -d -f /dev/sdb /dev/sdc rescue.map

# Image only a 2 GiB region starting 1 GiB in
sudo ddrescue -d -i 1GiB -s 2GiB /dev/sdb part.img rescue.map

# Inspect what the mapfile recovered
ddrescuelog -t rescue.map

# Post-recovery: read the partition layout, then mount read-only
fdisk -l image.img
sudo mount -o ro,loop image.img /mnt/recovered

# Confirm flags on the installed build
ddrescue --help
```

---

## Caveats

- **Get the argument order right:** `ddrescue source dest mapfile`. The destination is overwritten — a swapped source/dest destroys the drive you meant to save.
- **Authorization / chain of custody.** Imaging storage you don't own, or acquiring evidence without authorization, can be illegal. For forensics, hash the image (`sha256sum`) and preserve the original read-only (use a write-blocker where possible).
- **Always pass the mapfile.** Without it you lose resume and the smart phased retries — you've reduced ddrescue to `dd`.
- **Be gentle with dying drives.** Run `-n` first to capture the most data before the disk worsens; only then grind bad areas with `-r`. Excessive retries can finish killing a marginal drive.
- **Never write the image onto the source device,** and don't image a mounted/in-use filesystem if avoidable (image the whole block device, not a live mount).
- **Package vs binary:** install the `gddrescue` package; the binary is `ddrescue`. Do not use `dd_rescue` (a different, less capable tool with different syntax).
- **A completed run can still have `errsize` > 0** — that's a partial image, expected for damaged media, not an error. Confirm exact options with `ddrescue --help`.
