---
name: foremost
description: Use this skill whenever a task involves file carving, data recovery, recovering deleted files, extracting files from a disk image or raw dump or memory image or pcap, forensic file reconstruction, recovering images/documents/archives from unallocated space, or any use of foremost. Trigger on phrases like "carve files from", "recover deleted files", "extract files from this image", "pull files out of the dump", "file carving", "forensic recovery", "recover JPEGs/PDFs from", or any mention of foremost directly — even if the user doesn't name foremost explicitly but the task is recovering files from raw data without a working filesystem.
---

# Foremost

## What It Is

Foremost is a forensics tool that recovers (carves) files from a disk image, raw device, memory dump, or other binary blob by recognizing file **headers, footers, and internal data structures** — independent of the filesystem. It is the standard CLI carver for recovering deleted or filesystem-less data.

**Check installed:** `foremost -V`
**Root may be required** only to read a raw block device directly (e.g. `-i /dev/sdb`). Carving from an image file needs no special privileges; the output directory must be writable.

---

## How It Works

1. **Input read** — foremost reads the input (`-i`) sequentially as raw bytes; the source filesystem is ignored.
2. **Header match** — it scans for known magic-byte signatures that begin a file type (e.g. `\xFF\xD8\xFF` for JPEG).
3. **Footer / size determination** — it reads until the matching footer signature or a configured maximum size for that type.
4. **Extraction** — each candidate is written to a per-type subdirectory of the output dir (`-o`).
5. **Audit** — an `audit.txt` is written recording every carved file, its offset, and length.

**Default behavior** (`foremost -i <image> -o <dir>`): carves the built-in default set of file types. The output directory must NOT already exist (foremost refuses to overwrite unless `-T` or a fresh dir is used). Recovered files are grouped into subfolders by type (`jpg/`, `pdf/`, `zip/`, etc.).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `foremost -i <image> -o <outdir> [options]`. The `-o` directory must be new/empty or foremost errors.
- **Privileges:** none for image files; root only to read a raw device node directly.
- **Output dir gotcha:** foremost refuses to run if `-o` already exists. Use a timestamped/unique dir, or `-T` (auto-appends a timestamp to the dir name), or `-o` a path that does not yet exist.
- **Timeouts:** proportional to input size and disk speed — a few GB carves in seconds-to-minutes; a full multi-hundred-GB image can take many minutes. Quick mode (`-q`) is much faster.
- **Exit codes:** `0` on a completed run (even if zero files carved); non-zero on error (missing input, existing output dir, unreadable device).
- **Nothing found vs failure:** a completed run with an empty/near-empty output dir and an `audit.txt` listing 0 files = nothing of the requested types was present, not a failure. An error about the output dir already existing IS a usage failure — pick a new dir.
- **Parse results:** read `<outdir>/audit.txt` — it lists every recovered file with byte offset and size. Subdirectories hold the actual carved files.
- **Cleanup:** foremost only writes under `-o`. Delete that directory to clean up. No source modification (read-only on input).
- **Chain output to:** `file`/`exiftool` (identify and read metadata of carved files), strings/grep (search carved docs for secrets), binwalk (deeper embedded-file extraction), manual review.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Carve everything from an image | `foremost -i image.dd -o out/` |
| Carve only specific types | `foremost -t jpg,pdf,zip -i image.dd -o out/` |
| Carve from a raw device | `sudo foremost -i /dev/sdb -o out/` |
| Faster, header-only scan | add `-q` (quick / 512-byte aligned) |
| Verbose progress | add `-v` |
| Use a custom config | `-c /path/foremost.conf` |
| Search the whole file incl. embedded | add `-a` (write all headers, no error checks) |
| Avoid the "dir exists" error | use a fresh `-o`, or add `-T` |
| Index-only (don't write files) | add `-w` (write audit only) |

---

## Options Reference

| Flag | Description |
|------|-------------|
| `-i <file>` | Input file/device (disk image, raw dump, pcap, memory image) |
| `-o <dir>` | Output directory (must not already exist) |
| `-t <types>` | Comma-separated file types to carve (default: all built-in) |
| `-c <config>` | Custom configuration file (define custom signatures) |
| `-q` | Quick mode — scan only 512-byte aligned block boundaries (faster, may miss embedded) |
| `-a` | Write all headers; perform no error detection / no internal-structure checks |
| `-w` | Write only the audit file; do NOT extract the carved files |
| `-v` | Verbose output |
| `-T` | Timestamp the output directory (avoids the "dir exists" failure) |
| `-d` | Turn on indirect block detection (for Unix filesystems) |
| `-k <size>` | Chunk size (in MB) for processing |
| `-s <blocks>` | Skip n blocks at the start before carving |
| `-b <size>` | Block size used for foremost calculations |
| `-V` | Print version |
| `-h` | Help |

---

## Supported File Types (built-in)

`-t` accepts (among others):

| Category | Types |
|----------|-------|
| Images | `jpg`, `gif`, `png`, `bmp` |
| Documents | `pdf`, `doc`, `ole` (Office/legacy), `htm` |
| Archives | `zip`, `rar` |
| Audio/Video | `wav`, `mpg`, `mov`, `wmv`, `mp4` (via config) |
| Other | `exe`, `dll`, `cpp` (text/source heuristics) |
| All | omit `-t` or use `-t all` |

> Exact built-in list and signatures live in `foremost.conf` (often `/etc/foremost.conf`). Add custom magic there and pass with `-c`. Confirm available types with `foremost -h`.

---

## Common Commands

```bash
# Carve all known file types from a disk image
foremost -i disk.img -o recovered/

# Carve only JPEGs and PDFs
foremost -t jpg,pdf -i disk.img -o recovered/

# Read a raw device directly (needs root)
sudo foremost -i /dev/sdb -o /cases/case1_carve/

# Quick + verbose pass on a large image
foremost -q -v -i evidence.dd -o out/

# Extract files embedded in a network capture
foremost -i capture.pcap -o pcap_files/

# Avoid the "output dir already exists" error with -T
foremost -T -i disk.img -o recovered

# Use a custom signature config
foremost -c /etc/foremost.conf -t all -i blob.bin -o out/

# After carving, review what was recovered
cat recovered/audit.txt            # per-file offsets + sizes
find recovered -type f | head      # list carved files
file recovered/jpg/*               # identify carved files
```

---

## Caveats

- **Only carve data you are authorized to examine.** Forensic recovery of disks/dumps can expose sensitive or personal data; handle within engagement scope and chain-of-custody rules.
- **Output directory must not exist** or foremost aborts — use a fresh path or `-T`.
- **Fragmented files recover only partially.** Carving relies on contiguous header→footer data; fragmented or partially overwritten files come out truncated or corrupt.
- **No filesystem metadata** is recovered — carved files get generic sequential names (offset-based), not original filenames or paths.
- **False positives** are common: byte patterns matching a header mid-file yield junk "files". Validate with `file`/`exiftool`.
- **`-q` quick mode is faster but misses** files not aligned to block boundaries (e.g. embedded attachments).
- **Work on a copy/image, never the live evidence device**, and keep input read-only. Related tools: `scalpel` (foremost fork, configurable), `bulk_extractor`, `binwalk`, `photorec`.
