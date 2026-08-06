---
name: autopsy
description: Use this skill whenever a task involves digital forensics, disk-image analysis, file-system examination, deleted-file recovery, file carving, keyword/regex search across a disk image, timeline analysis, hash-set filtering (NSRL), browser/email/registry artifact extraction, or any use of autopsy or The Sleuth Kit. Trigger on phrases like "analyze this disk image", "forensic analysis of", "recover deleted files", "carve files from", "examine this dd/E01 image", "build a file activity timeline", "find keywords in this image", "investigate this drive", or any mention of autopsy directly — even if the user doesn't name autopsy explicitly but the task is post-acquisition forensic examination of a disk or memory image.
---

# Autopsy

## What It Is

Autopsy is an open-source GUI digital-forensics platform built on top of The Sleuth Kit (TSK). It ingests disk images (raw/dd, E01/EWF, AFF, VMDK/VHD), then runs modules for file-system browsing, deleted-file recovery, file carving, keyword search, hash filtering, and timeline analysis. It is an examination/analysis tool — not a remote attack tool.

**Check installed:** `autopsy --help` (the modern Java/NetBeans Autopsy 4.x) or `autopsy -V` (the legacy Perl Autopsy 2.x browser edition). For the CLI building blocks: `fls -V` (The Sleuth Kit).
**No root strictly required** to analyze an image file you can read, but reading a raw device (e.g. `/dev/sdb`) or mounting evidence needs root/sudo. Autopsy 4.x is primarily a **GUI application** — Hannibal cannot click through it; drive the underlying Sleuth Kit CLI tools (`mmls`, `fls`, `icat`, `fsstat`, `tsk_recover`) for scriptable, headless forensics.

---

## How It Works

1. **Create a case** — a case directory holds the database, logs, and exported artifacts for one investigation.
2. **Add a data source** — point Autopsy at a disk image (raw/E01/AFF/VMDK) or a local drive. Sleuth Kit parses the partition table and file systems.
3. **Run ingest modules** — hash lookup (NSRL/custom), keyword search (literal + regex), file-type ID, EXIF, recent activity (browser history, registry, email), and carving (PhotoRec-based) run over the data source.
4. **Examine results** — browse the file tree (including deleted/orphan files), review keyword hits, tagged artifacts, and the timeline.
5. **Report** — export HTML/CSV/body-file reports of findings.

**Default behavior:** Autopsy 4.x launches a desktop GUI and runs no analysis until you create a case, add a source, and select ingest modules. Carving/keyword ingest on a large image can run for hours. Legacy `autopsy` 2.x starts a local web server (default `http://localhost:9999/autopsy`).

---

## Agent Integration — Hannibal

- **Invoke (GUI, not scriptable):** `autopsy &` launches the GUI — only useful if a human will drive it. For agent automation, prefer the Sleuth Kit CLI instead.
- **Invoke (scriptable CLI path — preferred for Hannibal):** `mmls image.dd` then `fls -r -o <offset> image.dd` and `icat -o <offset> image.dd <inode> > file.out`, or bulk-recover deleted files with `tsk_recover -e image.dd outdir/`.
- **Privileges:** none to read an image file; root to read a physical device (`/dev/sdX`).
- **Timeouts:** `mmls`/`fsstat` seconds; `fls -r` on a full disk seconds–minutes; full Autopsy ingest (carving + keyword + hashing) on a multi-GB image **30 min – several hours** — never block the agent on it; run detached and poll.
- **Exit codes:** Sleuth Kit CLI tools return `0` on success, non-zero on a bad offset, unsupported file system, or unreadable image. The Autopsy GUI does not return useful exit codes for automation.
- **Nothing-found vs failure:** an empty `fls`/`tsk_recover` result with exit `0` means the file system was parsed but held nothing matching — not a failure. "Cannot determine file system type" / non-zero exit means a wrong offset or an unsupported/encrypted volume.
- **Cleanup:** Autopsy writes a case directory (database, exported files, carved output) — can be large. Delete the case dir when done. Case data is **not encrypted** — protect the output directory.
- **Chain output to:** `bulk-extractor` (sweep the same image for emails/cards/URLs), `binwalk` (carve embedded firmware/files), `strings`/`grep`, `volatility` (memory images), `foremost`/`photorec` (additional carving), hashdeep (hashing).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Confirm Sleuth Kit is present | `fls -V` |
| Show partition layout of an image | `mmls image.dd` |
| File-system details / stats | `fsstat -o <offset> image.dd` |
| List files (incl. deleted) recursively | `fls -r -o <offset> image.dd` |
| List only deleted entries | `fls -rd -o <offset> image.dd` |
| Extract a file by inode | `icat -o <offset> image.dd <inode> > out` |
| Bulk-recover deleted files | `tsk_recover -e image.dd outdir/` |
| Build a timeline body file | `fls -r -m / -o <offset> image.dd > body.txt` |
| Render the timeline | `mactime -b body.txt -d > timeline.csv` |
| Hash a file in the image | `icat -o <offset> image.dd <inode> \| sha256sum` |
| Full GUI exam (human-driven) | `autopsy &` |
| Legacy browser-based exam | `autopsy` then open `http://localhost:9999/autopsy` |

---

## Autopsy GUI Ingest Modules

| Module | What it does |
|--------|-------------|
| Recent Activity | Browser history, downloads, installed programs, registry-derived activity |
| Hash Lookup | Flags/ignores files against NSRL and custom hash sets |
| File Type Identification | Signature-based MIME typing |
| Keyword Search | Literal strings + regex (emails, URLs, IPs, CCNs) across the image |
| Extension Mismatch Detector | Files whose extension disagrees with content type |
| Embedded File Extractor | Pulls files out of ZIPs, archives, docs |
| EXIF Parser | Camera/GPS metadata from images |
| Email Parser | MBOX/PST/EML message extraction |
| Encryption Detection | Flags likely-encrypted/high-entropy files |
| PhotoRec Carver | Carves files from unallocated space |
| Data Source Integrity | Verifies E01 hashes |

---

## Sleuth Kit CLI — The Scriptable Core

These are what Hannibal should actually run for headless forensics. Autopsy is a front end to these.

| Tool | Layer | Purpose |
|------|-------|---------|
| `mmls` | Volume | Print partition table + byte/sector offsets |
| `fsstat` | File system | File-system type, layout, block size, timestamps |
| `fls` | File name | List files & directories, including deleted/orphan |
| `istat` | Metadata | Detailed inode/MFT-entry info |
| `icat` | Content | Output the content of a given inode |
| `ils` | Metadata | List inode/metadata entries |
| `blkcat` | Block | Output a raw data unit/block |
| `tsk_recover` | Recovery | Bulk-export allocated or (`-e`) all files to a dir |
| `tsk_gettimes` | Timeline | Collect timestamps for `mactime` |
| `mactime` | Timeline | Turn a body file into a sorted MAC timeline |
| `img_stat` | Image | Image-format details (raw/E01/AFF) |

**Key offset rule:** disk images contain partitions. Get the partition's starting sector from `mmls`, then pass it as `-o <sector_offset>` to `fls`/`icat`/`fsstat`. Without `-o`, those tools assume the file system starts at sector 0.

---

## Supported Image Formats

| Format | Extension | Notes |
|--------|-----------|-------|
| Raw / dd | `.dd`, `.raw`, `.img`, `.001` | Most universal |
| EnCase EWF | `.E01` | Compressed + hashed; needs libewf |
| AFF | `.aff` | Advanced Forensic Format |
| VMDK / VHD / VHDX | `.vmdk`, `.vhd` | Virtual-machine disks |
| Split images | `.001`, `.002` … | Reassembled by the image layer |

---

## Common Commands

```bash
# --- Scriptable Sleuth Kit forensics (preferred for the agent) ---

# 1. See the partitions and their offsets
mmls evidence.dd

# 2. Inspect the file system at the partition that starts at sector 2048
fsstat -o 2048 evidence.dd

# 3. Recursively list every file, including deleted ones (* marks deleted)
fls -r -o 2048 evidence.dd

# 4. List ONLY deleted entries
fls -rd -o 2048 evidence.dd

# 5. Extract one file by its inode number to disk
icat -o 2048 evidence.dd 18243 > recovered_file.docx

# 6. Bulk-recover all (incl. deleted) files into a directory
tsk_recover -e evidence.dd ./recovered/

# 7. Build and render a full MAC timeline
fls -r -m / -o 2048 evidence.dd > bodyfile.txt
mactime -b bodyfile.txt -d > timeline.csv

# 8. Hash a recovered file inline
icat -o 2048 evidence.dd 18243 | sha256sum

# --- GUI (only when a human will operate it) ---

# Launch modern Autopsy 4.x desktop GUI
autopsy &

# Launch legacy browser edition, then open http://localhost:9999/autopsy
autopsy
```

---

## Caveats

- **Authorization & chain of custody.** Only examine images you are legally authorized to analyze. Work on a copy, never the original evidence; record hashes before and after.
- **Autopsy 4.x is a GUI** — an autonomous agent cannot meaningfully "run" it headlessly. Use the Sleuth Kit CLI for scripted work and reserve the GUI for human review.
- **Offsets matter.** Forgetting `-o <offset>` on a multi-partition image makes `fls`/`icat` read the wrong (or no) file system. Always start from `mmls`.
- **Ingest is slow.** Carving + keyword + hashing on large images runs for hours. Budget time and run detached.
- **Case data is unencrypted.** Protect the output/case directory; it may contain recovered PII and credentials.
- **Encrypted volumes** (BitLocker, LUKS, FileVault) must be decrypted/unlocked before TSK can parse them.
- **Confirm flags** with `fls -h` / `tsk_recover -h` / `autopsy --help` on the installed version — legacy 2.x and modern 4.x differ substantially.
