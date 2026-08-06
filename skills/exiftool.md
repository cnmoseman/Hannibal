---
name: exiftool
description: Use this skill whenever a task involves reading or writing file metadata, extracting EXIF/IPTC/XMP data, pulling GPS coordinates from photos, finding the author/software/device/timestamps embedded in documents or images, OSINT on downloaded files, scrubbing/stripping metadata before sharing, batch-exporting metadata to CSV/JSON, digital forensics on file provenance, or any use of exiftool. Trigger on phrases like "read the metadata", "what's the EXIF data", "extract GPS from this image", "who created this document", "strip metadata before publishing", "dump metadata for all files in this folder", "what camera/software made this", or any mention of exiftool directly — even if the user doesn't name exiftool explicitly but the task is inspecting or removing embedded file metadata.

---

# ExifTool

## What It Is

ExifTool (Phil Harvey's `exiftool`) reads, writes, and edits metadata in a huge range of file types — images (JPEG, TIFF, PNG, HEIC, RAW), PDFs, Office documents, audio, and video. In red-team work it is used for OSINT (mining usernames, software versions, GPS, and timestamps out of downloaded files) and for scrubbing metadata from payloads/deliverables before they leave.

**Check installed:** `exiftool -ver`
**No root required.** It operates on files you can read/write as a normal user. Writing/stripping modifies files in place (with a backup unless suppressed) — make sure you have a copy if the original matters.

---

## How It Works

1. **Identify** — detects the real file type from content, not just extension.
2. **Read** — parses every metadata block it recognizes (EXIF, IPTC, XMP, GPS, MakerNotes, PDF info, document properties) and prints tag/value pairs.
3. **Write** — when given `-TAG=VALUE` (or `-all=`), rewrites the relevant metadata, by default saving the original as `<file>_original`.
4. **Batch** — with `-r` it walks directories; combined with `-csv`/`-json` it emits one structured record per file.
5. **Output** — human-readable by default, or `-csv`/`-json`/`-X` (RDF/XML) for machine parsing.

**Default behavior** (`exiftool <file>`): prints all readable metadata as `Tag Name : Value` lines to stdout, read-only, touching nothing.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `exiftool [options] <file|dir>`. Read operations are safe and idempotent; write operations modify files.
- **Privileges:** none required.
- **Timeouts:** a single file is sub-second; a large recursive tree scales with file count (thousands of files = tens of seconds to minutes). Use `-r` deliberately and consider narrowing with `-ext`.
- **Exit codes:** `0` when it processed files (even if a file had no metadata); non-zero when a file is unreadable/unwritable or the tag operation failed. It prints a summary like `N image files read` / `N files updated`.
- **Nothing-found vs failure:** a file with sparse or no metadata returns `0` and few/no tags — that's a real (empty) result, not a failure. A failure is "File not found" / "files could not be read" or an "Error:" line.
- **For parsing, always use `-json` or `-csv`** rather than scraping the default text layout.
- **Cleanup:** read operations leave nothing. Write operations create `<file>_original` backups by default — either keep them or pass `-overwrite_original`; clean up backups you don't want.
- **Chain output to:** GPS coords → mapping/geolocation notes; discovered usernames/author → password spraying (hydra/crackmapexec) and OSINT correlation; software/version strings → vulnerability lookup; feed harvested files from a web crawl (wget/httrack/gobuster) into a batch `-csv` run.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Show all metadata for a file | `exiftool <file>` |
| Machine-readable output | `exiftool -json <file>` or `-csv` |
| Extract only GPS | `exiftool -gps:all <file>` (or `-GPS*`) |
| Extract one tag | `exiftool -<TagName> <file>` (e.g. `-Author`) |
| Group output by category | `exiftool -G <file>` |
| Show tag IDs / copyable tag names | `exiftool -s <file>` |
| Batch a whole directory | `exiftool -r <dir>` |
| Export a folder to CSV | `exiftool -r -csv <dir> > meta.csv` |
| Strip ALL metadata | `exiftool -all= <file>` |
| Strip metadata, no backup | `exiftool -all= -overwrite_original <file>` |
| Set a specific tag | `exiftool -<Tag>=<value> <file>` |
| Only process certain extensions | add `-ext jpg -ext png` |
| Copy metadata file→file | `exiftool -tagsFromFile src.jpg dst.jpg` |

---

## Reading Metadata

| Option | Description |
|--------|-------------|
| `exiftool <file>` | All readable tags, default text format |
| `-<TAG>` | Print only that tag (e.g. `-Model`, `-Author`, `-CreateDate`) |
| `-GPS*` / `-gps:all` | All GPS fields |
| `-s` | Short — show tag *names* (use these names to write) |
| `-s -s -s` (`-S`) | Very short — value only |
| `-G` / `-G1` | Show the group each tag belongs to (EXIF, IPTC, XMP, File…) |
| `-a` | Allow duplicate tag names in output |
| `-u` | Show unknown/unnamed tags too |
| `-ee` | Extract embedded data (e.g. from video/PDF streams) |
| `-htmlDump` | HTML hex dump of the file's metadata structure |

Useful single tags for OSINT: `-Author`, `-Creator`, `-Producer`, `-Software`, `-Make`, `-Model`, `-CreateDate`, `-ModifyDate`, `-GPSLatitude`, `-GPSLongitude`, `-XMP:all`, `-Company`, `-LastModifiedBy`.

---

## Writing / Scrubbing Metadata

| Option | Description |
|--------|-------------|
| `-all=` | Remove **all** metadata |
| `-<TAG>=` | Delete a single tag (empty value) |
| `-<TAG>=<value>` | Set a tag |
| `-overwrite_original` | Modify in place, no `_original` backup |
| `-overwrite_original_in_place` | Preserve file attributes while overwriting |
| `-tagsFromFile <src>` | Copy tags from another file |
| `-P` | Preserve the file modification date/time |
| `-EXIF:all=` | Remove just the EXIF block (keep XMP/IPTC) |
| `-gps:all=` | Strip only GPS data |

> By default a write creates `<file>_original`. Use `-overwrite_original` to suppress it.

---

## Batch & Filtering

| Option | Description |
|--------|-------------|
| `-r` | Recurse into directories |
| `-ext <EXT>` | Only process files with this extension (repeatable) |
| `--ext <EXT>` | **Exclude** this extension |
| `-if '<cond>'` | Only process files matching a condition |
| `-fileOrder <tag>` | Sort processing order by a tag |
| `-progress` | Show a progress indicator on big runs |
| `-q` | Quiet (suppress informational messages) |

---

## Output Formats

| Option | Format | Use |
|--------|--------|-----|
| (default) | `Tag : Value` text | Human reading |
| `-json` | JSON | **Agent parsing — preferred** |
| `-csv` | CSV | Spreadsheets / bulk diffing across files |
| `-X` | RDF/XML | Interop / structured tooling |
| `-T` | Tab-delimited | awk pipelines |
| `-w <ext>` | Write output to per-file sidecar files | Bulk export |

**Parse JSON output (Python):**
```python
import json, subprocess
data = json.loads(subprocess.check_output(['exiftool', '-json', '-G', 'photo.jpg']))
for rec in data:                       # one object per file
    gps = (rec.get('EXIF:GPSLatitude'), rec.get('EXIF:GPSLongitude'))
    print(rec.get('SourceFile'), rec.get('EXIF:Model'), gps)
```

---

## Common Commands

```bash
# Show everything about one file
exiftool photo.jpg

# Grouped + short tag names (handy to learn writable tag names)
exiftool -G -s document.pdf

# Pull just GPS coordinates
exiftool -gps:all -c "%.6f degrees" photo.jpg

# OSINT: who/what made these documents (recursive, CSV)
exiftool -r -csv -Author -Creator -Producer -Software -CreateDate /loot/docs/ > authors.csv

# Full recursive metadata dump to JSON
exiftool -r -json /loot/images/ > images_meta.json

# Strip ALL metadata (keeps a *_original backup)
exiftool -all= report.pdf

# Strip ALL metadata, no backup, only JPGs in a tree
exiftool -all= -overwrite_original -r -ext jpg ./release/

# Remove only GPS, keep everything else
exiftool -gps:all= -overwrite_original photo.jpg

# Set/forge a tag
exiftool -Artist="Jane Doe" -Copyright="ACME 2026" image.jpg

# Copy metadata from one file onto another
exiftool -tagsFromFile original.jpg -all:all stripped.jpg

# Only files where a GPS tag exists
exiftool -r -if '$gpslatitude' -filename -gpsposition /loot/images/
```

---

## Caveats

- **Authorization / handling.** Files pulled from a target may contain sensitive PII (names, locations, internal paths). Handle within engagement scope and rules; don't exfiltrate or retain beyond what's authorized.
- **Writing modifies files** and, by default, leaves a `<file>_original` backup — use `-overwrite_original` only when you intend an irreversible in-place change, and keep a copy of anything you might need pristine (forensics).
- **Metadata is trivially forgeable.** Author/timestamps/GPS can be set by anyone (including you, with `-TAG=`), so treat found metadata as a lead, not proof, in forensic contexts.
- **Not all files carry useful metadata.** Re-encoded, screenshotted, or platform-scrubbed images often have little — an empty result is genuine, not a malfunction.
- **`-all=` doesn't always remove embedded thumbnails or every block in every format** — verify with a re-read, and for thorough scrubbing combine with `-Thumbnail:all=`/format-specific removals.
- **Tag names are format-specific.** Use `-s`/`-G` to discover the exact writable tag name before setting it; confirm anything uncertain with `exiftool -list` or `exiftool --help`.
