---
name: volatility
description: Use this skill whenever a task involves memory forensics, analyzing a RAM dump or memory image, investigating a crash dump or hibernation file, listing processes/network connections/loaded DLLs from captured memory, extracting credentials or NTLM hashes from RAM, detecting injected code/rootkits/malware in memory, incident-response post-mortem on a host, or any use of Volatility. Trigger on phrases like "analyze this memory dump", "memory forensics", "what processes were running", "extract hashes from RAM", "find injected code", "investigate the RAM image", "dump a process from memory", "carve the registry out of memory", or any mention of volatility / vol.py directly — even if the user doesn't name Volatility explicitly but the task is examining a captured memory image.

---

# Volatility

## What It Is

Volatility is a memory-forensics framework that parses RAM dumps (and crash/hibernation files) to reconstruct running processes, network connections, open handles, loaded modules, registry hives, injected code, and credentials from Windows, Linux, and macOS systems. It is the standard tool for post-incident memory analysis.

**Check installed:** Volatility 3 — `vol --help` or `python3 vol.py -h`. Volatility 2 — `volatility --info` or `vol.py --info`.
**No root required** to analyze a memory image (it is offline file analysis). Reading the image file just needs read permission. *Acquiring* memory in the first place needs privileged access on the live host — that is a separate step, not Volatility.

> **Version split is critical.** Volatility 2 (Python 2, legacy) requires a `--profile`. Volatility 3 (Python 3, current) auto-detects the OS via symbol tables and uses **namespaced plugins** (e.g. `windows.pslist`). Commands differ — check which is installed first.

---

## How It Works

1. **Image load** — `-f <image>` points Volatility at the raw memory dump.
2. **OS identification** — v2 needs you to supply `--profile=<OS build>` (find it with `imageinfo`); v3 auto-detects using downloaded symbol tables (ISF).
3. **Plugin execution** — a plugin walks kernel structures in the image to extract a specific artifact (process list, connections, hashes, etc.).
4. **Reconstruction** — Volatility rebuilds OS objects (EPROCESS lists, VAD trees, handle tables) from raw memory.
5. **Output** — results print as tables, or are dumped to files (process executables, memory regions, registry).

**Default behavior:** Volatility does nothing without a plugin — you always specify `-f <image>` plus a plugin name (and, on v2, `--profile`).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell.
  - **v3:** `vol -f <image> <os>.<plugin> [args]` (e.g. `vol -f mem.raw windows.pslist`)
  - **v2:** `volatility -f <image> --profile=<profile> <plugin> [args]`
- **Privileges:** none — offline analysis of a file. Ensure read access to the (often large) image.
- **Timeouts:** `imageinfo` (v2) is slow, 1–5 min; most plugins 10s–2 min; scanning plugins (`psscan`, `malfind`, `netscan`) and dumping memory can take several minutes on large images — bound with a timeout.
- **Exit codes:** `0` = plugin ran; non-zero = error (wrong profile, unreadable image, missing symbols). On v3 a missing symbol table prints an ISF error and exits non-zero.
- **Nothing found vs failure:** an empty table with exit `0` means the artifact genuinely isn't present (e.g. no injected code found by `malfind`), not a failure. A wrong `--profile` (v2) produces garbage or errors — re-run `imageinfo`.
- **First step on an unknown image:** v2 → `imageinfo` to get the profile; v3 → just run `windows.info` / `banners.Banners` to confirm OS, then go straight to plugins.
- **Cleanup:** Volatility only writes files you ask it to (`-D <dir>` dumps, `--output-file`). No system changes. Manage dumped artifacts.
- **Chain output to:** `strings`/`grep` on dumped process memory, hashcat/John (crack dumped NTLM hashes from `hashdump`), Yara (scan dumped regions), a disassembler (analyze dumped malware), and registry tooling on dumped hives.

---

## Decision Tree — Pick Your Command

| Goal | Volatility 3 | Volatility 2 |
|------|--------------|--------------|
| Identify the OS / profile | `vol -f mem.raw windows.info` | `volatility -f mem.raw imageinfo` |
| List running processes | `windows.pslist` | `--profile=<p> pslist` |
| Process tree (parent/child) | `windows.pstree` | `--profile=<p> pstree` |
| Find hidden/exited processes | `windows.psscan` | `--profile=<p> psscan` |
| Network connections | `windows.netscan` | `--profile=<p> netscan` / `connections` |
| Command lines per process | `windows.cmdline` | `--profile=<p> cmdline` |
| Loaded DLLs for a PID | `windows.dlllist --pid <pid>` | `--profile=<p> dlllist -p <pid>` |
| Detect injected code | `windows.malfind` | `--profile=<p> malfind` |
| Extract NTLM hashes | `windows.hashdump` | `--profile=<p> hashdump` |
| Dump a process executable | `windows.dumpfiles` / `windows.pslist --dump` | `--profile=<p> procdump -p <pid> -D <dir>` |
| Dump full process memory | `windows.memmap --dump --pid <pid>` | `--profile=<p> memdump -p <pid> -D <dir>` |
| List open handles | `windows.handles --pid <pid>` | `--profile=<p> handles -p <pid>` |
| Registry hives present | `windows.registry.hivelist` | `--profile=<p> hivelist` |

---

## Core Options

| v3 flag | v2 flag | Description |
|---------|---------|-------------|
| `-f <image>` | `-f <image>` | Memory image to analyze (**required**) |
| — | `--profile=<p>` | OS profile (**v2 only**, e.g. `Win10x64_19041`) |
| `-o <dir>` | `-D <dir>` | Output directory for dumped files |
| `--pid <pid>` | `-p <pid>` | Restrict to a process ID |
| `-r <format>` | `--output=<fmt>` | Output rendering (e.g. `json`, `csv`, `pretty`) |
| `-r json -o file` | `--output-file=<f>` | Write structured output to a file |
| `-s <dir>` / `--symbol-dirs` | — | Local symbol-table (ISF) directory (v3, offline use) |

> Plugin names and argument forms differ between v2 and v3 and across minor releases. Confirm with `vol -h` (v3) or `volatility --info` (v2, lists profiles + plugins).

---

## Plugins by Task (Windows)

### Process & execution
| Plugin (v3) | v2 | What it does |
|-------------|----|--------------|
| `windows.pslist` | `pslist` | Active processes via the EPROCESS linked list |
| `windows.psscan` | `psscan` | Pool-scan for processes (finds hidden/terminated) |
| `windows.pstree` | `pstree` | Parent/child process hierarchy |
| `windows.cmdline` | `cmdline` | Command-line arguments per process |
| `windows.dlllist` | `dlllist` | Loaded DLLs/modules per process |
| `windows.handles` | `handles` | Open handles (files, keys, mutexes) |

### Network
| Plugin (v3) | v2 | What it does |
|-------------|----|--------------|
| `windows.netscan` | `netscan` | TCP/UDP connections and listening sockets |
| `windows.netstat` | `netstat`/`connections` | Active connections (varies by OS build) |

### Malware / injection
| Plugin (v3) | v2 | What it does |
|-------------|----|--------------|
| `windows.malfind` | `malfind` | Injected/hidden code in process memory (RWX VADs) |
| `windows.ldrmodules` | `ldrmodules` | Unlinked/hidden DLLs (injection indicator) |
| `windows.svcscan` | `svcscan` | Windows services (often abused for persistence) |
| `windows.vadinfo` | `vadinfo` | Virtual Address Descriptor details |

### Credentials & registry
| Plugin (v3) | v2 | What it does |
|-------------|----|--------------|
| `windows.hashdump` | `hashdump` | NTLM password hashes from SAM |
| `windows.lsadump` | `lsadump` | LSA secrets |
| `windows.registry.hivelist` | `hivelist` | Registry hives loaded in memory |
| `windows.registry.printkey` | `printkey` | Read a specific registry key |

### Dumping
| Plugin (v3) | v2 | What it does |
|-------------|----|--------------|
| `windows.dumpfiles` | `dumpfiles` | Carve cached files out of memory |
| `windows.memmap --dump` | `memdump` | Dump a process's addressable memory |
| (`pslist --dump`) | `procdump` | Dump a process's executable image |

> Linux/macOS use `linux.*` / `mac.*` plugins in v3 (e.g. `linux.pslist`, `linux.bash`). v2 needs a matching Linux/Mac profile built from the kernel.

---

## Common Commands

### Volatility 3
```bash
# Confirm OS / build of the image
vol -f memory.raw windows.info

# Processes (active, scan for hidden, and as a tree)
vol -f memory.raw windows.pslist
vol -f memory.raw windows.psscan
vol -f memory.raw windows.pstree

# Network connections
vol -f memory.raw windows.netscan

# Command lines and loaded DLLs for a PID
vol -f memory.raw windows.cmdline
vol -f memory.raw windows.dlllist --pid 1234

# Hunt for injected code
vol -f memory.raw windows.malfind

# Extract NTLM hashes (feed to hashcat/John)
vol -f memory.raw windows.hashdump

# Dump full memory of a suspicious process
vol -f memory.raw -o ./out windows.memmap --dump --pid 1234

# JSON output for parsing
vol -r json -f memory.raw windows.pslist > pslist.json
```

### Volatility 2
```bash
# Detect the profile FIRST (slow)
volatility -f memory.dmp imageinfo

# Use the detected profile for every subsequent plugin
volatility -f memory.dmp --profile=Win10x64_19041 pslist
volatility -f memory.dmp --profile=Win10x64_19041 netscan
volatility -f memory.dmp --profile=Win10x64_19041 cmdline
volatility -f memory.dmp --profile=Win10x64_19041 malfind
volatility -f memory.dmp --profile=Win10x64_19041 hashdump

# Dump a process executable to a directory
volatility -f memory.dmp --profile=Win10x64_19041 procdump -p 1234 -D ./out

# Dump a process's full memory
volatility -f memory.dmp --profile=Win10x64_19041 memdump -p 1234 -D ./out
```

---

## Caveats

- **Authorization / chain of custody.** Memory images contain everything that was in RAM — credentials, keys, personal data. Only analyze images you are authorized to handle, and preserve forensic integrity (work on copies, hash the original).
- **v2 vs v3 mismatch is the #1 pitfall.** v2 commands (`--profile`, bare plugin names) fail on v3, and v3's namespaced plugins (`windows.pslist`) fail on v2. Determine the installed major version first.
- **v2 profile must match the exact build.** A wrong `--profile` yields empty or garbage output. Run `imageinfo` (or `kdbgscan`) and use the suggested profile.
- **v3 needs symbol tables.** For unusual/locked-down builds, v3 may need to download or be given ISF symbol tables (`--symbol-dirs`); offline hosts must have them pre-staged.
- **Large images are slow and memory-hungry.** Multi-GB dumps make scanning plugins (`psscan`, `netscan`, `malfind`) take minutes — bound runtime and ensure enough disk for dumps.
- **`hashdump`/`lsadump` reliability varies** by Windows version; modern builds may not yield usable hashes from these plugins.
- **Acquisition is out of scope here.** Volatility analyzes an already-captured image; capturing RAM (WinPmem, LiME, AVML, etc.) is a separate, privileged step.
