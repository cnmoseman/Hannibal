---
name: radare2
description: Use this skill whenever a task involves reverse engineering, binary analysis, disassembly, decompilation, malware analysis, static or dynamic binary inspection, examining an executable/ELF/PE/Mach-O/firmware/shellcode, finding strings or functions in a binary, analyzing crackmes, patching binaries, or any use of radare2/r2/r2pipe. Trigger on phrases like "reverse this binary", "disassemble the executable", "analyze this malware sample", "what does this binary do", "find the main function", "dump the strings", "look at the assembly", "patch the binary", "examine the firmware", or any mention of radare2, r2, or Cutter — even if the user doesn't name the tool, when the task is binary reverse engineering or static analysis.
---

# Radare2

## What It Is

Radare2 (invoked as `r2`) is an open-source reverse-engineering framework for examining, disassembling, debugging, and patching binaries across many architectures and file formats (ELF, PE, Mach-O, raw firmware, shellcode). It is primarily an interactive console driven by terse commands, scriptable headlessly via `-c`/`-i` and programmatically via the r2pipe API.

**Check installed:** `r2 -version` (or `radare2 -version`)
**No root for static analysis.** Loading and disassembling a file needs no privileges. Debugging (`-d`) a running process may require ptrace permissions (root or matching user); analyzing untrusted malware should be done in an isolated sandbox/VM.

---

## How It Works

1. **Load** — `r2 <binary>` maps the file, parses its headers, and drops you at a prompt seeked to the entrypoint.
2. **Analyze** — analysis commands (`aa`, `aaa`, `-A` flag) identify functions, cross-references, strings, and call graphs. More `a`'s = deeper/slower analysis.
3. **Navigate** — `s <addr>` (seek) moves the current position; almost every command operates at, or `@ <addr>`, the current seek.
4. **Inspect** — print commands (`p*`) disassemble (`pd`/`pdf`), hexdump (`px`), or show strings (`iz`); info commands (`i*`) report imports, sections, symbols.
5. **Modify (optional)** — opened with `-w`, write commands (`w`, `wa`, `wx`) patch bytes/assembly in place.
6. **Script / automate** — `-c '<cmd>'` runs a command then continues/exits; `-q` quits after; r2pipe lets external programs (Python, etc.) drive r2 and read output as text/JSON.

**Default behavior** (`r2 <binary>` with no flags): opens the file read-only at the entrypoint with **no** auto-analysis — you must run `aaa` (or load with `-A`) before functions are named. Add `j` to most commands for JSON output (e.g. `aflj`, `pdfj`).

---

## Agent Integration — Hannibal

- **Invoke:** for automation prefer headless one-shots — `r2 -q -A -c '<commands>' <binary>` (multiple commands separated by `;`), or feed a script with `-i <script.r2>`. For programmatic control use **r2pipe** (`pip install r2pipe`) and request JSON (`cmdj`).
- **Privileges:** none for static analysis. `-d` (debugger) needs ptrace rights. Run unknown/malware samples only inside a disposable VM with no network.
- **Timeouts:** quick string/function dump ~1–5s; `aaa` full analysis on a large/stripped binary can take seconds to minutes (use `aa` or `aac` for a faster subset). Always bound long batch runs.
- **Exit codes:** `0` on a successful headless run; non-zero on a missing file, parse error, or bad command. r2 will still print analysis even if some sub-commands fail, so check stderr.
- **Nothing found vs failure:** empty `afl`/`iz`/`izz` output after analysis usually means a stripped/packed binary, not a tool error. If `aaa` finds no functions, the binary may be packed (check entropy / `iS` sections) — unpack first.
- **Cleanup:** read-only analysis leaves the target untouched. `-w` edits modify the file on disk — work on a **copy**. Projects saved with `Ps` write a project file; remove if not needed.
- **Chain output to:** Ghidra/Cutter (GUI decompile of the same binary), strings/floss, binwalk (firmware carving), gdb, YARA (signature the findings), or feed extracted IOCs/strings into your reporting pipeline.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Load + full analysis, interactive | `r2 -A <binary>` |
| One-shot: disassemble main and exit | `r2 -q -A -c 'pdf @ main' <binary>` |
| One-shot: list all functions | `r2 -q -A -c 'afl' <binary>` |
| Dump readable strings | `r2 -q -c 'iz' <binary>` (data sections) / `izz` (whole file) |
| List imports / symbols | `r2 -q -c 'ii' <binary>` / `r2 -q -c 'is' <binary>` |
| File/header info | `r2 -q -c 'i' <binary>` |
| Find references to a string/addr | inside r2: `axt @ <addr>` |
| Patch bytes (edit a copy) | `r2 -w -c 'wa nop @ <addr>' <binary>` |
| Debug a binary | `r2 -d <binary>` |
| Machine-readable output | append `j` to a command (`aflj`, `pdfj`, `izj`) |
| Drive from Python | r2pipe — `r2pipe.open('<binary>')` then `.cmdj('aflj')` |

---

## Command-Line Flags

| Flag | Description |
|------|-------------|
| `-A` | Run analysis on load (roughly `aaa` automatically) |
| `-AA` | Run even deeper analysis on load |
| `-q` | Quiet — no banner; quit after running `-c`/`-i` |
| `-c '<cmd>'` | Run an r2 command at startup (repeatable; `;`-separate multiple) |
| `-i <file>` | Run commands from a script file |
| `-w` | Open in write mode (enables patching) |
| `-d <prog>` | Debug mode — run the program under r2's debugger |
| `-n` | Do **not** parse headers / load analysis info (raw) |
| `-b <bits>` | Force architecture word size (e.g. `16`, `32`, `64`) |
| `-a <arch>` | Force architecture (e.g. `x86`, `arm`, `mips`) |
| `-B <addr>` | Set base address (for firmware / blobs) |
| `-e <k>=<v>` | Set an eval config var at startup (e.g. `-e bin.relocs=true`) |
| `-2` | Close stderr (suppress noisy warnings) |
| `-v` / `-version` | Print version |
| `-h` | Help |

---

## Core Interactive Commands

r2 commands are hierarchical: a letter is a family, more letters narrow it, a trailing `j` = JSON, `?` = help (e.g. `a?`, `p?`).

### Analysis (`a`)
| Command | Action |
|---------|--------|
| `aa` | Analyze all (basic) |
| `aaa` | Analyze all + auto-name + references (thorough; what `-A` runs) |
| `aaaa` | Experimental, even deeper analysis |
| `aac` | Analyze function calls |
| `afl` | List all functions (`aflj` for JSON) |
| `afi @ <fn>` | Function info |
| `axt @ <addr>` | Find cross-references **to** an address |

### Print / disassemble (`p`)
| Command | Action |
|---------|--------|
| `pdf @ <fn>` | Print disassembly of a function (`pdfj` JSON) |
| `pd <n>` | Disassemble n instructions at current seek |
| `pdc @ <fn>` | Pseudo-C / decompile-ish view of a function |
| `px <n>` | Hexdump n bytes |
| `ps @ <addr>` | Print string at address |

### Info (`i`)
| Command | Action |
|---------|--------|
| `i` | Binary/file info (format, arch, bits, endian) |
| `ii` | Imports |
| `ie` | Entrypoints |
| `is` | Symbols |
| `iS` | Sections |
| `iz` | Strings in data sections |
| `izz` | Strings in the entire file |

### Seek / navigate (`s`) & write (`w`)
| Command | Action |
|---------|--------|
| `s <addr>` | Seek to address (e.g. `s main`, `s 0x401000`) |
| `s-` / `s+` | Seek backward / forward through history |
| `wx <hex>` | Write raw hex bytes at seek (needs `-w`) |
| `wa <asm>` | Assemble and write an instruction (needs `-w`) |
| `w <str>` | Write a string at seek (needs `-w`) |

> When unsure of a command, append `?` (e.g. `ad?`) or run `r2 -h` / consult the in-tool `?` — confirm anything uncertain rather than guessing.

---

## r2pipe — Programmatic Control

r2pipe spawns r2 and exchanges commands/output as text or JSON. Ideal for the agent to extract structured data.

```python
import r2pipe
r2 = r2pipe.open("./target_binary")   # open the binary
r2.cmd("aaa")                          # analyze
funcs = r2.cmdj("aflj")                # functions as parsed JSON
for f in funcs:
    print(hex(f["offset"]), f["name"], f["size"])
print(r2.cmd("pdf @ main"))            # disassembly text of main
r2.quit()
```

Bindings exist for Python, Node.js, Go, Rust, and more — `cmd()` returns text, `cmdj()` returns parsed JSON.

---

## Common Commands

```bash
# Load and fully analyze, then drop into the interactive console
r2 -A ./target_binary

# Headless: list every function and exit
r2 -q -A -c 'afl' ./target_binary

# Headless: disassemble main
r2 -q -A -c 'pdf @ main' ./target_binary

# Pull all strings from the whole file (good first triage of malware)
r2 -q -c 'izz' ./sample.bin

# Imports + sections + entrypoint in one shot
r2 -q -c 'ii; iS; ie' ./target_binary

# JSON function list for the agent to parse
r2 -q -A -c 'aflj' ./target_binary

# Run a batch script of r2 commands
r2 -q -i analysis.r2 ./target_binary

# Patch: NOP out an instruction at 0x401234 (work on a copy!)
cp ./bin ./bin.patched
r2 -w -q -c 'wa nop @ 0x401234' ./bin.patched

# Debug a binary interactively (needs ptrace rights)
r2 -d ./target_binary

# Force arch/bits for a raw firmware blob loaded at a base address
r2 -a arm -b 32 -B 0x8000000 -c 'aa; afl' firmware.bin
```

---

## Caveats

- **Authorization & safe handling.** Only reverse engineer software you are licensed/authorized to analyze. Run untrusted or malware samples **only** in an isolated VM/sandbox with no network — `-d` actually executes the binary.
- **Patch on copies.** `-w` writes changes to the file on disk. Always operate on a duplicate so the original sample stays intact for hashing/evidence.
- **Analysis depth costs time.** `aaa`/`-A` is thorough but slow on large or stripped binaries; use `aa`/`aac` for a quick pass and bound automated runs.
- **Packed/obfuscated binaries mislead analysis.** Empty function lists or junk disassembly often mean the binary is packed (UPX, etc.) or encrypted — check sections/entropy and unpack before trusting results.
- **Steep, terse syntax.** Commands are densely abbreviated; verify any uncertain command with a trailing `?` or `r2 -h` rather than inventing flags. `Cutter` is the official GUI if a visual view is needed.
- **Stripped symbols.** Without symbols, `main`/function names may be auto-generated (`fcn.00401000`); seek by address instead of name.
