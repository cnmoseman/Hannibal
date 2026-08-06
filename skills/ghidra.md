---
name: ghidra
description: Use this skill whenever a task involves reverse engineering a compiled binary, decompiling to C-like pseudocode, static analysis of malware or firmware, disassembling an executable, understanding what a binary does without running it, auditing a binary for vulnerabilities, analyzing ELF/PE/Mach-O files, batch/automated binary analysis, or any use of ghidra. Trigger on phrases like "decompile this binary", "reverse engineer", "what does this executable do", "static analysis of", "disassemble", "analyze this malware", "look at the firmware", "headless analysis", or any mention of ghidra (or analyzeHeadless) directly — even if the user doesn't name ghidra explicitly but the task is static reverse engineering of a compiled program.
---

# Ghidra

## What It Is

Ghidra is the NSA's open-source software reverse-engineering (SRE) suite. It disassembles AND decompiles compiled code into readable C-like pseudocode across dozens of CPU architectures, with a full GUI plus a headless mode (`analyzeHeadless`) for scripted, automated analysis — the standard free alternative to IDA Pro.

**Check installed:** `ghidraRun --help` (GUI launcher) or the headless script `analyzeHeadless` — on Kali at `/usr/share/ghidra/support/analyzeHeadless`.
**No root required.** Requires a JDK (Java 17+ for current releases). Runs entirely as a normal user; it never executes the target binary (pure static analysis).

---

## How It Works

1. **Project + import** — create/open a Ghidra project, then import the binary; Ghidra detects format (ELF/PE/Mach-O/raw) and language (architecture + endianness).
2. **Auto-analysis** — a pipeline of analyzers runs: disassembly, function identification, the decompiler, cross-references, data-type/string recovery, symbol propagation.
3. **Disassembly + decompilation** — every function is shown as assembly and as decompiled C in the Code Browser.
4. **Navigation** — symbol tree, function call graph, cross-references (xrefs), strings, and defined data let you trace logic.
5. **Scripting** — Java or Python (Jython) scripts via the Script Manager (GUI) or `-postScript`/`-preScript` (headless) automate extraction and transformations.

**Default behavior**: the GUI is interactive. `analyzeHeadless` imports a binary, runs the full default auto-analysis, optionally runs your scripts, and (unless `-readOnly`) saves results into the project for later GUI inspection.

---

## Agent Integration — Hannibal

- **Invoke (headless — required for agents):** `analyzeHeadless <projectDir> <projectName> -import <binary> [-scriptPath dir] [-postScript script.py args] [-readOnly] [-deleteProject]`. The GUI (`ghidraRun &`) is for humans only.
- **Privileges:** none. Just a JDK and a writable project directory.
- **Always pass** an explicit script (`-postScript`) to emit machine-readable output (e.g. dump decompiled functions/strings to a file) — headless analysis with no script just populates the project and prints a log.
- **Timeouts:** auto-analysis is the slow part — small binaries seconds, large/stripped binaries or firmware several minutes to tens of minutes. Bound the call; consider `-analysisTimeoutPerFile <seconds>`.
- **Exit codes:** `analyzeHeadless` exits `0` on a completed analysis; non-zero on import/analysis errors (unsupported format, missing file, script exception). It is verbose on stdout — capture the log.
- **Nothing found vs failure:** a clean analysis that simply reveals little (heavily stripped/obfuscated/packed binary) is a valid result, not a failure. A failure is a non-zero exit / import error / JVM crash (often out-of-memory on huge inputs — raise the JVM heap in `analyzeHeadless`/`MAXMEM`).
- **State / cleanup:** projects persist on disk under `<projectDir>` (`.gpr` + `.rep`). Reusing a project name appends; use a fresh dir or `-deleteProject` (and `-readOnly` if you don't need to keep results) for a clean slate.
- **Packed/encrypted binaries** (UPX etc.) analyze poorly — unpack first (e.g. `upx -d`) before importing.
- **Chain output to:** gdb (dynamic confirmation of static findings, set breakpoints at addresses Ghidra named), objdump/readelf (quick cross-check), strings/binwalk (firmware triage before import), the exploit-dev toolchain for offsets/gadgets.

---

## Decision Tree — Pick Your Command

| Goal | Command / action |
|------|------------------|
| Open the GUI to explore a binary | `ghidraRun &` → New Project → Import File → Auto-Analyze |
| Automated analysis of one binary | `analyzeHeadless <projDir> <projName> -import <binary>` |
| Analyze without saving the project | add `-readOnly -deleteProject` |
| Run a custom extraction script after analysis | add `-postScript <script.py> [args]` |
| Batch-import a whole directory | `-import <dir>` (recurses with `-recursive`) |
| Re-run scripts on an already-imported program | `-process [name]` (no `-import`) |
| Raw/headerless binary (set arch manually) | add `-processor <lang-id>` and `-loader BinaryLoader` |
| Cap per-file analysis time | add `-analysisTimeoutPerFile <sec>` |
| Skip auto-analysis (import only) | add `-noanalysis` |
| Quiet, log to file | add `-log <file>` |

---

## Headless (`analyzeHeadless`) Options

Path on Kali: `/usr/share/ghidra/support/analyzeHeadless`. Usage: `analyzeHeadless <project_location> <project_name> [options]`.

| Option | Description |
|--------|-------------|
| `-import <path>` | Import file or directory into the project, then analyze |
| `-process [name]` | (Re)process programs already in the project instead of importing |
| `-recursive` | Recurse into directories when importing |
| `-readOnly` | Do not save analysis/script changes back to the project |
| `-deleteProject` | Delete the project when finished (use with `-readOnly` for one-shot runs) |
| `-noanalysis` | Import without running auto-analysis |
| `-preScript <script> [args]` | Run a script BEFORE analysis |
| `-postScript <script> [args]` | Run a script AFTER analysis (use for output extraction) |
| `-scriptPath <dirs>` | Directories to search for scripts |
| `-analysisTimeoutPerFile <sec>` | Abort analysis of a file after N seconds |
| `-processor <language-id>` | Force a processor/language (e.g. `ARM:LE:32:v8`) for raw binaries |
| `-cspec <id>` | Compiler spec to pair with `-processor` |
| `-loader <loader>` | Override the loader (e.g. `BinaryLoader` for headerless) |
| `-overwrite` | Overwrite an existing imported program of the same name |
| `-log <file>` | Write the application log to a file |
| `-scriptlog <file>` | Write script output to a file |
| `-max-cpu <n>` | Limit analysis to N cores |

> JVM heap for large inputs: set the max heap in `analyzeHeadless` (the script honors a `MAXMEM` setting / `support/analyzeHeadless` config). Out-of-memory on big firmware is the most common headless failure.

---

## GUI Workflow

| Step | Action |
|------|--------|
| Launch | `ghidraRun &` (Kali also: `ghidra &`) |
| New project | `File → New Project → Non-Shared Project` |
| Import | `File → Import File` → choose binary (confirm detected language) |
| Analyze | Double-click the imported file → "Analyze?" → accept default analyzers |
| Explore | Code Browser: Listing (disasm) + Decompiler (C) side by side |
| Navigate | Symbol Tree, Functions, Strings (`Window → Defined Strings`), xrefs (`Ctrl+Shift+F`) |
| Rename/retype | `L` to rename a symbol, `Ctrl+L` to change a variable's type |
| Scripts | `Window → Script Manager` (run/edit Java or Python scripts) |
| Patch/diff | `Tools → Version Tracking` / binary diffing |

---

## Key Analysis Views

| View | Reveals |
|------|---------|
| Decompiler | C-like pseudocode of the selected function (primary working view) |
| Listing | Annotated disassembly |
| Symbol Tree | Imports, exports, functions, labels, namespaces |
| Defined Strings | All recovered strings (jump to xrefs for usage) |
| Function Call Graph | Caller/callee relationships |
| References (xrefs) | Who calls/reads/writes a function or address |
| Bytes | Raw hex with disassembly mapping |
| Memory Map | Sections/segments and addresses |

---

## Scripting (automation)

Ghidra scripts (Java or Python/Jython) run against the analyzed program — ideal for headless extraction.

| Mechanism | How |
|-----------|-----|
| GUI | `Window → Script Manager` → run a bundled or custom script |
| Headless pre/post | `-preScript` / `-postScript <script> [args]` |
| Script search path | `-scriptPath <dir>` |
| Built-in examples | `Ghidra/Features/.../ghidra_scripts/` and `support` samples |
| Common use | Dump all decompiled functions, list strings + xrefs, find calls to dangerous funcs (`system`, `strcpy`, `gets`) |

```bash
# Headless run that executes a Python extraction script after analysis
analyzeHeadless /tmp/proj RE -import ./malware.bin \
  -scriptPath /opt/scripts -postScript DumpDecompiled.py out.c -readOnly
```

---

## Common Commands

```bash
# Launch the GUI
ghidraRun &        # or: ghidra &

# Headless: import + full auto-analysis, results saved in project
/usr/share/ghidra/support/analyzeHeadless /tmp/ghidra_projects MyProject -import /path/to/binary

# One-shot headless analysis, nothing persisted
analyzeHeadless /tmp/proj Throwaway -import ./target -readOnly -deleteProject

# Run a post-analysis Python script to extract output
analyzeHeadless /tmp/proj RE -import ./target -postScript ExtractFunctions.py results.txt

# Batch-import an entire directory of samples
analyzeHeadless /tmp/proj Batch -import /samples/ -recursive

# Re-process something already imported (no re-import)
analyzeHeadless /tmp/proj RE -process target -postScript Rescan.py

# Force architecture for a raw/headerless firmware blob
analyzeHeadless /tmp/proj FW -import fw.bin -processor ARM:LE:32:v8 -loader BinaryLoader

# Bound analysis time and log to file
analyzeHeadless /tmp/proj RE -import ./big.elf -analysisTimeoutPerFile 600 -log analysis.log

# Unpack before importing a packed binary
upx -d packed.bin -o unpacked.bin
analyzeHeadless /tmp/proj RE -import unpacked.bin -readOnly
```

---

## Caveats

- **Only reverse engineer binaries you are authorized to analyze.** RE of third-party/commercial software may violate licenses or scope; malware analysis should be done in an isolated environment.
- **Decompiler output is an approximation**, not the original source — variable names are synthesized, types are inferred, and complex/optimized code can decompile inaccurately. Cross-check critical logic in the Listing/disassembly.
- **Packed/encrypted/obfuscated binaries** (UPX, themida, etc.) analyze poorly — unpack first; otherwise you see only the stub.
- **Stripped binaries** lose symbol names; functions appear as `FUN_<addr>` — expect manual labeling.
- **Headless with no script just populates the project** — to get usable agent output you must run a `-postScript` that writes results.
- **Memory-hungry:** large binaries/firmware can exhaust the JVM heap (the #1 headless failure) — raise max heap / `MAXMEM`.
- **Projects persist and accumulate** — reusing a name appends; use a fresh dir or `-deleteProject`/`-overwrite` for clean runs.
- **Java version matters:** current Ghidra needs JDK 17+; a wrong/missing JDK is a common launch failure. Confirm exact options with `analyzeHeadless -h`.
