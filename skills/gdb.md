---
name: gdb
description: Use this skill whenever a task involves debugging a binary, dynamic analysis, exploit development, inspecting memory or registers at runtime, setting breakpoints, analyzing a crash or core dump, reversing a program's behavior, finding buffer-overflow offsets, examining the stack/heap, attaching to a running process, or any use of gdb. Trigger on phrases like "debug this binary", "set a breakpoint", "inspect memory", "analyze the crash", "find the overflow offset", "attach to the process", "dump registers", "step through the program", "exploit dev", or any mention of gdb (or pwndbg/gef/peda) directly — even if the user doesn't name gdb explicitly but the task is runtime binary debugging or exploitation.
---

# GDB

## What It Is

GDB (the GNU Debugger) is the standard runtime debugger for native programs. It loads or attaches to a binary, lets you set breakpoints, single-step, read/write registers and memory, disassemble, and inspect crashes — the core tool for exploit development, vulnerability research, and dynamic reverse engineering.

**Check installed:** `gdb --version`
**No root required** to debug your own binaries. Root/`CAP_SYS_PTRACE` is needed to attach to processes you don't own; many systems also restrict `ptrace` via `kernel.yama.ptrace_scope` (see Caveats).

---

## How It Works

1. **Load target** — `gdb <binary>`, `gdb --args <binary> <args>`, `gdb -p <pid>` (attach), or `gdb <binary> <core>` (post-mortem).
2. **Set breakpoints** — `break <where>` on functions, source lines, or raw addresses.
3. **Run / control** — `run` starts; `continue`, `next`/`step`, `stepi`/`nexti`, `finish` drive execution.
4. **Inspect** — `info registers`, `x/` (examine memory), `print`, `backtrace`, `disassemble`, `info proc mappings`.
5. **Modify** — `set $reg = val`, `set {type}addr = val`, patch memory live to test theories.
6. **Automate** — batch scripts (`-x file`, `-ex 'cmd'`, `--batch`) or Python via the embedded API.

**Default behavior** (`gdb <binary>`): opens an interactive prompt, loads symbols if present, and waits. Nothing runs until you issue `run`. For automation, always drive it non-interactively with `-batch`/`-ex`/`-x` or it will hang waiting for input.

---

## Agent Integration — Hannibal

- **Invoke (non-interactive — required for agents):** `gdb -q -batch -ex '<cmd>' -ex '<cmd>' --args <binary> <args>`, or `gdb -q -x script.gdb <binary>`. Interactive mode will hang a headless run.
- **Privileges:** none for own binaries; root and/or relaxed `ptrace_scope` to attach to other processes.
- **Quiet startup:** `-q`/`-nx` (skip `.gdbinit`) for clean, reproducible output; note `-nx` disables pwndbg/gef if those are auto-loaded.
- **Timeouts:** static inspection (disas/info) is instant; a `run` that blocks on input/network/infinite loop will hang — bound it, or script a breakpoint + `continue` with a finite plan.
- **Exit codes:** gdb exits `0` when it ran your batch script successfully even if the debuggee crashed; non-zero on gdb usage errors (bad file, bad command). Inspect printed output, not just exit code, to judge the debuggee.
- **Nothing found vs failure:** a breakpoint that never hits, or `print` showing an expected value, is a valid result — not a tool failure. A failure is gdb erroring on load/attach (file not found, `ptrace: Operation not permitted`).
- **Crash analysis:** on SIGSEGV gdb stops; `bt`, `info registers`, `x/i $pc`, and `x/40x $sp` characterize the crash for exploitability.
- **Cleanup:** detach from attached processes (`detach`) so you don't leave them stopped; attaching SIGSTOPs the target until you continue/detach. No files left behind unless you `dump`/`generate-core-file`.
- **Chain output to:** pwntools/cyclic (offset calc + exploit scripting), ghidra/objdump (static disassembly cross-reference), ROPgadget/ropper (gadget hunting), checksec (mitigation audit), radare2.

---

## Decision Tree — Pick Your Command

| Goal | Command / sequence |
|------|--------------------|
| Debug a binary interactively | `gdb ./target` |
| Run with arguments | `gdb --args ./target AAAA` |
| Attach to a running process | `sudo gdb -p <pid>` |
| Analyze a core dump | `gdb ./target core` |
| Feed a payload to stdin | `gdb ./target` then `run < payload` |
| Break at a function | `break main` → `run` |
| Break at an address | `break *0x4011a6` |
| Find overflow offset | run with cyclic pattern, read `$pc`/`$rsp`, look up offset |
| Disassemble a function | `disassemble main` |
| Dump registers at crash | `info registers` (after SIGSEGV) |
| Examine the stack | `x/40gx $rsp` |
| Check binary protections | `checksec` (pwndbg/gef) |
| Script it (non-interactive) | `gdb -q -batch -ex run -ex bt --args ./target` |

---

## Launch Flags (the process side)

| Flag | Description |
|------|-------------|
| `gdb <binary>` | Load a binary with symbols |
| `--args <binary> <args>` | Load binary AND set its argv |
| `-p <pid>` | Attach to a running process |
| `<binary> <core>` | Post-mortem analysis of a core dump |
| `-q` / `--quiet` | Suppress the startup banner |
| `-nx` / `--nx` | Do NOT read any `.gdbinit` (disables pwndbg/gef autoload) |
| `-batch` | Run commands then exit (non-interactive) |
| `-ex '<cmd>'` | Execute a gdb command at startup (repeatable, ordered) |
| `-x <file>` | Execute commands from a script file |
| `--pid <pid>` | Same as `-p` |
| `--write` | Open the executable for writing (patching on disk) |

---

## Execution Control (inside gdb)

| Command | Action |
|---------|--------|
| `run [args]` / `r` | Start the program (optionally with args / `< file`) |
| `start` | Run and break at `main` |
| `continue` / `c` | Resume until next breakpoint |
| `next` / `n` | Step over (source line) |
| `step` / `s` | Step into (source line) |
| `nexti` / `ni` | Step over one instruction |
| `stepi` / `si` | Step into one instruction |
| `finish` | Run until current function returns |
| `until` | Run until a later line (skip loops) |
| `kill` | Stop the debuggee |
| `detach` | Detach from an attached process (let it run free) |

---

## Breakpoints & Watchpoints

| Command | Sets a stop on |
|---------|---------------|
| `break <func>` / `b main` | Function entry |
| `break <file>:<line>` | Source line |
| `break *<addr>` | Raw address (e.g. `break *0x4011a6`) |
| `tbreak <where>` | Temporary breakpoint (fires once) |
| `watch <expr>` | Write to a variable/memory |
| `rwatch <expr>` | Read of a variable/memory |
| `awatch <expr>` | Any access |
| `info breakpoints` | List all breakpoints/watchpoints |
| `delete [n]` / `disable [n]` | Remove / disable breakpoint(s) |
| `condition <n> <expr>` | Make breakpoint n conditional |

---

## Inspecting State

| Command | Shows |
|---------|-------|
| `info registers` / `i r` | All registers (add a name, e.g. `i r rip`) |
| `print <expr>` / `p` | Evaluate/print a value (`p $rsp`, `p/x var`) |
| `x/<n><fmt><size> <addr>` | Examine memory (see format table) |
| `backtrace` / `bt` | Call stack (`bt full` adds locals) |
| `frame <n>` / `info frame` | Select/inspect a stack frame |
| `disassemble [func]` / `disas` | Disassembly (`disas /r` adds raw bytes) |
| `info functions` / `info variables` | Symbol listings |
| `info proc mappings` | Memory map of the process |
| `info sharedlibrary` | Loaded libraries + addresses |
| `vmmap` | Memory map (pwndbg/gef) |

**`x/` examine format** — `x/<count><format><size>`:

| Format | Meaning | | Size | Meaning |
|--------|---------|---|------|---------|
| `x` | hex | | `b` | byte (1) |
| `d` / `u` | signed / unsigned dec | | `h` | halfword (2) |
| `i` | instruction | | `w` | word (4) |
| `s` | string | | `g` | giant (8) |
| `c` | char | | | |

```text
x/40gx $rsp     # 40 giant (8-byte) words in hex from the stack pointer
x/20i $pc       # next 20 instructions at the program counter
x/s 0x404060    # null-terminated string at an address
```

---

## Modifying State (exploit testing)

| Command | Effect |
|---------|--------|
| `set $rip = 0x401200` | Set a register |
| `set var <name> = <val>` | Set a program variable |
| `set {int}0x404060 = 0x1337` | Write a typed value to memory |
| `set $rsp = $rsp + 8` | Adjust the stack pointer |
| `return <value>` | Force the current function to return |
| `jump *<addr>` | Resume execution at an address |
| `dump memory <file> <start> <end>` | Dump a memory range to a file |
| `generate-core-file` | Write a core dump of the live process |

---

## Plugins — pwndbg / GEF / PEDA

Exploit-dev front-ends that supercharge gdb. Loaded via `.gdbinit` (so do NOT use `-nx` when you want them).

| Command | Plugin | Purpose |
|---------|--------|---------|
| `checksec` | pwndbg/gef | Show NX, PIE, RELRO, canary, ASLR status |
| `cyclic <n>` / `cyclic -l <val>` | pwndbg | Generate / look up De Bruijn overflow offset |
| `pattern create <n>` / `pattern offset <v>` | gef | Same, GEF syntax |
| `vmmap` | pwndbg/gef | Process memory map |
| `heap` / `bins` | pwndbg/gef | glibc heap & freelist state |
| `rop` / `ropper` | pwndbg/gef | ROP gadget search |
| `telescope <addr>` | pwndbg | Recursive pointer/stack dump |
| `context` | pwndbg/gef | Auto register/stack/disasm view on each stop |

> Find the overflow offset: `cyclic 200` → feed as input → at crash `cyclic -l $rsp` (or the value in `$pc`/`$eip`) prints the offset.

---

## Common Commands

```bash
# Load and debug interactively
gdb -q ./target

# Run with a fixed argument (overflow testing)
gdb -q --args ./vuln $(python3 -c 'print("A"*200)')

# Feed a payload file to stdin
gdb -q ./target
#   (gdb) run < payload.bin

# Attach to a running process (needs privilege)
sudo gdb -q -p 1234

# Post-mortem: analyze a core dump
gdb -q ./target core
#   (gdb) bt
#   (gdb) info registers

# Non-interactive: break at main, run, backtrace, then quit
gdb -q -batch -ex 'break main' -ex run -ex bt -ex 'info registers' --args ./target arg1

# Scripted analysis from a file
gdb -q -batch -x analysis.gdb ./target

# Find a buffer-overflow offset with pwndbg
gdb -q ./vuln
#   (gdb) cyclic 200
#   (gdb) run   # paste the pattern as input
#   (gdb) cyclic -l $rsp     # -> offset

# Check mitigations before planning an exploit
gdb -q ./target -ex checksec -ex quit

# Disassemble a function and dump nearby instructions
gdb -q -batch -ex 'disassemble main' ./target

# Dump a memory region to a file
gdb -q -batch -ex 'dump memory out.bin 0x404000 0x405000' -p 1234
```

---

## Caveats

- **Only debug binaries you are authorized to analyze.** Attaching to others' processes or production services can disrupt them and must be in scope.
- **Attaching SIGSTOPs the target** until you `continue`/`detach` — attaching to a live service pauses it; always `detach` cleanly.
- **`ptrace` is restricted by default** on modern Linux (`kernel.yama.ptrace_scope=1`): you can attach to your own descendants but not arbitrary PIDs without root or lowering the sysctl. `ptrace: Operation not permitted` means this, not a missing binary.
- **Stripped binaries** lack symbols — use addresses (`break *0x...`), `info functions` is sparse; pair with Ghidra/objdump for structure.
- **ASLR** changes addresses each run; gdb disables ASLR for the debuggee by default (`set disable-randomization on`) — addresses seen under gdb may differ from a real run. Toggle with `set disable-randomization off` to match production.
- **Interactive prompts hang headless agents** — always drive with `-batch`/`-ex`/`-x`.
- **`-nx` disables pwndbg/gef/peda** (they load from `.gdbinit`); omit it when you need those commands.
- Confirm any uncommon command with `help <command>` inside gdb.
