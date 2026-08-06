---
name: cobalt-strike-bof-aggressor
description: >
  Use this skill whenever a task involves Cobalt Strike Beacon Object Files (BOFs),
  inline-execute, position-independent COFF objects, the beacon_* internal API (BeaconPrintf,
  BeaconDataParse, BeaconUseToken, bof_api.h), Aggressor Script (.cna files, aliases,
  beacon_command_register, on beacon_initial reactions), execute-assembly or .NET in-memory
  CLR hosting, post-ex DLL injection, bof_pack arg serialization, TrustedSec situational-awareness
  BOFs, CS-Remote-OPs-BOF, Elevate Kit, pycobalt, or any Cobalt Strike extension-ecosystem
  question during an authorized red-team engagement. Cobalt Strike is licensed commercial
  software — this skill is REFERENCE knowledge only; no runnable commands are emitted.
---

# Cobalt Strike — BOFs & Aggressor Script

> **Scope**: authorized red-team engagements using a licensed Cobalt Strike instance.
> Cobalt Strike is NOT installed in Hannibal. All content below is reference knowledge
> drawn from publicly documented tradecraft.

---

## Beacon Object Files (BOFs)

BOFs are **position-independent COFF object files** (not full PE executables) that run
*inside the Beacon process* via the `inline-execute` command.

| Property | Detail |
|---|---|
| Format | x86 / x64 COFF `.o` — compiled but not linked |
| Execution model | **in-process** — no fork-and-run, no child process |
| Lifetime | Runs synchronously in Beacon's thread; control returns when BOF exits |
| Memory | Loaded and unloaded from Beacon heap per execution — fileless |
| Crash risk | An unhandled exception kills the Beacon (see OPSEC notes) |
| Size | Typically < 50 KB; keeps network/memory footprint minimal |

BOFs are the preferred low-footprint alternative to `execute-assembly` when you do not
need the full .NET CLR, because they avoid spawning `spawnto` child processes.

---

## BOF Development

### Toolchain

```bash
# mingw cross-compiler (Linux host)
x86_64-w64-mingw32-gcc -c bof.c -o bof.x64.o -masm=intel
i686-w64-mingw32-gcc   -c bof.c -o bof.x86.o -masm=intel

# MSVC (Windows host)
cl.exe /c bof.c /Fo:bof.x64.obj
```

### beacon_api.h / bof_api.h

The Cobalt Strike distribution ships `beacon.h`. Community projects republish compatible
headers. Key beacon-internal functions resolved at runtime via the `LIBRARY$Function`
`__declspec(dllimport)` convention:

| Function | Purpose |
|---|---|
| `BeaconPrintf(type, fmt, ...)` | Output to operator (`CALLBACK_OUTPUT`, `CALLBACK_ERROR`) |
| `BeaconOutput(type, buf, len)` | Raw buffer output |
| `BeaconDataParse(parser, buf, len)` | Initialize argument parser |
| `BeaconDataExtract(parser, &len)` | Pull next blob argument |
| `BeaconDataInt(parser)` | Pull next 32-bit int argument |
| `BeaconDataShort(parser)` | Pull next 16-bit argument |
| `BeaconUseToken(token)` | Impersonate a token previously stolen by Beacon |
| `BeaconRevertToken()` | Revert to original process token |
| `BeaconIsAdmin()` | Returns 1 if Beacon is elevated |
| `BeaconInjectProcess(...)` | Inject shellcode into a remote process |
| `BeaconSpawnTemporaryProcess(...)` | Spawn the configured `spawnto` binary |

Dynamic WinAPI resolution avoids import-table artifacts:

```c
DECLSPEC_IMPORT WINBASEAPI HANDLE WINAPI KERNEL32$OpenProcess(
    DWORD dwAccess, BOOL bInherit, DWORD dwPID);

// call site
HANDLE h = KERNEL32$OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
```

### Argument Packing

Arguments must be packed **in Aggressor** before passing to `inline-execute`.
`bof_pack` serializes values into a binary blob:

```coffee
# Aggressor side
$args = bof_pack($bid, "iz", $pid, $filename);
binline-execute($bid, $bof_bytes, $args);
```

Pack format characters: `i` = int32, `s` = int16, `z` = zero-term string,
`Z` = wchar string, `b` = binary blob, `B` = length-prefixed blob.

---

## Running BOFs

### Direct invocation

```
beacon> inline-execute /path/to/bof.x64.o [packed-args]
```

### Via Aggressor alias (typical)

```coffee
alias whoami-bof {
    local('$bof $args');
    $bof  = script_resource("dist/whoami.x64.o");
    $args = "";                          # no args for this BOF
    binline-execute($1, $bof, $args);
}
```

### Notable public BOF kits

| Kit | Capability area |
|---|---|
| TrustedSec `CS-Situational-Awareness-BOF` | whoami, env, netstat, netview, ldapdomaincontrollers, etc. |
| TrustedSec `CS-Remote-OPs-BOF` | reg.exe-free registry, scheduled tasks, service manipulation |
| outflanknl `InlineExecute-Assembly` | in-proc .NET without fork&run |
| anthemtotheego `InlineExecute-Assembly` | AMSI/ETW patch + CLR host |
| trustedsec `CS-Inject-BOF` | alternative process injection primitives |

---

## Aggressor Script

Aggressor Script is Cobalt Strike's **Sleep-language** automation layer (Sleep is a
Java-based scripting language with Perl-like syntax). It controls the Cobalt Strike
client UI, automates tasking, and packages tradecraft into loadable `.cna` files.

Load a script: **Script Manager → Load** or launch client with:
```
./cobaltstrike -aggressor teamserver:port user pass script.cna
```

---

## Aggressor Building Blocks

| Construct | Purpose |
|---|---|
| `alias <name> { ... }` | Define a new Beacon console command |
| `beacon_command_register(name, short, long)` | Register help text for an alias |
| `on <event> { ... }` | React to a CS event asynchronously |
| `popup <hook> { menu ... }` | Add right-click context-menu entries |
| `binput($bid, "cmd")` | Echo a command to the Beacon log (audit trail) |
| `blog($bid, "msg")` | Write operator-visible note to Beacon log |
| `berror($bid, "msg")` | Write error to Beacon log |
| `bof_pack($bid, fmt, ...)` | Pack typed args for `binline-execute` |
| `binline-execute($bid, $data, $args)` | Task Beacon to run a BOF |
| `btask($bid, "description")` | Log task description without issuing a command |
| `$bid` / `$1` | Beacon ID (first implicit param in `alias` / `on`) |

### Common event hooks

| Event | Fires when |
|---|---|
| `beacon_initial` | New Beacon checks in for the first time |
| `beacon_checkin` | Beacon checks in (every callback) |
| `beacon_output` | Beacon returns task output |
| `beacon_error` | Beacon returns an error |
| `beacon_execute_job` | Beacon spawns a post-ex job (fork&run) |
| `ssh_initial` | New SSH session |

Example: auto-run `whoami-bof` on first check-in:

```coffee
on beacon_initial {
    binput($1, "whoami-bof");
    whoami-bof($1);
}
```

---

## Extension Ecosystem

| Extension | Type | What it adds |
|---|---|---|
| **Elevate Kit** | `.cna` + BOFs | UAC bypass techniques (token impersonation, environment-var smasher) |
| **Sleep Mask Kit** | C source | Custom in-memory obfuscation of sleeping Beacon |
| **Artifact Kit** | C source | Customise stageless payload artifacts to defeat AV signatures |
| **Resource Kit** | templates | Rewrite PowerShell, Python, HTA, VBA stager templates |
| **pycobalt** | Python | `import pycobalt.engine` — write `.cna` logic in Python, bridged via stdin/stdout |
| **BOF.NET** | .NET + BOF | Run .NET assemblies inside BOF execution context (no fork) |
| Community `.cna` kits | Aggressor | Lateral movement menus, keylogger wrappers, phishing automation |

Kit source ships with licensed Cobalt Strike; customised builds are compiled locally
and loaded from disk — never committed to shared repos with real operators' tradecraft.

---

## execute-assembly & .NET In-Memory

`execute-assembly` loads a .NET assembly into a **sacrificial process** (the configured
`spawnto` binary) using CLR hosting via `ICLRRuntimeHost::ExecuteInDefaultAppDomain`.

```
beacon> execute-assembly /path/to/Seatbelt.exe -group=system
```

Key considerations:

| Topic | Detail |
|---|---|
| Fork & run | Spawns `spawnto` child — visible as child-process creation |
| AMSI | The CLR initialises AMSI; custom BOFs or `InlineExecute-Assembly` patch it before load |
| ETW | `EtwEventWrite` in CLR emits rich telemetry; patch at `ntdll` or use a BOF-based runner |
| In-proc alternative | `outflanknl/InlineExecute-Assembly` / `anthemtotheego` BOFs host CLR in Beacon to avoid child process |
| Assembly size | Large assemblies increase memory footprint; consider compressing or trimming |

Cross-reference: `opsec-evasion` skill for AMSI/ETW patch techniques.

---

## OPSEC Notes

| Risk | Mitigation |
|---|---|
| BOF crash kills Beacon | Test BOFs in a lab Beacon first; catch SEH where possible |
| BOF vs fork&run footprint | BOFs leave no child process; fork&run (execute-assembly, powerpick) creates one |
| `inline-execute` in-proc | Still touches Beacon memory — Sleep Mask Kit reduces detection window while sleeping |
| API resolution strings | `KERNEL32$OpenProcess` literal strings may appear in memory; obfuscate if needed |
| BOF load artefacts | CS maps BOF into RWX memory; EDR hook on `VirtualAlloc`+`VirtualProtect` chains may alert |
| Aggressor script on disk | `.cna` files contain operator tradecraft — protect with file-system ACLs |
| Time-to-execute | Long-running BOFs block Beacon; offload heavy work to a post-ex job or fork&run |

---

## ATT&CK Mapping

| Technique | ID | Relevance |
|---|---|---|
| Command and Scripting Interpreter | T1059 | Aggressor Script drives Beacon tasking |
| Process Injection | T1055 | `binline-execute` injects BOF into Beacon memory; `execute-assembly` into spawnto |
| Reflective Code Loading | T1620 | BOFs loaded reflectively into Beacon process space |
| Native API | T1106 | Direct `KERNEL32$` / `NTDLL$` calls avoid managed API hooks |
| Obfuscated Files or Information | T1027 | Sleep Mask / Artifact Kit reduce static signatures |
| Hijack Execution Flow (DLL) | T1574.001 | Elevate Kit UAC bypasses may leverage DLL planting |
