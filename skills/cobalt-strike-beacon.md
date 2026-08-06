---
name: cobalt-strike-beacon
description: Use this skill whenever a task involves Cobalt Strike Beacon implants, listener configuration (HTTP/HTTPS/DNS/SMB named-pipe/TCP/External C2/pivot listeners), staged vs stageless payload generation, beacon sleep and jitter tuning, check-in cadence and asynchronous tasking, fork-and-run vs in-process execution, spawn/inject/shinject process migration, execute-assembly for .NET in-memory execution, inline-execute for BOF (Beacon Object File) loading, PowerShell and powerpick reflective execution, scripted web delivery, signed artifact generation, token manipulation (steal_token/make_token), lateral movement over SMB or TCP peer beacons, SOCKS proxying and reverse port forwarding via rportfwd, or any authorized red-team C2 infrastructure planning with Cobalt Strike. Also covers OPSEC considerations for listener profiles, default-indicator avoidance, and ATT&CK technique mapping for Cobalt Strike-based tradecraft.
---

# Cobalt Strike — Beacon, Listeners & Payloads

> **Authorization scope**: Cobalt Strike is commercial, licensed software (Fortra). It is NOT installed in Hannibal. All content below is reference knowledge for authorized engagements. Never generate live payloads or C2 configurations outside a signed statement of work.

---

## What Beacon Is

Beacon is Cobalt Strike's primary implant — a reflectively-loaded DLL that runs inside a host process. Key characteristics:

- **Asynchronous by default**: Beacon sleeps between check-ins (configurable `sleep` + `jitter`), polling the C2 team server at intervals rather than holding a persistent socket. This low-and-slow pattern evades network anomaly detection that looks for persistent connections.
- **Interactive mode**: `sleep 0` disables the sleep, turning Beacon into a near-real-time shell. This dramatically increases noise on the wire and should be used briefly.
- **Job model**: Commands are queued as tasks and retrieved by Beacon at the next check-in. Operators see output only after that check-in completes.
- **fork&run vs in-process**: By default many post-ex commands (`execute-assembly`, `screenshot`, etc.) spawn a sacrificial process (fork&run), inject the capability, collect output, and kill the child. This isolates crashes but creates process-creation telemetry. `spawnto` controls which binary is used as the sacrificial host. In-process alternatives (`inline-execute`, `powerpick`) exist but risk crashing the Beacon if the capability misbehaves.
- **Reflective loading**: Beacon's DLL is loaded without touching disk (reflective DLL injection), leaving no on-disk artifact for the implant itself.

---

## Listeners

| Listener Type | Transport | Typical Use | OPSEC Note |
|---|---|---|---|
| **HTTP** | HTTP GET/POST over port 80 (or custom) | Initial access, low-friction egress | Plain-text; inspectable; use a Malleable C2 profile to blend with legitimate traffic |
| **HTTPS** | TLS over port 443 (or custom) | Preferred for ops where SSL inspection is absent | Certificate matters — self-signed is an IOC; use a valid cert via Let's Encrypt or purchased |
| **DNS** | A/AAAA/TXT/MX record lookups; very slow | Egress through strict firewalls that permit DNS | High latency; large payloads impractical; excellent for low-bandwidth check-ins through firewall egress |
| **SMB (named-pipe peer)** | Named pipe over SMB (`\\.\pipe\<name>`) | Lateral movement; pivot chaining between Beacons | Pipe name is a strong IOC if left at default (`msagent_*`); change in listener config |
| **TCP** | Raw TCP socket (bind or connect-back) | Internal pivot chains; air-gap-adjacent hops | Less common for egress; useful for chained Beacon-to-Beacon routing |
| **External C2** | Custom channel via Aggressor/third-party | Slack, DNS-over-HTTPS, cloud storage, custom protocol | Maximum flexibility; requires custom channel implementation |
| **Foreign / MSF** | Meterpreter-compatible; hands session to MSF | Interop with existing Metasploit infrastructure | Useful for tooling gaps; session quality lower than native Beacon |
| **Pivot Listener** | Spawned on a compromised host; listens locally | Move laterally to hosts that cannot reach team server directly | Host-side listener; requires existing Beacon session to create |

---

## Staged vs Stageless

**Staged** payloads are small first-stage loaders (stagers) that reach back to the team server and download the full Beacon DLL at runtime.

- The team server must have `host_stage = true` in the Malleable profile to serve the stage.
- Smaller initial payload (~300 bytes for a pure shellcode stager) — easier to deliver in constrained contexts.
- The staging request is a network IOC: a GET to `/` with a specific URI pattern is detectable and well-signatured by network defenders.

**Stageless** payloads embed the full Beacon DLL inside the dropper.

- No staging network request; no requirement for the team server to be reachable at delivery time.
- Larger payload size (hundreds of KB) — harder to embed in constrained vectors.
- **Preferred for OPSEC**: avoids the staging callback and removes one detectable network event. Set `host_stage = false` in the Malleable profile when using stageless exclusively.

---

## Payload Generation

Generated from **Cobalt Strike → Payloads** menu or via Aggressor Script `artifact_*` hooks.

| Format | Where Used | Notes |
|---|---|---|
| **HTML Application (.hta)** | Phishing; browser-delivered via link | Executed by `mshta.exe`; heavily monitored |
| **MS Office Macro (VBA)** | Phishing document; macro-enabled Office | AMSI + Protected View mitigations; consider VBA stomping |
| **Scripted Web Delivery** | One-liner drop via existing shell access | Generates PowerShell/Python/bitsadmin one-liner that fetches+executes Beacon in memory |
| **Windows EXE — Stager** | Physical/USB drops; post-exploit droppers | Small; requires team server reachable for stage download |
| **Windows EXE — Stageless** | Preferred dropper for most engagements | Self-contained; no staging callback |
| **Windows DLL (stager/stageless)** | `rundll32`, DLL sideloading, reflective injection | Useful for sideload chains; specify export name |
| **PowerShell (stager)** | Post-exploit; living-off-the-land delivery | `IEX (New-Object Net.WebClient).DownloadString(...)` pattern; AMSI-targeted |
| **Raw shellcode / .bin** | Manual injection; custom loaders; BOF chains | Most flexible; operators handle execution themselves |
| **Signed Artifacts** | Bypass signature-based AV at perimeter | Requires valid code-signing cert; reduces AV hits |

---

## Beacon Command Reference

### Session Management

| Command | Effect |
|---|---|
| `sleep <sec> [jitter%]` | Set check-in interval and random jitter percentage |
| `checkin` | Force immediate check-in (ignores current sleep) |
| `exit` | Terminate the Beacon session cleanly |
| `mode dns` / `mode dns-txt` | Switch DNS Beacon sub-mode |

### Filesystem

| Command | Effect |
|---|---|
| `ls [path]` | List directory |
| `cd <path>` | Change working directory |
| `pwd` | Print current directory |
| `download <file>` | Pull file to team server |
| `upload <local> <remote>` | Push file to target |
| `rm <path>` | Delete file |
| `mkdir <path>` | Create directory |

### Execution

| Command | Effect |
|---|---|
| `shell <cmd>` | Run via `cmd.exe /c`; creates child process |
| `run <binary> [args]` | Run binary directly; no `cmd.exe` wrapper |
| `execute <binary> [args]` | Run without output capture |
| `powershell <cmd>` | Run via `powershell.exe`; fork&run |
| `powerpick <cmd>` | Run PowerShell in-process (unmanaged runspace); avoids `powershell.exe` |
| `execute-assembly <assembly.exe> [args]` | Load .NET assembly in-memory in sacrificial process |
| `inline-execute <bof.o> [args]` | Execute a Beacon Object File in-process |
| `dllload <path>` | Load a DLL into the Beacon process |

### Process

| Command | Effect |
|---|---|
| `ps` | List running processes |
| `inject <pid> <arch> <listener>` | Inject a new Beacon into an existing process |
| `shinject <pid> <arch> <shellcode.bin>` | Inject raw shellcode into a process |
| `spawn <arch> <listener>` | Spawn a new Beacon via spawnto binary |
| `spawnto <arch> <binary>` | Set the sacrificial binary for fork&run operations |
| `dllinject <pid> <dll>` | Reflectively inject a DLL into a process |
| `blockdlls` | Block non-Microsoft DLL loads in child processes (bypass EDR hooking) |

### Tokens

| Command | Effect |
|---|---|
| `getuid` | Display current user and integrity level |
| `getsystem` | Attempt named-pipe impersonation for SYSTEM token |
| `steal_token <pid>` | Impersonate the access token of a running process |
| `make_token <domain\user> <password>` | Create a logon token with provided credentials (network-only) |
| `rev2self` | Revert to original token |

### Collection

| Command | Effect |
|---|---|
| `screenshot` | Capture desktop screenshot (fork&run) |
| `keylogger` / `keylogger stop` | Start/stop in-process keylogger job |
| `screenwatch [interval]` | Continuous screenshot capture |
| `clipboard` | Retrieve clipboard contents |
| `net *` | Suite of Windows net commands (domain enum, share enum, etc.) |
| `portscan <hosts> <ports> <method>` | Internal network port scanner |

### Pivoting (pointer — see pivot-and-tunnel skill for depth)

| Command | Effect |
|---|---|
| `socks <port>` | Start a SOCKS4a proxy through the Beacon |
| `rportfwd <bind_port> <fwd_host> <fwd_port>` | Reverse port forward via Beacon |
| `link <host> [pipe]` | Connect to an SMB Beacon peer |
| `connect <host> <port>` | Connect to a TCP Beacon peer |

---

## Interactive Mode & Tasking Model

- **sleep 0**: Disables the sleep interval entirely. Beacon polls the C2 server continuously, giving near-real-time output. Use sparingly — high connection frequency is easily detected.
- **Task queue**: All operator commands are staged as tasks server-side. Beacon retrieves and executes them at the next check-in, then posts results. Operators wait for the next callback before seeing output.
- **Jobs**: Long-running operations (keyloggers, screenwatch, port scans) run as background jobs within Beacon. `jobs` lists them; `jobkill <id>` terminates one.
- **Multi-operator**: Multiple team-server operators share sessions; task ordering follows the queue.

---

## OPSEC Notes

- **Default indicators are signatured**: Default named-pipe names (`msagent_*`, `MSSE-*`), staging URIs, and certificate subjects are IOCs in threat-intel feeds. Always use a custom Malleable C2 profile and rename pipes.
- **fork&run noise**: Every fork&run operation (execute-assembly, screenshot, etc.) spawns a new process. EDR process-creation telemetry catches this. Prefer `inline-execute` (BOF) or `powerpick` for frequent operations; accept the in-process crash risk.
- **Staging callback**: If using staged payloads, the staging GET is detectable. Prefer stageless and disable `host_stage`.
- **Listener ports**: Running on non-standard ports is more suspicious than port 443. Use 443 with a valid TLS cert and a Malleable profile mimicking a known CDN or SaaS service.
- **Process lineage**: `spawnto` controls which binary hosts fork&run jobs. Avoid `rundll32.exe` or `regsvr32.exe` — both are heavily monitored. Choose a process consistent with the target environment (e.g., a real browser helper process on a workstation).
- **Cross-reference**: See `cobalt-strike-detection` skill for blue-team IOC list — useful for confirming your profile avoids known signatures before going live.

---

## ATT&CK Mapping

- **T1071.001** — Application Layer Protocol: Web Protocols (HTTP/HTTPS Beacon)
- **T1071.004** — Application Layer Protocol: DNS (DNS Beacon)
- **T1572** — Protocol Tunneling (SMB/TCP peer Beacons, SOCKS)
- **T1055** — Process Injection (inject, shinject, dllinject)
- **T1059.001** — Command and Scripting Interpreter: PowerShell (powershell, powerpick)
- **T1059.003** — Command and Scripting Interpreter: Windows Command Shell (shell)
- **T1620** — Reflective Code Loading (execute-assembly, inline-execute, Beacon DLL)
- **T1134** — Access Token Manipulation (steal_token, make_token, getsystem)
- **T1090.001** — Proxy: Internal Proxy (socks, rportfwd, pivot listeners)
- **T1105** — Ingress Tool Transfer (upload/download, scripted web delivery)
- **T1547 / T1053** — Persistence (not Beacon-native; achieved via separate mechanisms)
