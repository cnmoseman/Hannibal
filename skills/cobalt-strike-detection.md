---
name: cobalt-strike-detection
description: >
  Use this skill whenever a task involves detecting Cobalt Strike or Beacon activity, identifying Beacon IOCs
  such as named pipe msagent_ or postex_ patterns, hunting default self-signed TLS certificates (serial/issuer),
  fingerprinting team servers via JARM or JA3 signatures, extracting beacon config with 1768.py or
  CobaltStrikeParser/parse_beacon_config.py, performing beaconing analysis with RITA or Zeek, writing or
  applying Sigma/YARA Cobalt Strike rules, conducting threat hunting or blue-team investigations,
  reviewing IR artifacts for Cobalt Strike presence, or advising red teams on what defensive controls
  and telemetry sources will catch their simulated operations.
---

# Cobalt Strike — Detection & Blue-Team

## Default IOCs

### Default Named Pipes

| Pipe Pattern | Purpose |
|---|---|
| `\\.\pipe\msagent_<hex>` | Default post-ex pipe (SMB Beacon, Artifact Kit) |
| `\\.\pipe\postex_<hex>` | Post-exploitation jobs (execute-assembly, BOF output) |
| `\\.\pipe\status_<hex>` | Internal Beacon status |
| `\\.\pipe\MSSE-<hex>-server` | Default injected shellcode pipe |
| `\\.\pipe\mojo.<PID>.<hex>` | Chrome sandbox broker (used by default fork&run) |

Sysmon EID 17/18 captures named-pipe creation/connection. Alert on any process creating the above
patterns that is not a legitimate Microsoft component.

### Default TLS Certificate

Out-of-the-box team servers ship with an identical self-signed certificate:

| Field | Value |
|---|---|
| Subject CN | `Major Cobalt Strike` / `*.stage.123456789.profile` (profile-dependent) |
| Issuer O | `cobaltstrike` |
| Serial | `146473198` (decimal) / `0x8bc34b26` |
| Validity | 2012-01-01 – 2022-01-01 (legacy default) |

Search Shodan/Censys: `ssl.cert.serial:146473198` or `ssl.cert.issuer.organization:"cobaltstrike"`.

### Default Malleable Profile Artifacts

Unmodified profiles leave recognizable HTTP indicators:

| Artifact | Default Value |
|---|---|
| Stager URI | `/aaa`, `/ab`, `/push`, `/j.ad` (checksum8 = 92) |
| Default User-Agent | `Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)` |
| Host header | IP address only (no hostname in unmodified profile) |
| HTTP verb | GET (download) / POST (upload) |
| `spawnto` (x64) | `%windir%\sysnative\rundll32.exe` (no args) |
| `spawnto` (x86) | `%windir%\syswow64\rundll32.exe` (no args) |

A `rundll32.exe` or `regsvr32.exe` spawned with no command-line arguments that has network
connections is a high-fidelity IOC.

### Default Ports

| Port | Use |
|---|---|
| 50050 / TCP | Team server GUI (operator connects here) |
| 80 / 443 | HTTP/HTTPS Beacon default listeners |
| 8080 / 8443 | Common alternative listener ports |

---

## JARM / JA3 / TLS Fingerprinting

### JARM

JARM probes a TLS server with 10 crafted hellos and hashes the server's response order/ciphers.
The Cobalt Strike team server has a stable JARM fingerprint regardless of certificate:

```
07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1
```

Variants exist for different Java versions hosting the team server. Collect JARMs on all
internet-facing servers during threat hunting. Shodan exposes `ssl.jarm:<hash>`.

### JA3S

The Java-based team server's TLS stack produces a characteristic JA3S fingerprint for the
server-hello. Known JA3S: `ae4edc6faf64d08308082ad26be60767`.
Zeek and Suricata can log JA3/JA3S per connection.

### Certificate Hunting

- Shodan dork: `http.title:"Cobalt Strike Team Server" OR ssl.cert.issuer.cn:"Major Cobalt Strike"`
- Censys: `parsed.subject_dn:"cobaltstrike"` (historic SSL scan data)
- [FOFA](https://fofa.info): `cert="cobaltstrike"`

---

## Beacon Config Extraction

Tools to extract and parse the embedded XOR-encoded config from a captured/dumped Beacon:

| Tool | Language | Source | Notes |
|---|---|---|---|
| `1768.py` (Didier Stevens) | Python | https://github.com/DidierStevens/DidierStevensSuite | Gold standard; handles PE/shellcode/memory dumps; outputs all config fields |
| `CobaltStrikeParser` (Sentinel/SalesforceLabs) | Python | https://github.com/strozfriedberg/cobaltstrike-config-extractor | Parses watermark, sleep, jitter, C2, user-agent |
| `parse_beacon_config.py` (nccgroup) | Python | https://github.com/nccgroup/cs2modrewrite | Recovers config + generates mod-rewrite rules |
| `BeaconHunter` | Go | https://github.com/3lp4tr0n/BeaconHunter | Live process memory scan |
| Volatility `cobaltstrikeconfig` | Python | volatility3 plugin | Full memory image extraction |

**Key fields to record from extracted config:**
- `BeaconType` (HTTP/S/SMB/TCP)
- `C2Server` / `HttpGet_Server` — pivot to infra hunt
- `Watermark` — operator-specific ID; pivots to other engagements / attribution
- `SleepTime` + `Jitter` — used for beaconing analysis
- `SpawnTo` — injection binary used in fork&run
- `DNS_Idle` / `DNS_Sleep` — DNS Beacon dead-channel indicators

---

## Network Detection

### Beaconing Analysis

Cobalt Strike Beacons sleep on a configurable interval (`sleeptime` ms) with a random `jitter`
percentage. Default: 60 s sleep, 0% jitter — perfectly regular. Even with jitter, beaconing
produces a recognizable low-volume, high-regularity signal.

**Detection method:**
1. Collect netflow/conn logs (Zeek `conn.log`, firewall).
2. Compute inter-beacon intervals per (src, dst, dst_port) tuple.
3. Flag sessions where the coefficient of variation (σ/μ) is < 0.3 over ≥ 10 connections.
4. **RITA** (https://github.com/activecm/rita) automates this scoring (`rita analyze`, `rita show-beacons`).

### DNS Beacons

- High-frequency A/TXT queries to a single domain (or small set).
- Subdomains encode data: `<hex_data>.<c2domain>`.
- `dns_idle` field in config is the "no work" response IP — hunt for hosts making DNS queries
  that resolve to the idle IP.

### Domain Fronting / Redirectors

- CDN host-header mismatch: `Host:` header differs from TLS SNI or TCP destination.
- Unusual CDN origins for internal-looking User-Agents.
- Connection to CDN edge IP while Referer/URI pattern matches Malleable profile.

### HTTP Indicators

- Checksum8 URI validation: Cobalt Strike stageless Beacons request URIs where the URL bytes
  sum to 92 (mod 256). Automate detection in proxy logs with a simple script.
- Large HTTP GET responses (~200 KB) with no referrer and IE9-era User-Agent.
- Short-lived POST every N seconds containing small encrypted blobs.

---

## Host Detection

### Memory Artifacts

| Artifact | Description |
|---|---|
| Reflective loader | PE in non-image-backed memory (MZ header in RWX region) |
| Unbacked executable memory | `VirtualAlloc`'d RWX shellcode — no file on disk |
| `GetProcAddress` trampolines | Beacon walks PEB to resolve APIs — unusual IAT patterns |

Hunt with Volatility `malfind` (flags injected MZ/RWX regions) or `ptenum` (unbacked executable PTEs).

### Suspicious Process Behavior (Sysmon)

| Sysmon EID | Event | Hunt Logic |
|---|---|---|
| 1 (Process Create) | Process creation | `rundll32.exe` / `regsvr32.exe` with empty CommandLine; Office apps spawning `cmd.exe` |
| 7 (Image Load) | DLL load | Known-bad reflective DLL hashes; `clrjit.dll` loaded by non-.NET host (execute-assembly) |
| 8 (CreateRemoteThread) | Cross-process injection | Source: non-privileged process; destination: `svchost`, `explorer`, `lsass` |
| 10 (Process Access) | Handle open | `lsass.exe` accessed by non-system, non-AV process (credential dump) |
| 11 (File Create) | Artifact dropped | Temp-path executables matching default artifact names |
| 17 (Pipe Created) | Named pipe | Patterns: `msagent_`, `postex_`, `MSSE-`, `status_` |
| 18 (Pipe Connected) | Pipe connect | Injected process connecting to SMB Beacon pipe |

### Parent-Child Chains

High-fidelity chains:
- `winword.exe` → `cmd.exe` → `powershell.exe -nop -enc ...`
- `excel.exe` → `rundll32.exe` (no args)
- `mshta.exe` → `regsvr32.exe`
- Any Office process → `wscript.exe` / `cscript.exe`

---

## Hunting & Rules

### YARA — In-Memory Beacon

```yara
rule CobaltStrike_Beacon_ReflectiveLoader {
  meta:
    author = "Florian Roth"
    reference = "https://github.com/Neo23x0/signature-base"
  strings:
    $mz = { 4D 5A }
    $s1 = "ReflectiveLoader" ascii
    $s2 = "%s as %s\\%s" ascii
    $s3 = "beacon.dll" ascii nocase
  condition:
    $mz at 0 and 1 of ($s1, $s2, $s3)
}
```

**Notable public YARA families:**
- Florian Roth `signature-base`: `HKTL_CobaltStrike_*` rules (config, loader, artifact kit)
- Elastic Security `detection-rules`: `Windows.Trojan.CobaltStrike` (config extraction patterns)
- `capa` from FLARE: identifies Beacon capabilities during static triage

### Sigma Rule Families

| Rule Name | Detects |
|---|---|
| `proc_creation_win_renamed_rundll32` | Renamed `rundll32` without args |
| `pipe_created_cobalt_strike_named_pipe` | Default named-pipe patterns (EID 17/18) |
| `proc_access_win_lsass_memdump` | LSASS memory access patterns (EID 10) |
| `net_connection_win_cobalt_strike_stageless_uri` | Checksum-8 URI in proxy logs |
| `create_remote_thread_win_cobalt_strike` | CreateRemoteThread into common hosts (EID 8) |

Source: https://github.com/SigmaHQ/sigma (search `cobalt` in `rules/windows/`)

### Elastic / Splunk Hunt Examples

```
# Elastic: unbacked RWX memory
process where event.type == "start" and
  process.name : ("rundll32.exe","regsvr32.exe") and
  process.command_line : "" and not process.parent.name : ("msiexec.exe")

# Splunk: beaconing via netflow
index=netflow | stats count, avg(duration), stdev(duration) by src_ip, dest_ip, dest_port
| where count > 20 AND stdev(duration)/avg(duration) < 0.3
```

---

## Mitigations

| Control | Mechanism |
|---|---|
| AMSI | Scans in-memory .NET / PowerShell payloads — blocks `execute-assembly` and PS stagers unless bypassed |
| Credential Guard | Isolates LSASS in VTL1 — defeats in-memory credential dump (EID 10 triggers on any attempt) |
| Attack Surface Reduction (ASR) rules | Block Office macro child processes, `rundll32` from Office, LSASS read |
| EDR memory scanning | Scan for reflective loader / unbacked RWX pages at process-injection time |
| Outbound TLS inspection | Break-and-inspect decrypts C2; compare JARM/JA3 of destinations |
| Egress filtering | Block direct internet from workstations; force proxy; alert on non-browser TLS from `rundll32` |
| Block known C2 infra | Threat-intel feeds (Recorded Future, C2IntelFeeds GitHub) → firewall / DNS sinkhole |
| Disable DCOM / WMI lateral paths | Reduces `beacon jump` lateral options |

---

## ATT&CK Data Sources / Detections

| Technique | Name | Data Source |
|---|---|---|
| T1071.001 | Application Layer Protocol: Web Protocols | Network traffic (proxy logs, Zeek http.log); JARM/JA3 on TLS sessions |
| T1055 | Process Injection | Sysmon EID 8 (CreateRemoteThread), EID 10 (process access), memory forensics (malfind) |
| T1573.001 | Encrypted Channel: Symmetric Cryptography | Network traffic analysis; TLS cert fingerprinting; Malleable profile metadata |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Named-pipe creation (Sysmon EID 17/18); SMB session logs; network connection EID 3 |
| T1003.001 | OS Credential Dumping: LSASS Memory | Sysmon EID 10 (lsass handle); Windows Security EID 4656/4663; EDR memory scan alerts |

**Additional references:**
- CrowdStrike: *Anatomy of an Attack: Detecting CobaltStrike* (blog)
- Red Canary: *Detecting Cobalt Strike* (blog, 2021)
- SANS FOR508: Memory forensics module covers Beacon extraction end-to-end
