---
name: cobalt-strike
description: >
  Use this skill whenever a task involves Cobalt Strike, Team Server, Beacon, Aggressor scripting,
  Malleable C2 profiles, red-team C2 infrastructure, adversary emulation with Cobalt Strike, or
  questions about CS listeners, stagers, BOFs, or post-exploitation via CS. This is the umbrella
  overview doc for the cobalt-strike-* skill set (cobalt-strike-beacon, -malleable-c2,
  -bof-aggressor, -lateral-movement, -privesc-persistence, -opsec-evasion, -detection); retrieve
  it first for orientation, then pull sibling skills for depth. All guidance is framed for
  AUTHORIZED red-team engagements only; Cobalt Strike is NOT installed in Hannibal.
---

# Cobalt Strike

## What It Is

Cobalt Strike (vendor: Fortra, formerly HelpSystems) is a commercial threat-emulation and
adversary-simulation platform used by red teams and penetration testers to model advanced
persistent threat (APT) TTPs against target environments. It is not a standalone exploit kit;
it is a post-exploitation and C2 framework designed to operate after initial access is achieved.

**Key facts:**
- Commercial software, per-seat licensed (~$5,900 USD/seat/year as of 2024; verify current pricing with Fortra)
- Widely used by nation-state actors and ransomware groups in the wild — defenders know it well
- Most enterprise EDR/NDR solutions have mature Cobalt Strike detections; evasion requires active profile tuning
- AUTHORIZED USE ONLY: possession/use without a valid license or scope authorization is illegal in most jurisdictions

---

## Architecture

```
[Operator GUI (Java)] ──TCP 50050──> [Team Server (Linux)]
                                           │
                              ┌────────────┼────────────┐
                           [Listener]  [Listener]  [Listener]
                           HTTP/HTTPS   DNS       SMB/TCP
                              │
                           [Beacon] ← → target host
                              │
                        post-ex modules, BOFs, pivots
```

| Component | Role |
|-----------|------|
| **Team Server** | Java server process; runs on operator-controlled Linux VPS/redirector; stores all session data, logs, screenshots |
| **GUI Client** | Java desktop app (Windows/macOS/Linux); operators connect to team server; multiplayer — multiple operators share the same session |
| **Beacon** | The payload/implant; two variants: HTTP/S Beacon (default, most common) and DNS Beacon; "sleeps" between check-ins to reduce noise |
| **Listener** | Server-side handler that Beacon connects to; types: HTTP, HTTPS, DNS, SMB (pivot), TCP (pivot) |
| **Aggressor Script** | Cobalt Strike's built-in scripting language (`.cna` files); automates workflows, adds menu items, hooks events |
| **Malleable C2 Profile** | Text-based profile that reshapes Beacon's network traffic to mimic legitimate protocols/apps; critical for evasion |
| **Arsenal Kit** | Optional paid add-on: source for artifact kit (shellcode wrapper), resource kit (script templates), sleep mask kit |

**Data model:** Team server persists sessions, credentials (credentials store), downloads, keystrokes, and screenshots in a flat-file database. All operators share this view in real time.

---

## Licensing, Legality & OPSEC Posture

| Topic | Detail |
|-------|--------|
| **License** | Per-operator seat; each installation has a unique license watermark baked into generated artifacts |
| **Trial** | 21-day trial available; trial artifacts are watermarked and trivially detected by defenders and threat-intel |
| **Cracked/leaked versions** | Numerous cracked versions (3.x–4.x) circulate; using them is (a) illegal, (b) carries others' watermarks/IOCs, (c) may be backdoored — avoid entirely |
| **Attribution risk** | Fortra's watermark + CS's known network signatures mean defenders can often attribute artifacts to specific license holders; protect your license |
| **Authorized-engagement framing** | Always operate under a signed statement of work (SOW) / rules of engagement (ROE) that explicitly permits C2 framework use; document scope before generating any payload |
| **Infrastructure OPSEC** | Use domain-fronting or redirectors (Apache/Nginx mod_rewrite); never point Beacon directly at your team server IP; rotate infrastructure per-engagement |

---

## Core Concepts

| Concept | Summary | Deeper Skill |
|---------|---------|--------------|
| **Listener** | Server-side handler (HTTP/HTTPS/DNS/SMB/TCP); defines how Beacon calls home | cobalt-strike-beacon |
| **Beacon payload** | Shellcode implant; reflective DLL loader; two delivery sizes: stager (small, fetches full payload) vs stageless (full payload in one artifact) | cobalt-strike-beacon |
| **Stager vs stageless** | Stager: tiny shellcode → downloads Beacon from listener; stageless: self-contained, preferred for modern AMSI/AV bypass | cobalt-strike-beacon |
| **Malleable C2 profile** | Transforms HTTP request/response shape, URI, headers, user-agent, jitter, sleep to mimic known-good traffic (e.g., jQuery, Google Analytics) | cobalt-strike-malleable-c2 |
| **BOFs (Beacon Object Files)** | In-process .o files executed inside Beacon without spawning a new process; preferred for low-noise post-ex (e.g., TrustedSec's BOF collection) | cobalt-strike-bof-aggressor |
| **Fork & Run** | Default CS post-ex model: spawns sacrificial process, injects post-ex capability, captures output; noisy but robust; BOFs avoid this | cobalt-strike-bof-aggressor |
| **Pivoting** | SMB Beacon (named-pipe, peer-to-peer, no internet egress needed); TCP Beacon; SOCKS proxy via `socks` command | cobalt-strike-lateral-movement |
| **Sleep/jitter** | `sleep <seconds> <jitter%>` — e.g., `sleep 3600 25` for low-and-slow; reduces beacon regularity visible to NDR | cobalt-strike-opsec-evasion |

---

## Operator Workflow

End-to-end engagement flow (authorized engagements only):

```
1. INFRASTRUCTURE
   - Provision redirector VPS (separate from team server IP)
   - Register domain aged ≥30 days; configure DNS A records
   - Set mod_rewrite rules to forward CS-shaped URIs to team server, 404 everything else

2. TEAM SERVER
   teamserver <bind-ip> <password> [malleable-c2.profile]
   # profile is MANDATORY for any engagement where evasion matters

3. CLIENT CONNECTION
   - Java GUI → connect to team-server IP:50050 with the shared password
   - All operators see the same beacon table in real time

4. LISTENER
   Cobalt Strike → Listeners → Add
   - Type: HTTPS (preferred); bind to redirector IP/domain
   - Configure SSL cert (Let's Encrypt or self-signed; LE preferred for trust)

5. PAYLOAD GENERATION
   Cobalt Strike → Attacks → Packages
   - Stageless Windows EXE/DLL/shellcode (choose based on delivery method)
   - Sign artifact if possible (stolen/self-signed cert reduces AV noise)

6. DELIVERY (out-of-band / per engagement plan)
   - Phishing, physical, exploit, supply-chain (per authorized scope)

7. BEACON CHECK-IN
   - Beacon appears in GUI; operator assigns label/note
   - Set sleep: `sleep 300 20` (5 min ± 20% jitter) for stealth

8. POST-EXPLOITATION
   - Recon:   `shell whoami /all`, `net view`, `ps`
   - PrivEsc: BOFs or `elevate` module (see cobalt-strike-privesc-persistence)
   - Creds:   `hashdump`, `logonpasswords` (via Mimikatz BOF), `dcsync`
   - Lateral: `jump psexec64 <target> <listener>` / `jump winrm64`

9. PIVOTING
   - `link <smb-beacon-host>` for internal peer-to-peer
   - `socks 1080` for SOCKS4a proxy through Beacon

10. CLEANUP
    - Remove persistence artifacts, scheduled tasks, services
    - Kill beacons: `exit` from beacon console
    - Purge team server logs (per ROE)
    - Document all IOCs left for defender debrief
```

---

## Agent Integration — Hannibal

Cobalt Strike is **reference-only** in Hannibal. The assistant will:

- Advise operators on workflow, profile construction, listener config, and post-ex technique selection
- Explain detection risks and suggest OPSEC mitigations for each technique
- Cross-reference BOF alternatives to fork-and-run for noise reduction
- Never generate a functional payload, shellcode, or full Aggressor script that executes real capabilities
- Flag when a requested technique exceeds engagement scope or ROE

**Sibling skills** (pull for depth):

| Skill | Coverage |
|-------|----------|
| `cobalt-strike-beacon` | Payload types, staging, sleep/jitter, comms model |
| `cobalt-strike-malleable-c2` | Profile anatomy, traffic shaping, common presets |
| `cobalt-strike-bof-aggressor` | BOF development, Aggressor scripting, in-process execution |
| `cobalt-strike-lateral-movement` | jump/remote-exec, pass-the-hash, token manipulation |
| `cobalt-strike-privesc-persistence` | Elevate module, scheduled tasks, service installs, registry |
| `cobalt-strike-opsec-evasion` | Sleep mask, AMSI bypass, process injection, artifact signing |
| `cobalt-strike-detection` | Network IOCs, process artifacts, Sigma/Yara, logging |

---

## Cobalt Strike vs Other C2 Frameworks

| Framework | License | Language | Strengths | When to Choose |
|-----------|---------|----------|-----------|----------------|
| **Cobalt Strike** | Commercial ($5.9k/seat) | Java server / C Beacon | Mature ecosystem, Malleable C2, huge BOF library, multiplayer | Enterprise red teams, APT emulation, long-haul ops |
| **Sliver** | Open-source (BishopFox) | Go | Modern, implants in Go/C, mTLS/WireGuard/DNS, active dev | Budget-constrained teams; good evasion baseline without CS cost |
| **Havoc** | Open-source | C/C++ | Demon agent (position-independent), sleep encryption, BOF support | CS alternative with similar capability model; newer, fewer signatures |
| **Mythic** | Open-source | Python framework + agent plugins | Modular agent ecosystem, web UI, many agent types (Apollo, Medusa, etc.) | Research, custom-agent dev, multi-OS campaigns |
| **Empire / Starkiller** | Open-source | Python/PowerShell | PowerShell/Python agents, large module library | Older engagements; heavily signatured; use where PS is the delivery path |

**Rule of thumb:** CS for mature enterprise ops where multiplayer + BOF ecosystem matters; Sliver/Havoc as open-source analogues with lower detection baseline on newer infra; Mythic for highly customized/research ops.

---

## ATT&CK Mapping

**Software:** S0154 — Cobalt Strike (MITRE ATT&CK)

| ID | Technique | CS Mechanism |
|----|-----------|-------------|
| T1071.001 | Application Layer Protocol: Web Protocols | HTTP/HTTPS Beacon C2 |
| T1071.004 | Application Layer Protocol: DNS | DNS Beacon C2 |
| T1572 | Protocol Tunneling | SOCKS proxy, DNS tunneling |
| T1055 | Process Injection | Spawn & inject, shinject, dllspawn |
| T1055.001 | Dynamic-link Library Injection | dllinject post-ex module |
| T1055.012 | Process Hollowing | spawn + hollow via artifact kit |
| T1021.002 | SMB/Windows Admin Shares (lateral) | jump psexec / psexec64 |
| T1021.006 | Windows Remote Management | jump winrm / winrm64 |
| T1134 | Access Token Manipulation | steal_token, make_token, rev2self |
| T1134.001 | Token Impersonation/Theft | steal_token <pid> |
| T1547.001 | Registry Run Keys / Startup Folder | persistence via Aggressor |
| T1053.005 | Scheduled Task/Job | schtasks persistence module |
| T1003.001 | LSASS Memory (credential dumping) | logonpasswords (Mimikatz BOF) |
| T1003.006 | DCSync | dcsync <domain> <user> |
| T1090.001 | Internal Proxy | SOCKS4a via Beacon |
| T1090.004 | Domain Fronting | Malleable C2 + CDN host headers |
| T1027 | Obfuscated Files or Information | Sleep mask, artifact kit obfuscation |
| T1562.001 | Disable/Modify Security Tools | AMSI patching, ETW bypass (BOF) |
