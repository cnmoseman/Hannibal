---
name: enum4linux
description: Use this skill whenever a task involves SMB / Windows / Samba enumeration, listing network shares, enumerating users and groups, pulling the password policy, discovering the domain/workgroup name and SID, RID cycling to harvest accounts, OS detection over SMB, checking null-session access, or any use of enum4linux (or enum4linux-ng). Trigger on phrases like "enumerate SMB", "list the shares", "get the users off this Windows box", "what's the password policy", "RID cycle this host", "null session enumeration", "enumerate the domain controller", "is port 445 open and what's on it", or any mention of enum4linux directly — even if the user doesn't name enum4linux explicitly but the task is Windows/SMB host enumeration over ports 139/445.

---

# Enum4linux

## What It Is

enum4linux is a Perl wrapper around the Samba client tools (`smbclient`, `rpcclient`, `nmblookup`, `net`) that automates enumeration of Windows and Samba hosts over SMB/MSRPC: shares, users, groups, password policy, the workgroup/domain, the machine SID, and more. It is the go-to first pass against any host with 139/445 open.

**Check installed:** `enum4linux -h` (the original prints usage; there's no clean `--version`). Confirm helpers: `which smbclient rpcclient nmblookup`.
**No root required.** It makes ordinary SMB/RPC connections as an unprivileged user. By default it tries a **null session** (anonymous); supply `-u`/`-p` for authenticated enumeration.

---

## How It Works

1. **NetBIOS / workgroup** — `nmblookup`/`net` to learn the workgroup/domain and NetBIOS names.
2. **Null/credentialed session** — opens an SMB session (anonymous by default, or with `-u`/`-p`).
3. **Share enumeration** — `smbclient -L` to list shares, then probes access to each.
4. **User & group enumeration** — `rpcclient` calls (`enumdomusers`, `enumdomgroups`, `querydispinfo`) to pull accounts and groups.
5. **RID cycling** (`-r`) — walks RIDs against the SID to recover usernames even when direct enumeration is blocked.
6. **Password policy** — pulls lockout threshold, min length, and aging where exposed.
7. **OS / SID info** — machine SID, OS version banner via SMB.

**Default behavior:** with no enumeration flags you get a basic run; `-a` performs the "all simple enumeration" pass (users, shares, groups+members, password policy, RID cycling, OS info, printer info) against the target using a null session.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `enum4linux [options] <target>` (target is an IP or hostname, single host).
- **Privileges:** none required locally; results depend on what the *target* allows for null/authenticated sessions.
- **Timeouts:** a focused `-U`/`-S` run ~5–30s; a full `-a` with RID cycling can run **several minutes** (RID cycling iterates many IDs). Bound it on slow/filtered hosts and prefer targeted flags over `-a` when you only need one thing.
- **Exit codes:** the original enum4linux is a Perl script that generally exits `0` regardless — **do not rely on exit code** to judge success; parse the output sections instead.
- **Nothing-found vs failure:** "Allowing user enumeration… disabled" / empty user/share lists usually means null sessions are restricted (hardened host), not a tool crash. A real failure is "Connection refused"/"NT_STATUS_HOST_UNREACHABLE" (445 closed/host down) — confirm the port with nmap first.
- **Verify the port first:** if SMB (139/445) isn't open, enum4linux has nothing to do. `nmap -p139,445 <target>` before running.
- **Cleanup:** none — read-only enumeration, no target-side state, no local artifacts.
- **Chain output to:** discovered usernames → hydra/medusa/crackmapexec (password spray), accessible shares → smbclient/smbmap (loot files), domain/SID info → impacket / bloodhound for AD work, password policy → informs spray lockout safety.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Everything in one pass | `enum4linux -a <target>` |
| Users only | `enum4linux -U <target>` |
| Shares only | `enum4linux -S <target>` |
| Groups + members | `enum4linux -G <target>` |
| Password / lockout policy | `enum4linux -P <target>` |
| Recover users via RID cycling | `enum4linux -r <target>` |
| Authenticated enumeration | `enum4linux -u <user> -p <pass> -a <target>` |
| Look up a known username/SID | `enum4linux -k <user> <target>` |
| Resolve a list of RIDs to names | `enum4linux -R <start>-<end> <target>` |
| Use a specific workgroup | add `-w <workgroup>` |
| Hardened host blocks null session | add credentials with `-u`/`-p` |
| Modern/robust run, JSON output | use `enum4linux-ng -A -oJ out <target>` |

---

## Options Reference

| Flag | Description |
|------|-------------|
| `-a` | All simple enumeration (`-U -S -G -P -r -o -n -i`) — null session |
| `-U` | Get user list |
| `-S` | Get share list and test access |
| `-G` | Get group and member list |
| `-P` | Get password policy information |
| `-o` | Get OS information |
| `-n` | Do an `nmblookup` (NetBIOS over TCP/IP) |
| `-i` | Get printer information |
| `-r` | Enumerate users via RID cycling |
| `-R <range>` | RID range to use with cycling (e.g. `500-550`) |
| `-K <n>` | Keep cycling RIDs until n consecutive failures |
| `-u <user>` | Username for authenticated session (default: null/empty) |
| `-p <pass>` | Password for authenticated session |
| `-w <workgroup>` | Specify the workgroup/domain manually |
| `-k <users>` | Comma-separated known usernames to look up SIDs for |
| `-d` | Be detailed / verbose |
| `-l` | LDAP-style detailed enumeration via rpcclient (where available) |
| `-s <file>` | Brute-force share names from a file |

> Flag set is from the original enum4linux. Confirm with `enum4linux -h`; **enum4linux-ng** uses different flags (`-A`, `-U`, `-S`, `-oJ`/`-oA` for JSON/all output).

---

## enum4linux vs enum4linux-ng

| | enum4linux (original) | enum4linux-ng (rewrite) |
|--|----------------------|--------------------------|
| Language | Perl wrapper | Python rewrite |
| Output | Text only | Text **+ JSON/YAML** (`-oJ`/`-oA`) — parser-friendly |
| Maintenance | Legacy | Actively maintained |
| Error handling | Noisy/fragile | Cleaner, structured |
| Full-auto flag | `-a` | `-A` |

Prefer **enum4linux-ng** when you need machine-readable output for the agent to parse.

---

## Output Sections to Parse

The original prints labeled banners; look for these:

| Section header | Contains |
|----------------|----------|
| `Enumerating Workgroup/Domain` | Workgroup / domain name |
| `Getting domain SID` | Machine/domain SID (needed for RID cycling) |
| `Users on <host>` / `Getting userlist` | Accounts, formatted `user:[NAME] rid:[0x...]` |
| `Share Enumeration` | Share names, types, and access result |
| `Password Policy Information` | Min length, lockout threshold, aging |
| `Groups on <host>` | Local/domain/built-in groups and members |
| `OS information` | OS version/banner over SMB |

Usernames appear as `user:[jsmith] rid:[0x451]` — extract the bracketed name.

---

## Common Commands

```bash
# Confirm SMB is actually open first
nmap -p139,445 192.168.1.10

# Full enumeration, null session (the default first move)
enum4linux -a 192.168.1.10

# Targeted: just users / just shares / just policy
enum4linux -U 192.168.1.10
enum4linux -S 192.168.1.10
enum4linux -P 192.168.1.10

# RID cycling to recover users when direct enum is blocked
enum4linux -r 192.168.1.10
enum4linux -R 500-1100 192.168.1.10

# Authenticated full enumeration
enum4linux -u administrator -p 'Password123' -a 192.168.1.10

# Specify the workgroup/domain explicitly
enum4linux -w CORP -a 192.168.1.10

# Modern rewrite with JSON output for parsing
enum4linux-ng -A -oJ host_enum 192.168.1.10   # writes host_enum.json

# Chain: feed discovered users into a spray
enum4linux -U 192.168.1.10 | grep -oP 'user:\[\K[^\]]+' > users.txt
crackmapexec smb 192.168.1.10 -u users.txt -p 'Spring2026!'
```

---

## Caveats

- **Authorization required.** SMB enumeration is active reconnaissance against a host — only run against systems you're authorized to test.
- **Needs the Samba client tools.** `smbclient`, `rpcclient`, and `nmblookup` must be installed or enum4linux can't do its work.
- **Null sessions are often disabled** on modern/hardened Windows — empty results commonly mean the host is locked down, not that the tool failed. Try authenticated enumeration with valid creds.
- **Don't trust the exit code** of the original Perl tool — judge success by the printed sections.
- **RID cycling is slow and noisy** — it iterates many IDs and is easily logged; scope the range (`-R`) on time-sensitive runs.
- **SMB must be reachable.** If 139/445 are filtered/closed, confirm with nmap before blaming enum4linux.
- **Prefer enum4linux-ng** for reliability and JSON output; the original is legacy and fragile against newer SMB/Samba.
