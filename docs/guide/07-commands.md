# Commands

> [Documentation](README.md) / Commands

**What it is.** The Commands tab runs a specific shell command against the active engagement and streams its output live. Every command passes through the scope gate server-side before it executes, elevation is handled through a password modal, and the full result is written to the audit trail. This is the direct, no-AI path: you type the command, Hannibal enforces the rules.

## Issuing a command

1. Select an engagement (the tab is inert without one).
2. Type a command in the box. The placeholder suggests one for your first in-scope target, e.g. `nmap -sV cannae.example.com`.
3. Click **Run**. Output streams into the panel below, prefixed with the `$ command` you ran.
4. Use **Halt** to stop a running command; it kills the process and marks the entry `[HALTED]`.

Output history is kept **per engagement**: switch away and back and your previous runs are still there.

## The scope gate in action

Before anything runs, the backend extracts every IP, host, and CIDR from your command and checks each against the engagement's authorized scope. The frontend also warns you early: as you type, any out-of-scope target is flagged inline:

> Out of scope: 203.0.113.9 — not in this engagement's scope.

That inline warning is advisory. The **authoritative** check is server-side: if a target is out of scope, the command never executes and the entry is marked blocked with the gate's reason. There is no per-command `--force`.

> [!IMPORTANT]
> The scope gate is the core safety control. It parses targets out of the command text and rejects the run if any fall outside your CIDRs, IPs, or domains. See [Authorization & safety](15-authorization-and-safety.md) for exactly how targets are extracted and checked.

![The Commands tab on the Cannae demo engagement: an out-of-scope nmap command marked blocked, with the engagement's authorized scope listed in the refusal](assets/hc-scope-block.webp)

### Disabling scope enforcement

The gate can be turned off for the Commands tab from **Settings** (`execution.enforce_scope`). When it is off, commands run against any target, in or out of scope, and a persistent red banner sits above the command box:

> ⚠ Scope enforcement is OFF — commands run against ANY target, in or out of scope. You are responsible for staying within authorization. All commands are still audited.

This is a deliberate operator escape hatch, not a bypass of the audit trail: every run is still recorded. It applies only to the interactive Commands tab. An autonomous recon run is **always** scope-gated regardless of this setting.

## Sudo password popup

Some tools need root. When a command starts with `sudo`, the backend does not have your password; it emits a `[SUDO_REQUIRED]` sentinel and Hannibal pops a **sudo modal**. Enter your password once and the command re-runs.

- The password is fed to `sudo -S` over **stdin**: never on the command line, never in an environment variable, and **never written to the audit log**.
- It is cached briefly in memory so back-to-back privileged commands don't re-prompt. A green **sudo** indicator shows the remaining time, with a **Revoke** button to forget it immediately.
- If sudo rejects the password, the cache is cleared and you are told to re-run and re-enter it.

> [!WARNING]
> The audit trail records your original command (e.g. `sudo nmap …`), never the `-S` rewrite and never the password. Treat the machine you run Hannibal on as trusted; the in-memory cache exists so you aren't retyping constantly.

## Streaming output

Output streams line by line as it arrives, including carriage-return progress bars from tools like ffuf, gobuster, and wget (which redraw in place). Long-running commands are bounded by the configured execution timeout; on timeout the process is killed and the entry notes `[TIMEOUT]`. A non-zero exit shows the exit code, and a "command not found" (exit 127) prints an install hint.

Each output entry carries a few per-entry utilities once it has produced any text:

- **Copy** — copies that entry's raw output to the clipboard.
- **Download (⭳)** — saves the output as `output_<id>.txt`.
- **wrap / no-wrap** — toggles soft-wrapping for that entry. Wrap is the default; switch to no-wrap when column alignment matters (nmap tables, `ls -l`) and the entry scrolls horizontally instead.

Above the output area is a **Filter output…** box. It matches entries by command text or output text (case-insensitive) and shows a `showing N of M` count while active. A **running** command is always kept visible even if its output hasn't matched the filter yet, so a just-launched command never looks like it vanished.

## Browser User-Agent for bare scans

Some scanners ship a default User-Agent that fingerprints the traffic as a scan (for example nikto's `Mozilla/... (Nikto/x.x)`). When you run a bare **nikto**, **ffuf**, **feroxbuster**, or **nmap** command with no UA of your own, the executor injects a rotating browser User-Agent for execution so the traffic doesn't announce the tool. If you already set a UA flag, yours is respected and nothing is changed. A short `[note]` line names the exact UA that was injected, and that note is written to the audit trail. The audit's recorded `command` keeps your original text — only the executed command is rewritten.

## Windows-only and reference-only commands

Hannibal runs on Linux. If you paste a PowerShell cmdlet (Verb-Noun) it is routed through `pwsh` when installed. Commands whose binary isn't present, or tools flagged reference-only, are handled specially:

- **Reference-only tools** (mimikatz and other Windows-native tools) are **blocked at the executor** even if a same-named binary exists; the entry shows `[BLOCKED]` with the reason. This is the authoritative backstop behind the chat's no-Run rendering.
- **GUI tools** (Burp Suite, Wireshark, …) are launched detached and return immediately rather than holding the stream open; with no display attached, Hannibal says so plainly instead of failing silently.

## Approval mode

If the server is configured with `execution.require_approval: true`, commands are not run directly; each is recorded as **[PENDING APPROVAL]** and queued for operator review instead. The default is `false` (commands run immediately). If you see the "restart the backend to run commands directly" notice, approval mode is on. See [Configuration](03-configuration.md).

## Pivoting a target in

Commands can be pre-filled from other tabs. Sending an OSINT finding's host to Commands (the "scan" pivot) folds that host into the engagement scope and drops a scan command into the box, ready to run. See [OSINT](08-osint.md).

> _Screenshot pending: an accepted command streaming output, a scope-gate rejection on an out-of-scope target, and the sudo password modal._

## Tips & gotchas

- The **inline out-of-scope warning is a courtesy**: the real enforcement is server-side, so even if you dismiss the warning an out-of-scope command will be blocked.
- **Sudo is TTL-cached.** Use **Revoke** when you step away so a cached password can't be used by someone at your keyboard.
- A `[HALTED]` command's child process is killed, not just detached; Hannibal never orphans a subprocess, even on operator Halt.
- Bashisms (`[[ ]]`, process substitution, arrays) work: commands run through `/bin/bash`, not dash.
- If a command exits 127, read the printed install hint; the tool likely isn't installed. See [Tools](11-tools.md) and [Adding a tool](19-adding-a-tool.md).

---
**Related:** [15. Authorization & safety](15-authorization-and-safety.md), [04. Core concepts](04-core-concepts.md)
