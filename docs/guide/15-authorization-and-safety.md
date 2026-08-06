# Authorization & safety

> [Documentation](README.md) / Authorization & safety

**What it is.** Hannibal's safety model is a set of gates that stand between what you (or an agent) intend and what actually runs on a target. This page explains the whole model in one place: every gate, what it checks, and *why* it is built the way it is.

## Philosophy: enforced, not disclaimed

Most offensive-security tools put "authorized use only" in a README and leave enforcement to the operator's conscience. Hannibal treats authorization as a runtime property of the system. Every command is checked against the active engagement's authorized scope *before* it runs, the check happens server-side so the UI cannot skip it, and there is no bypass: no `--force` flag, no environment variable, no "advanced mode" that turns it off.

That design choice has a concrete payoff: because there is exactly one execution path (`src/safeguards/executor.py`), there is exactly one place where scope is checked and one audit trail where everything is recorded. An operator command and an autonomous agent step are gated identically. Nothing reaches a Kali binary another way.

> [!IMPORTANT]
> The gates are enforced in code, not promised in documentation. If a target is outside the engagement's authorized CIDRs, IPs, domains, and time window, the command is rejected before any tool is touched, and the rejection is written to the audit trail.

The rest of this page walks the gates in the order a command meets them, plus the supporting protections (credential encryption, sudo handling, reference-only tools) that back them up.

## The scope gate

The scope gate (`src/safeguards/scope_gate.py`) is the primary control. `check_scope(command, scope_json)` runs on every command and returns a decision plus the list of blocked targets.

How it works:

1. **Time window first.** If the engagement has a `time_window` and the current time is outside it, the command is blocked immediately; no target even needs to be examined.
2. **Target extraction.** `extract_targets()` pulls every IPv4/IPv6 address and hostname out of the command string. URLs are reduced to their host (so `http://host/Login.asp` checks `host`, not the path), web-page paths like `login.php` are skipped, and `key=value` tool parameters are not mistaken for hostnames.
3. **Per-target check.** Each target must match the scope: an IP must fall inside an authorized CIDR or the explicit IP list; a domain must match an authorized domain (with `*.example.com` wildcard support). A domain's resolved IPs also count as in scope, so scanning an authorized host by its resolved address is allowed.
4. **Block on any miss.** If *any* target is out of scope, the whole command is rejected and every blocked target is named in the reason.

A command with no identifiable network target (an LLM/agent instruction, a local operation) is allowed through; the gate governs network targets, not local shell work.

> [!NOTE]
> DNS resolution inside the gate is bounded by a short timeout in a daemon thread, so a slow or blackholed resolver can never hang the safety check. If resolution can't complete, the target simply isn't treated as an authorized-domain match.

Why it's built this way: extracting targets from the raw command (rather than trusting a "target" field) means the gate sees what will actually hit the network, including targets buried in flags. Blocking on *any* out-of-scope target, instead of filtering the command, keeps the decision simple and auditable: a command either runs as written or is rejected as written.

See [Commands](07-commands.md) for what a block looks like in the UI.

## The methodology gate

Before an autonomous run may start, the engagement's methodology must be human-approved. The gate is a state machine in `src/methodology.py`:

1. **Draft.** The AI generates a phase-by-phase methodology from the engagement config (`generate_methodology`), scaffolded by the matching playbook. Status: `draft`.
2. **Edit.** You revise the draft. Saving always resets it to a fresh `draft` and clears any prior review or approval; editing invalidates old sign-off.
3. **AI review.** An AI reviewer checks the methodology for completeness and scope/safety (`review_methodology`) and returns strict JSON. Pass sets `ai_approved`; fail sets `changes_requested` with a concrete issue list to fix.
4. **Human approval.** Only from `ai_approved` can you approve. Approval pins a hash of the engagement config at that moment. Status: `approved`.

The approved methodology text is embedded in the final report, so the plan that was reviewed is the plan that shipped.

> [!WARNING]
> Approval is bound to the engagement config it was approved against. If you later change scope or configuration, `is_approved` returns `False` (the approval goes **stale**) and the autonomous run re-locks until you re-review and re-approve. An approved methodology can never drift out of sync with the real scope.

The AI review fails closed: a garbled or unparseable review response is treated as *not approved*, never as a pass. The gate can only be opened by a clean approval, never by a malformed one.

Why it's built this way: an unattended offensive run is the highest-stakes action in the app, so it requires the strongest gate: a full generate, edit, AI-review, human-approve cycle, re-run whenever the ground shifts. See [Autonomous mode](16-autonomous-mode.md) for how this gate unlocks a run.

## The phishing gate

Phishing is active, intrusive, and outward-facing, so it carries its own gate (`src/safeguards/phishing_gate.py`) with two hard constraints:

1. **Engagement-type ceiling.** Phishing is permitted only on `pentest` or `red_team` engagements. A `vuln_assessment` is a passive engagement and may not run phishing at all.
2. **Authorization artifacts.** A campaign requires proof of authorization on the engagement record: a statement-of-work reference (`sow_reference`), the client signatory who authorized it (`authorized_by`), and a rules-of-engagement document (`roe_document`), plus an explicit `authorized=true` flag.

The gate validates structure only; it never authors lure content. The operator supplies the approved pretext under the engagement.

> [!IMPORTANT]
> Authorization is re-checked at launch. `require_authorized()` demands the full set of artifacts every time a campaign runs, even if the engagement record carried no phishing block when it was created. There is no "authorized once, authorized forever."

Why it's built this way: the same requirements are enforced at engagement-edit time and at campaign-launch time from one module, so the API, the scope logic, and the UI share a single source of truth about what "authorized to phish" means.

## Command lint and chaining containment

Two more checks sit close to execution.

**Command lint** (`src/safeguards/command_lint.py`) is a non-destructive static linter. After the LLM generates a command, it checks each flag against the flags documented in that tool's skill doc and flags a few obvious wrong-value patterns (for example, `nmap -p` given a word instead of ports). It also catches unresolved placeholders like `<TARGET_IP>` that a small model might leave in. Lint is advisory: it surfaces likely-bad commands but never rewrites them.

**Chaining containment** (`check_command_chaining`) is a hard block, and it is deliberately scoped. The target scan only sees network targets; a chained command with a purely local side-effect, or an obfuscated target hidden in a command substitution, could slip past it. So the executor rejects command separators (`;`, `&&`, `||`, newline), backgrounding `&`, and substitutions (`$(…)`, backticks, process substitution), while still allowing a single pipeline and redirects. One scoped command per step.

> [!NOTE]
> Chaining containment is **unattended-gated**. It is enforced only when the autopilot is driving with no operator reviewing each step (`unattended=True`). An operator running a command interactively reviews it themselves, so loops, pipes, and `$(…)` stay available to them. The containment exists to stop an *unsupervised* step from smuggling a second command past the target scan.

## Sudo session

Privileged tools (`masscan`, SYN scans, `responder`, …) need a sudo password. Hannibal handles it carefully (`src/safeguards/sudo_session.py` + the executor):

- When a command needs sudo and no password is cached, the executor emits a `[SUDO_REQUIRED]` sentinel and the UI pops a password modal. The command does not run until you supply it.
- The password is held in process RAM for a short TTL (about five minutes, mirroring sudo's own timestamp) so a burst of privileged commands doesn't re-prompt each time.
- It is fed to `sudo -S` over stdin only: **never** written to disk, never placed on a command line, never put in the environment, and never logged. The audit trail records the operator's original command, not the rewritten `sudo -S` form.
- On a sudo authentication failure the cache is cleared, so the next privileged command re-prompts instead of silently failing again. It is also cleared on TTL expiry, on explicit lock, and whenever the process restarts.

See [Commands](07-commands.md) for the password modal in use.

## Credential encryption

API keys you save through the UI are encrypted at rest (`src/safeguards/secrets.py`). The credential store (`data/credentials.json`) is a Fernet-encrypted envelope, not plaintext:

- The key is derived with **scrypt** from a master passphrase in the `HANNIBAL_SECRET` environment variable, using a fresh random salt on every write (so re-saving never reuses a key stream). The salt travels with the ciphertext.
- With no `HANNIBAL_SECRET`, credential storage is disabled with a clear error, never a silent plaintext fallback.

> [!WARNING]
> A lost `HANNIBAL_SECRET` is unrecoverable. There is no backdoor to decrypt the credential store without it; you would have to re-enter every stored key. Back up your `.env`. See [Configuration](03-configuration.md).

## Reference-only tools

Some tools are documented but must never execute here, for example `mimikatz`, which is Windows-native. Marking a tool `runnable: false` in its YAML makes it *discussable but not runnable*: the assistant can explain it, but the executor blocks it with a `[BLOCKED]` reason even if a same-named binary happens to exist on the host. This is the authoritative backstop behind the UI's no-Run rendering. See [Tools](11-tools.md).

## The audit trail

Everything that runs, and everything that is blocked, is recorded (`src/safeguards/audit_trail.py`). Each event captures the command, the resolved target, the operator or agent name, the source IP a target actually sees (the egress/VPN exit IP, not the local interface), and a timestamp. Records are written to both an append-only SQLite table and an append-only `audit.log` file.

Blocked commands are recorded too, with the block reason, so the trail shows not just what ran, but what was *attempted and refused*. Recon subprocesses that run outside the command executor (passive/active OSINT) are routed into the same trail through a wrapper, with their provenance carried in the agent name. See [Audit log](14-audit-log.md) for how to read it and the coverage details.

## No bypass

The gates are not layered defenses you can peel back one at a time; they are the only path:

- `check_scope` runs on every command in the one executor. There is no code path that executes a command without it.
- The methodology gate re-locks on scope change.
- The phishing gate re-checks at launch.
- Reference-only tools are blocked at the executor even if the binary exists.
- Approval mode (`execution.require_approval`, [Configuration](03-configuration.md)) can add a *further* human sign-off in front of execution, but it can only make the gate stricter, never looser.

## Tips & gotchas

- A scope block is not advisory. If a command is rejected, the target is genuinely outside the authorized scope; fix the scope or the target, not the gate.
- Editing a methodology (or changing scope) invalidates approval. Expect to re-review before the next autonomous run.
- Phishing needs the SOW reference, signatory, and RoE document on the engagement *and* a `pentest`/`red_team` type: all four, every launch.
- The sudo password modal appearing means a command needs root; nothing runs until you enter it, and it is never logged.
- Back up `HANNIBAL_SECRET`. Losing it means re-entering every stored API key.
- Command chaining works when *you* run it interactively, but is blocked for unattended autopilot steps; that is intentional, not a bug.

---
**Related:** [07. Commands](07-commands.md), [14. Audit log](14-audit-log.md), [16. Autonomous mode](16-autonomous-mode.md), [03. Configuration](03-configuration.md)
