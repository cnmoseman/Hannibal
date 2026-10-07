---
name: penelope
description: Use this skill whenever a task involves catching, managing, or upgrading a reverse shell — setting up a listener to receive a callback, getting a stable PTY/TTY out of a raw shell, juggling multiple shells, logging a session, or transferring files to/from a victim after a foothold. Trigger on phrases like "catch a reverse shell", "set up a listener", "upgrade my shell to a TTY", "fully interactive shell", "nc replacement", "handle the callback", "manage multiple sessions", "download a file from the victim", or any direct mention of penelope. Penelope is the catch side of a reverse shell — a long-running handler, not a one-shot command.
mitre_attack: [T1059, T1105, T1571]
---

# Penelope

## What It Is

Penelope is a **reverse-shell handler** — the listener that receives a shell when a target connects back after you deliver a payload. It replaces `nc -lvnp` and does the tedious post-callback work automatically: upgrades a raw shell to a full **PTY/TTY** (job control, arrow keys, tab-completion, clear), manages **multiple concurrent sessions**, logs everything, and moves files to and from the victim. It is standalone Python (3.6+, stdlib only), so it drops onto almost any Unix box.

**Check installed:** `penelope --version` / `which penelope` (or `python3 penelope.py --version` for a git checkout).
**Privilege:** none to run the handler itself — except binding a privileged port (<1024) needs root.

---

## How It Works

1. **Start the listener** — `penelope` (default `0.0.0.0:4444`) or `penelope -p <port>` / `-i <iface>`. It waits for callbacks.
2. **Deliver a payload out of band** — Penelope does **not** exploit anything. The reverse-shell command runs on the victim via another exploit, a web shell, phishing, or an existing foothold. `penelope -a` prints ready payloads for the configured listener.
3. **Callback** — when the victim connects, Penelope prints "Got reverse shell from …", opens a session, and **auto-upgrades it to a PTY** when a suitable binary (python/script/socat) exists on the target.
4. **Interact** — you land in an upgraded shell. The menu (Ctrl-C, or F12) exposes session management, file up/download, and logging.
5. **Juggle sessions** — multiple callbacks each become a session; `sessions` lists them, `interact <id>` switches.

**Default behavior:** nothing happens until a shell connects back. The handler is a long-lived service, not a scan-and-exit CLI.

---

## Agent Integration — Hannibal

- **Invoke:** a single long-running process started in the Commands/console flow. It occupies the session until a callback arrives and then holds live shells.
- **Active + interactive:** this is the receiving end of a reverse shell. Treat it like C2 infrastructure — budget for setup, callback wait, and teardown; it is never "run and done".
- **Scope / stealth:** binding `0.0.0.0` is noisy and may catch unintended hosts — prefer binding the engagement interface (e.g. `-i tun0`). Stay strictly within rules of engagement.
- **Privileges:** low listener ports need root; otherwise runs as a normal user. The *victim* shell's privilege is whatever the payload ran as.
- **Readiness / timeouts:** the listener is "ready" as soon as it binds; the callback latency is entirely out of Penelope's hands (depends on when/whether the payload runs). An empty session list means the payload hasn't fired or was blocked — not a Penelope failure.
- **Cleanup:** exit sessions cleanly, remove any files you staged onto the victim, and stop the listener. Don't leave an open handler or dropped tooling behind.
- **Chain from / to:** payloads come *from* initial access (msfvenom, a web shell, a deployed one-liner); once you have the shell, stage privesc tooling with `-s`, harvest creds → crackmapexec/hydra, or pivot with ligolo-ng.

---

## Decision Tree — Pick Your Command

| Goal | Action |
|------|--------|
| Catch a shell on the default port | `penelope` (0.0.0.0:4444) |
| Listen on a specific port | `penelope -p 5555` |
| Bind to the engagement interface | `penelope -i tun0 -p 4444` |
| Get copy-paste reverse-shell payloads | `penelope -p 5555 -a` |
| Serve a file/folder to the victim over HTTP | `penelope -s /opt/linpeas.sh` |
| Switch between caught shells | menu → `sessions` / `interact <id>` |

---

## Key Options

- `-p <port>` — listener port (default 4444).
- `-i <iface>` — bind to one interface instead of all.
- `-a` — print reverse-shell payloads for the configured listener.
- `-s <path>` — share a file or folder to the victim over HTTP (ingress transfer).
- Menu (Ctrl-C / F12) — session list, upload/download, logging toggles.

---

## Output

Interactive. A successful callback prints the source host/port and opens an (auto-upgraded) PTY session. Sessions are logged under `~/.penelope/` by default. There is no machine-parseable artifact — this is a live operator tool, not a scanner.

---

## Caveats

- **Nothing until a callback.** The handler being up tells you nothing about whether the target will connect.
- **PTY upgrade is best-effort** — it needs a helper binary (python/script/socat) on the victim; on a minimal target you may stay in a raw shell.
- **Install from upstream** (pipx/git); do not vendor its source into Hannibal.
- Low ports need root; `0.0.0.0` binds are noisy — scope the interface.
