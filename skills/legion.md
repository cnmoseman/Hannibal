---
name: legion
description: Use this skill whenever a task involves semi-automated network reconnaissance, GUI-driven host/service enumeration, orchestrating nmap + nikto + hydra together, point-and-click vulnerability discovery, staged network penetration testing with a dashboard, or any use of legion. Trigger on phrases like "run a guided network scan", "automated recon dashboard", "enumerate hosts with a GUI", "semi-automated pentest", "scan and brute-force together", "Legion scan", or any mention of legion directly — even if the user doesn't name legion explicitly but the task is GUI-based, multi-tool network recon. NOTE: Legion is a graphical (GUI) tool and cannot run headlessly; for autonomous shell work prefer the underlying tools (nmap, nikto, hydra) directly.
---

# Legion

## What It Is

Legion is an open-source, GUI-driven, semi-automated network penetration-testing framework (a fork of SECFORCE's Sparta). It wraps and orchestrates other tools — nmap, nikto, hydra, and a set of scripts — behind a GTK dashboard, automatically launching service-specific enumeration as hosts and ports are discovered.

**Check installed:** `legion --help` (or `which legion`) — note Legion is typically installed in `/usr/share/legion` and launched as a GUI app.
**Requires root** for full functionality (nmap SYN/OS scans need raw sockets) **and a graphical display (X11)**. There is no headless/CLI mode — it must run in a desktop session or via X-forwarding/VNC.

---

## How It Works

1. **Add targets** — you enter IPs, ranges, CIDRs, or hostnames in the Hosts panel.
2. **Staged nmap scan** — Legion runs an initial nmap discovery + port scan and populates the host/service tree.
3. **Automatic tool triggering** — as services are identified, Legion auto-launches matching tools (e.g. nikto on web ports, screenshotting, banner grabs) based on its configuration.
4. **Interactive escalation** — you right-click hosts/services to run further actions: brute-force with hydra, custom nmap scripts, or shell commands.
5. **Dashboard collation** — all output (scans, screenshots, tool logs, credentials) is gathered into tabs per host for review.

**Default behavior:** launching `legion` opens the GUI with an empty project; nothing runs until you add targets and start a scan. Stages and which tools fire are governed by Legion's configuration files.

---

## Agent Integration — Hannibal

- **Invoke:** GUI only — `legion` (or `sudo legion`) launched inside a graphical session. **There is no command-line/automation interface.** For autonomous, headless operation, Hannibal should call the wrapped tools directly instead (see "Chain / prefer instead").
- **Privileges:** root for raw-packet nmap stages; a working X11/Wayland display is mandatory.
- **Not scriptable:** Legion cannot be driven from a shell, parsed from stdout, or time-boxed like a CLI tool. Do not attempt to invoke it in an unattended pipeline.
- **Timeouts:** N/A for the agent — it is an interactive, human-in-the-loop application that runs until closed.
- **Exit codes:** not meaningful for automation (GUI lifecycle).
- **Nothing-found vs failure:** assessed visually in the dashboard, not via exit status.
- **Dependencies:** the tools Legion orchestrates (nmap, nikto, hydra, etc.) must be installed separately — Legion only coordinates them.
- **Prefer instead / chain to:** for headless agent use, run **nmap** (discovery + service detection), **nikto** (web checks), **hydra**/**medusa** (login brute-force), and **masscan** (fast port sweep) directly — these give the same coverage Legion automates, but scriptable.

---

## Decision Tree — Pick Your Command

| Goal | Command / action |
|------|------------------|
| Launch the GUI | `legion` |
| Launch with root (full nmap stages) | `sudo legion` |
| Add a target | GUI → Hosts tab → add IP/range/CIDR/hostname |
| Start scanning a target | GUI → right-click host → run scan stage |
| Brute-force a discovered login | GUI → right-click service → Brute tab (hydra) |
| Run a web scan | auto-triggered (nikto) on HTTP/HTTPS services |
| **Headless / automated recon** | **Do not use Legion — call nmap/nikto/hydra directly** |

---

## What Legion Orchestrates

| Component | Role in Legion |
|-----------|----------------|
| nmap | Host discovery, port scanning, service/version + OS detection, NSE scripts |
| nikto | Automatic web-server vulnerability scanning on discovered HTTP(S) ports |
| hydra | Interactive login brute-forcing from the service right-click menu |
| Screenshotter | Captures web app screenshots for discovered web services |
| Custom scripts / shell | User-defined actions runnable per host/service |

> Exactly which tools auto-trigger, and with what arguments, is defined in Legion's configuration (under its install directory). Adjust there; there are no scan flags on the `legion` command itself.

---

## Common Commands

```bash
# Launch the Legion GUI (needs a graphical display)
legion

# Launch with root so nmap can run SYN/OS-detection stages
sudo legion

# --- Headless alternative Hannibal should prefer (no GUI available) ---
# Replicate Legion's staged recon with the underlying CLI tools:
nmap -sV -sC -T4 -oA legion_like target.com       # discovery + services + default scripts
nikto -h http://target.com                          # web server checks (Legion auto-runs this)
hydra -L users.txt -P pass.txt ssh://target.com     # login brute-force (Legion's Brute tab)
```

---

## Caveats

- **Authorization is mandatory.** Legion actively scans, fingerprints, and brute-forces; only run it against systems you are explicitly authorized to test. Hydra/nikto stages are intrusive and detectable.
- **GUI-only, no headless mode.** It cannot be automated, scripted, or piped. For autonomous agent workflows use nmap/nikto/hydra/masscan directly — that is almost always the right call for Hannibal.
- **Needs an X11/graphical session.** It will not start over a plain SSH shell without X-forwarding or a desktop/VNC.
- **Depends on external tools being installed** — nmap, nikto, hydra, etc. If they are missing, the corresponding stages fail.
- **Resource-heavy** — staged scans across many hosts can spawn many concurrent tool processes; watch CPU/network on the testing host.
- **Brute-force stages can lock out accounts** — check lockout policy before using the hydra integration.
