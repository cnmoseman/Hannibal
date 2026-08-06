---
name: setoolkit
description: Use this skill whenever a task involves social engineering, phishing campaigns, credential harvesting, cloning a login page to capture credentials, spear-phishing emails with malicious attachments, mass mailer attacks, infectious media/USB payloads, QR-code phishing, the website attack vector, or any use of the Social-Engineer Toolkit (SET / setoolkit). Trigger on phrases like "clone a login page", "set up a credential harvester", "phishing page for", "send a spear-phishing email", "fake portal to capture passwords", "social engineering attack", "harvest creds", or any mention of setoolkit / SET / Social-Engineer Toolkit directly — even if the user doesn't name the tool, when the task is human-targeted phishing or credential capture.
---

# Setoolkit (Social-Engineer Toolkit)

## What It Is

The Social-Engineer Toolkit (SET) is an interactive, menu-driven framework for human-targeted attacks: spear-phishing, website cloning / credential harvesting, infectious media, payload-and-listener generation (via Metasploit), mass mailing, and QR-code phishing. It is the standard tool for the social-engineering phase of an engagement.

**Check installed:** `setoolkit --help` (or `which setoolkit`)
**Run as root.** Cloning to or serving on privileged ports (80/443), starting the bundled web server, and launching Metasploit listeners generally require root/sudo. SET stores config in `/etc/setoolkit/set.config` (older builds: `/etc/set/set.config`).

---

## How It Works

1. **Launch** — `setoolkit` opens a numbered text menu; you navigate by typing the menu number at each prompt.
2. **Pick a vector** — e.g. `1) Social-Engineering Attacks` → `2) Website Attack Vectors` → `3) Credential Harvester Method`.
3. **Configure** — SET prompts for the attacker IP/listener, the site to clone or template to use, SMTP details, payload type, etc.
4. **Serve / send** — SET stands up a local web server (clone harvester), sends emails (mass mailer / spear-phish), or writes a payload file, depending on the vector.
5. **Capture** — submitted credentials are logged to the SET reports directory; POSTed data is echoed to the console and written to a report file under the SET working directory (commonly `~/.set/`).

**Default behavior** (`setoolkit`): drops into the interactive console — it does **not** run anything until you make menu selections. There is no rich one-shot command-line attack API.

---

## Agent Integration — Hannibal

- **Invoke:** `setoolkit` launches the interactive TUI. SET is fundamentally menu-driven and expects keyboard input at each step — it is **not designed for clean non-interactive one-liners**.
- **Non-interactive limits:** there are essentially no attack flags. To script SET, feed the menu selections on stdin or use the bundled `seautomate` tool with an answer file (one menu choice per line) — fragile and version-sensitive; prefer running interactively or driving the underlying primitive directly (e.g. clone a page with `wget`/`httrack` + a small web server, send mail with your own SMTP/`swaks`).
- **Privileges:** root/sudo for ports 80/443, the web server, and Metasploit listeners.
- **Timeouts:** SET is long-lived/persistent — the credential harvester and mail listeners run until you stop them. Never wrap it in a short subprocess timeout expecting it to exit; treat it as a background service the agent starts and later tears down.
- **Exit codes:** not a reliable success signal — SET is an interactive REPL, success = "captured credentials in the report", not an exit status. Parse the report file / console capture instead.
- **Nothing found vs failure:** an empty report means no victim submitted credentials yet (campaign just hasn't landed) — not a tool failure. A failure is SET erroring on launch (missing dependency, port in use, bad SMTP).
- **Cleanup:** stop the SET web/listener process; remove cloned-site files and harvested-credential reports from the SET working dir when the engagement ends. Restore any web server you commandeered on 80/443.
- **Chain output to:** Metasploit (catch the payload/listener SET creates), captured credentials → Hydra/CrackMapExec/manual login for lateral movement, the cloned page hosted behind a phishing domain.

---

## Decision Tree — Pick Your Command (Menu Path)

| Goal | Menu path (after `setoolkit`) |
|------|-------------------------------|
| Clone a site + harvest credentials | `1` Social-Engineering Attacks → `2` Website Attack Vectors → `3` Credential Harvester → `2` Site Cloner |
| Use a pre-built login template | `1` → `2` → `3` Credential Harvester → `1` Web Templates |
| Spear-phishing email w/ attachment | `1` Social-Engineering Attacks → `1` Spear-Phishing Attack Vectors |
| Mass phishing email send | `1` → `5` Mass Mailer Attack |
| Generate a payload + listener | `1` → `4` Create a Payload and Listener |
| Malicious USB/CD autorun | `1` → `3` Infectious Media Generator |
| QR-code phishing | `1` → `8` QRCode Generator Attack Vector |
| Edit global config | edit `/etc/setoolkit/set.config` before launch |

> Menu numbers can shift between SET versions — read the live menu rather than trusting fixed numbers. Confirm with the current menu shown by `setoolkit`.

---

## Primary Attack Vectors

| Vector | What it does | Key inputs SET asks for |
|--------|--------------|--------------------------|
| **Spear-Phishing** | Crafts and sends targeted phishing emails, optionally with a malicious (FileFormat/Metasploit) attachment | Payload type, SMTP relay / Gmail, sender, target address, body |
| **Website Attack → Credential Harvester** | Clones a real login page (Site Cloner) or uses a template, serves it locally, logs submitted creds | Attacker IP (POST-back), URL to clone |
| **Website Attack → Web Jacking / Tabnabbing / MitM** | Alternative browser-based lures around the cloned page | Attacker IP, target URL |
| **Infectious Media Generator** | Builds an autorun payload for USB/CD/DVD | Payload, LHOST/LPORT |
| **Create a Payload and Listener** | Generates a Metasploit payload and starts the matching handler | Payload, LHOST, LPORT |
| **Mass Mailer Attack** | Sends one email to many recipients (single or list) | SMTP details, recipient list, message |
| **QRCode Generator** | Encodes a phishing URL into a QR image | Target URL |

---

## Configuration (`set.config`)

Edit before launch to control behavior non-interactively where SET supports it:

| Setting (typical) | Purpose |
|-------------------|---------|
| `WEBATTACK_EMAIL` | Toggle the email step in the web attack flow |
| `APACHE_SERVER` / `APACHE_DIRECTORY` | Serve clones via Apache instead of SET's built-in server |
| `HARVESTER_LOG` / report paths | Where harvested credentials are written |
| `METASPLOIT_PATH` | Path to the Metasploit install SET integrates with |
| `SENDMAIL` / SMTP options | Mail-sending backend |
| `AUTO_DETECT` | Auto-detect attacker IP for POST-backs |

Confirm the exact keys present in your build by reading `/etc/setoolkit/set.config`.

---

## Common Commands

```bash
# Launch the interactive console (everything happens in the menu)
sudo setoolkit

# Review / pre-configure behavior before launching
sudo nano /etc/setoolkit/set.config          # path may be /etc/set/set.config

# Typical credential-harvester path, typed at the prompts:
#   1  -> Social-Engineering Attacks
#   2  -> Website Attack Vectors
#   3  -> Credential Harvester Attack Method
#   2  -> Site Cloner
#   <attacker-IP>      (where captured POSTs are sent)
#   https://target/login   (page to clone)
# SET then serves the clone and logs submitted credentials to its report dir.

# Scripted runs (fragile, version-specific): drive menu choices via seautomate
#   seautomate <answer_file>   # one menu selection per line
```

---

## Caveats

- **Explicit written authorization is mandatory — and you are attacking people.** Social engineering targets real humans; phishing or credential capture without signed authorization (and usually a defined target list and brief) is illegal in most jurisdictions. Confirm scope before any send/clone.
- **Interactive by design.** SET expects a human at the menu. Automation via stdin piping or `seautomate` is brittle and breaks across versions — don't rely on it for unattended runs.
- **Persistent processes.** The harvester and mail/listener services keep running until stopped; the agent must explicitly tear them down and not assume the command "finished".
- **Real emails / real infrastructure.** Mass mailer and spear-phishing send live email through whatever SMTP relay you configure — misconfiguration spams real inboxes and burns your sending domain.
- **Captured credentials are sensitive data.** Reports contain plaintext credentials of real users — store, handle, and dispose of them per the engagement's data-handling rules; never commit them.
- **Detectability.** Cloned-page hosting, bulk mail, and Metasploit listeners are noisy and commonly flagged by mail security and EDR.
