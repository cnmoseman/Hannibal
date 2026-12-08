# Tools

> [Documentation](README.md) / Tools

**What it is.** The Tools tab is Hannibal's registry of the offensive-security tools it knows about: the Kali toolbox, described in YAML and hot-loaded at runtime. It's where you browse tools by category, see how each is invoked and which ATT&CK techniques it maps to, enable or disable them per engagement, and manage the API keys that feed OSINT providers.

## How the registry works

Every tool is a small YAML file in the `tools/` directory. Hannibal loads them all on startup and **watches the directory**: add, edit, or remove a file and the change is picked up live, with no restart. A file that fails validation is logged and skipped; it never silently half-loads. Hannibal ships with 115 tool definitions spanning the Kali categories.

> [!NOTE]
> The registry is descriptive metadata, not a hard binding. A tool being listed means Hannibal knows how to talk about and (usually) run it; whether its binary is actually installed on this box is a separate matter. See [Adding a tool](19-adding-a-tool.md) to extend the registry.

## Browsing tools by category

The **Tools** inner tab groups tools by Kali category: Information Gathering, Vulnerability Analysis, Web Application Analysis, Password Attacks, Exploitation Tools, Post Exploitation, Cloud Penetration Testing, AI / LLM Testing, and so on (categories are derived from the tools present, so a new one appears automatically). Click a category to expand it.

Each tool row shows:

- the tool **name** and its **binary** (the executable on `PATH`),
- a **Passive** / **Active** badge (its engagement type),
- a one-line **purpose**, and
- linked **ATT&CK technique** IDs where mapped.

Use the **search box** at the top to filter across name, binary, purpose, and category; it offers type-ahead suggestions as you type.

## Enabling tools for an engagement

The toggle on each row enables or disables that tool **for the current engagement**; the selection is stored per engagement, so different engagements can carry different toolsets. Inside an expanded category, **Enable all** / **Disable all** flip the whole category at once. The tab header shows how many of the total are enabled.

The first time you open an engagement, its enabled set is seeded from the server's global defaults.

## Running a tool

Tools aren't run from this tab directly; the tab is the catalogue. You run a tool by issuing its command in the [Commands](07-commands.md) tab or by asking the AI in [Hannibal Chat](06-hannibal-chat.md), which builds the command from the tool's **invocation template**. A template names its placeholders, for example `nmap -sV -p {ports} {target}`, which the chat fills from the engagement's scope and your request. Each invocation also carries a description and an example.

However a command is issued, it still passes through the [safety gates](15-authorization-and-safety.md): scope is checked server-side, and privileged tools prompt for a sudo password.

## Smart wordlists for content discovery

When a content-discovery scan runs (`ffuf` or `feroxbuster`) from a host's Scan panel in the active-recon funnel, Hannibal picks the wordlist for you. It matches the target's detected technologies against a set of [seclists](https://github.com/danielmiessler/SecLists) wordlists: a GitLab, WordPress, Drupal, Jenkins, Spring, or similar stack gets that stack's own list, and anything without a specific match falls back to the general `raft-medium` → `raft-small` → `common` lists (or to dirb's `common.txt` if seclists isn't installed). The chat's engagement context also carries a one-line summary of what's on the box, so when you ask the assistant to build a fuzzing command it knows which wordlists actually exist here. The selection logic lives in `src/osint/wordlists.py`.

## Scanner traffic that looks like a browser

Web scanners ship a default User-Agent that fingerprints their traffic as a tool: Nikto announces itself as `Mozilla/5.00 (Nikto/x.xx)`, ffuf as "Fuzz Faster U Fool". When you run a bare `nikto`, `ffuf`, or `feroxbuster` command without setting a UA of your own, the executor injects a rotating browser User-Agent into the command it actually runs, so the scan blends in with ordinary browser traffic. `nmap` gets the same treatment, but only when it runs HTTP NSE scripts (the one case where it sends a UA). If you supply your own UA flag, it's left untouched. The rewrite applies only to the executed command; the audit trail records exactly what you typed. This lives in `src/safeguards/executor.py`.

## Reference-only tools

Some tools are flagged **reference-only** (`runnable: false` in their YAML); `mimikatz` is the canonical example. Hannibal will discuss them, explain their invocation, and include them in the registry, but it will **never execute them**: there is no Run button and the executor blocks the binary outright. This lets the assistant reason about tradecraft without becoming the thing that runs it.

## GUI tools

Tools flagged `gui: true` are graphical desktop apps, Burp Suite for instance. When launched, the executor starts them **detached** and returns immediately rather than streaming output, so opening a GUI can't block the command pipeline. A GUI tool typically has a single "open the app" invocation.

## Sudo-required and platform-specific tools

- **Privileged tools** trigger Hannibal's sudo password modal when run; the password is passed to `sudo -S` over stdin and never written to the audit log (see [Authorization & safety](15-authorization-and-safety.md)).
- Each tool declares a **platform** (`linux`, `kali`, `windows`, or `cross-platform`). Windows-only tools render with a Windows marker and no Run button on this host.
- Tools also carry a **tier**: tier 1 (passive, safe to run unattended) or tier 2 (active, needs operator confirmation).

## The APIs tab: OSINT provider keys

The second inner tab, **APIs**, is where you store credentials for the OSINT providers Hannibal integrates (Shodan, Censys, SecurityTrails, Hunter, Dehashed, AbuseIPDB, and more), grouped by category with the same search/expand layout.

- Enter a key and click **Save**; providers you've configured show a green **configured** marker.
- A **theHarvester** badge marks providers that double as theHarvester sources: the same key feeds both Hannibal's own scans and theHarvester.
- Some providers link out to a **get key** signup page.

> [!IMPORTANT]
> Provider keys are stored **server-side** in `data/credentials.json` and never sent back to the browser. Leave a field blank to keep the currently-saved value. Saving a key here refreshes the "configured" indicators everywhere (OSINT, Parser, Settings) without a reload.

## The Proxy tab: distributed egress

The third inner tab, **Proxy**, holds the proxy pool the active-recon funnel spreads its target-facing requests across, one proxy URL per line, plus the rotation policy. An empty pool means every request leaves direct. See [OSINT → Distributed egress](08-osint.md#distributed-egress-proxy-pool) for how the pool is used.

- **Schemes**: `http://`, `https://`, `socks5://` and `socks5h://` (the proxy resolves hostnames). `socks4://` is accepted but Hannibal's own HTTP client can't use it, so use socks5.
- Click **Test** to check the proxies in the box, saved or not. Each one reports the public IP it exits from and how long it took, or why it failed. A proxy that answers but exits from your own IP is flagged, because it isn't hiding you. The test only contacts an IP-echo service (api.ipify.org), never a target, and masks any username and password in the results.
- Click **Save** to write the pool to `config.yaml` under `osint.egress`. It applies to the next scan.

## Tips & gotchas

- **Hot-reload is real**: edit a YAML in `tools/` and the tool updates in place; you don't need to restart Hannibal.
- **A bad YAML is skipped, not fatal**: check the server log if a tool you added doesn't appear.
- **Enable/disable is per engagement and browser-local**: it scopes which tools Hannibal offers for that engagement, it doesn't uninstall anything.
- **The registry is advisory**: it describes tools and their ATT&CK mapping; there is no runtime lock binding a skill to a specific allowed tool.

---
**Related:** [19. Adding a tool](19-adding-a-tool.md), [07. Commands](07-commands.md), [15. Authorization & safety](15-authorization-and-safety.md)
