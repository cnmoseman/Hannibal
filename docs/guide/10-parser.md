# Parser

> [Documentation](README.md) / Parser

**What it is.** The Parser ingests identity and graph dumps (BloodHound, AzureHound, RoadRecon, and a few other recon exports) and turns them into a ranked list of targets, an environment-posture read-out, and context you can hand to the AI. Drop a file in; Hannibal figures out what it is.

## Supported inputs

The drop box auto-detects each file, so you don't pick a format. It accepts:

- **BloodHound / AzureHound**: the collector JSON, or a `.zip` of it.
- **RoadRecon**: the `.db` database from a `roadrecon gather`.
- **Pentest-Tools.com export**: `.json` or `.csv` (routed into OSINT as subdomains/findings).
- **gowitness capture**: a `.zip` of screenshots, which triggers initial-access ranking.

You can drop several files at once (for example a BloodHound `.zip` plus a RoadRecon `.db`) and analyze them together.

## Uploading and analyzing

1. Open the **Parser** tab with an engagement selected.
2. Drag files onto the drop box, or click it to browse. Each file appears as a chip; remove one with the remove control on the chip.
3. *(Optional)* Tick **Check breaches (Dehashed)** to correlate the parsed accounts against Dehashed breach data. This toggle is greyed out until a Dehashed API key is saved (in [Tools to APIs](11-tools.md) or [Settings](13-settings.md)).
4. Click **Analyze**. Large BloodHound dumps take a while server-side; an elapsed timer shows progress.

> [!NOTE]
> Adding or removing a file clears the previous result, so a stale source badge never lingers over new output. Your parse session is remembered per engagement: switch engagements and back and your files and results are still there.

## Ranked targets

The result opens with a summary (total target count, which **sources** were detected, and severity counts) followed by the ranked target list. Each row shows:

- a **severity dot** and the object **name**,
- a **type** badge (`user`, `computer`, `group`, `cert-template`, `az-user`, `az-sp`, and so on; hover for a plain-English description),
- **tags** describing why it matters (`kerberoastable`, `unconstrained-delegation`, `ADCS-ESC1`, `global-admin`, `owned`, `attack-path`, `quick-win`, …), each with a hover tooltip explaining the attack, and
- a numeric **score**.

Click any row to open a detail drawer with the object's **reasons** (severity-ranked), mapped **ATT&CK** techniques (linked to MITRE), its raw id, and domain. Press **Esc** or click the backdrop to close.

Filter the list by severity and by type, search by name or domain, and re-sort by **score**, **severity**, or **name**. The toolbar also lets you **copy** the filtered names, download them as `.txt`, open a printable **report**, send the top targets to chat with **⇢ CHAT**, or **⇢ LINK TO CHAT** (both below). Copy, download, and ⇢ CHAT act on the currently filtered list, so narrow it first to export just what you want.

> [!TIP]
> `global-admin` tags pop red: an Entra tenant owner is a crown-jewels target. `owned` tags show green (already compromised in BloodHound). Everything else is muted so the two extremes stand out.

## Environment posture (RoadRecon)

When you parse a RoadRecon `.db`, an **Environment Posture** section appears above the target list, summarising the Entra/Azure AD tenant's security configuration. It surfaces:

- **Universal MFA**: whether any Conditional Access policy enforces MFA for all users, on all apps, with no conditions. If not, some accounts are reachable with a password alone.
- **Conditional Access and MFA policies**: enforced vs. **reporting-only** policies (reporting-only ones don't actually block anything), each expandable to show scope and excluded principals.
- **Top CA-excluded users**: accounts excluded from the most policies, expandable to see exactly which policies they slip past.
- **MSOL PowerShell**: whether `blockMsolPowerShell` is set (open = attackers can enumerate/modify the tenant via the legacy MSOnline module).
- **Security Defaults**, **device posture** (managed / compliant percentages, trust types), **dangerous AllPrincipals OAuth grants**, **PIM-eligible roles**, **role-assignable groups**, and **tenant settings** (email-join, DirSync, SSPR, self-service app/group creation, guest-invite policy).

Every indicator carries an attacker-oriented tooltip explaining what it means for an operator. Use the **Copy** / **.txt** buttons to export the posture as plain text, or fold it into the report.

## Manual add-targets

Below the analyze/import feedback is an **Add hosts / IPs to the engagement** box. Paste (or drop a `.txt` of) one host or IP per line, for example:

```
admin.cannae.example.com
vpn.cannae.example.com
10.0.0.5
```

Click **Add to engagement** and Hannibal seeds them into the [Active funnel](08-osint.md) and the OSINT report inventory. Out-of-scope entries are bucketed (recorded, not scanned), and clearly invalid lines are skipped and listed back to you.

## gowitness initial-access ranking

If one of the dropped files is a **gowitness capture `.zip`**, Hannibal detects it and runs a streamed initial-access ranking, scoring the captured hosts as footholds and saving the result to the engagement (visible in the OSINT panel and report). The Import Status block shows progress and the top-ranked host when it finishes.

## Handing targets to chat

There are two toolbar buttons that reach the chat, and they do different things:

- **⇢ CHAT** composes a briefing from the **top targets in the current filtered list** (up to ten, numbered with severity, score, and type) and drops it into the chat **input box** for you to review. It does not send on its own — read it, edit it, and press Enter when you're ready. Use it for a quick "here's what I found, what next?" hand-off.
- **⇢ LINK TO CHAT** sends the full analysis to the chat agent as **standing context**. It writes the parsed attack surface into the engagement's parser context, which is then injected into **every** subsequent LLM prompt, so the chat's recommendations are tailored to the real environment, not generic advice. (Also available on the posture section's toolbar.)

> [!IMPORTANT]
> The parser context persists until you clear it (via the data-purge action). If you re-parse a very different environment, re-link so the chat isn't reasoning over stale context.

## Tips & gotchas

- **Auto-detection is by content**, not extension guesswork: a BloodHound `.zip` and a RoadRecon `.db` in the same batch are each recognised and merged.
- **Breach correlation needs a key.** Without a saved Dehashed key the toggle is disabled and the parse still runs, just without breach matching.
- **Large lists window automatically**: past ~100 rows the target list switches to windowed rendering so it stays responsive.
- **The report button** produces a standalone ranked-targets report; the engagement Report tab is where you assemble the full deliverable.

---
**Related:** [06. Hannibal Chat](06-hannibal-chat.md), [12. Report](12-report.md), [08. OSINT](08-osint.md), [04. Core concepts](04-core-concepts.md)
