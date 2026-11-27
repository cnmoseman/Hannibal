# Report

> [Documentation](README.md) / Report

**What it is.** The Report tab is where recon becomes something you can hand over. It has two sub-tabs. **Findings** is triage: where you collect and promote the findings that are allowed into the reports. **Reports** holds the reports themselves:

- the **Recon Report**, what your [Surus](09-surus.md) recon runs found,
- the **Findings Report**, a polished, client-facing document you pick sections for and then refine with the AI Scribe,
- the **Technical Report**, the full internal dump you download as HTML or as a self-contained offline bundle, and
- **Scan History**, for opening or deleting each individual OSINT scan's report.

## Findings triage

The triage panel at the top of the tab is the gate for what reaches a report. Promote a finding and it's included; leave it unpromoted and it stays out. Both reports draw from the same promoted set, so triage once and both deliverables reflect it.

## The Recon Report

The Recon Report is the write-up of the engagement's recon runs. Its card is disabled until at least one [Surus](09-surus.md) run exists; after a run finishes, **Open Recon Report** on the Surus tab opens the same report.

It has four sections, and any section with no data is left out:

- **Recon Runs**: each run, its mode, and how it ended.
- **Active Recon**: what the funnel found.
- **Owner Attribution**: the domains and ranges attributed to the organization.
- **Passive OSINT**: what passive collection turned up.

Secrets are redacted by default; the card has a toggle to include them. The report opens as themed HTML in a new tab, so use the browser's **Save as PDF** for a PDF.

## The Findings Report

This is the client-facing deliverable: a paginated document with a title page, table of contents, a synthesised executive summary, severity-grouped finding tables, and appendices. It's what earlier versions of Hannibal called the "Executive report".

### Pick sections and generate

1. Open the **Report** tab with an engagement selected.
2. Tick the **sections** to include. Every section is on by default, which produces the full report; untick the ones you don't want. Use **Select all / Clear all** to flip everything. The full set is: Executive Summary, Findings, Active Reconnaissance, Scope, Tools and Methodology, Observed Credential Exposure, Manually-Logged Dork Findings, Observed Network Identity, Attack Surface (Hosts and Services), Vulnerability Signals (Nuclei), People and Contacts, Lookalike / Typosquat Domains, Publicly-Archived Sensitive Paths, Observed Emails, and Additional Findings.
3. Set a **report title** (defaults to the engagement name).
4. Choose a **Classification** (Public, Internal, Confidential, or Highly Confidential). It's stamped on the title page and every page footer.
5. Set **Prepared for** (the client or recipient).
6. Click **Generate Findings Report**. It opens in a new browser tab, themed to match the app; use the browser's **Save as PDF** to produce a PDF.

Sections with no data for the engagement are skipped automatically, so an unticked section and an empty section both simply don't appear. Selecting every section is treated as "no filter" and renders the complete report.

> [!TIP]
> The dork-category finding sections aren't in the picker. They're kept whenever they have data, so a Findings Report always carries the manually-logged dork results if any exist.

### The AI Scribe

**Generate the report first.** The **AI Scribe** button stays locked until you've clicked Generate; generating unlocks it. The Scribe lets you refine the Findings Report conversationally without touching any underlying data.

Open it and you get a split view: a chat pane on the left, a **live preview** of the report on the right that re-renders after every edit. Ask the Scribe to:

- retitle the report,
- rewrite or trim the executive summary,
- hide a section,
- add an analyst note to a section,
- rename a table column, or add and remove columns and rows,
- add or edit a finding,
- change the running header, footer, or page-number text.

The editor's toolbar has **⚙ Instructions** (edit the global steering instructions that shape every Scribe edit), **▤ Open** (open the current report in a new tab), and **⟲ Reset** (clear all AI edits and revert to the auto-generated report). The report's own **Download PDF** button produces a server-rendered PDF via headless Chromium, with the running header and footer painted into the page margins, which a browser print dialog can't do.

> [!IMPORTANT]
> Scribe edits are **non-destructive and report-scoped**. They're stored as overrides and applied only at render time; they never touch the underlying `osint_findings` or any other report. Clearing an override, or hitting Reset, reverts the report to its auto-generated form. The Scribe edits the Findings Report only.

Under the hood, overrides are a whitelisted set of keys: title, summary replacement or addition, hidden sections, per-section notes, added findings, finding edits, column renames, structural table edits, and running-header, footer, and page-number text. Anything the AI returns that isn't a recognised key, or is the wrong type, is dropped rather than applied, so a malformed edit can't corrupt the render.

## The Technical Report

The Technical Report is the complete internal deliverable: every section with full detail, including screenshots. There's no section picker for it; you get the whole report.

- **Download Technical Report** opens the full HTML report in a new tab, themed to the live app colors.
- **Download Offline Bundle (.zip)** packages the report's HTML together with its screenshots into a self-contained archive. Unzip it and open `index.html` and the full report renders offline with no server, so you can hand it to anyone.

Where the content comes from: the report aggregates the engagement's OSINT runs, promoted findings, and screenshots, plus any manually-logged findings.

## Scan history

The **Scan History** card lists each OSINT scan recorded for the engagement, showing its target, mode, status, and start time. **Open** renders that individual scan's report; the **✕** deletes the scan and its report. It's empty until you've run a scan.

> [!NOTE]
> The Reports sub-tab also shows a **Surus Report** card. It belongs to an earlier, louder Surus scan and stays disabled unless the engagement has data from it. For a recon run, use the Recon Report.

## Delivery formats at a glance

- **Browser print** — generate the Findings Report or download the Technical Report, then Save as PDF from the browser. Themed to the live app colors.
- **Server-rendered PDF** — the Findings Report's own Download PDF button renders through headless Chromium with edge-anchored header, footer, and page numbers.
- **Offline bundle** — the Technical Report's `.zip` of HTML plus screenshots that opens and works with no server.

## Tips & gotchas

- **The Findings and Technical reports are different documents.** The Findings Report is the section-picked, Scribe-editable client deliverable; the Technical Report is the full internal dump plus offline bundle. The AI Scribe edits only the Findings Report.
- **Reports reflect promoted findings and recorded activity**, so triage what you want included and run your commands *through* Hannibal; anything executed outside it won't be recorded.
- **CVEs and findings are deduped** (verified findings win over raw hits, merged by URL).
- **Time formatting follows your Settings**: the 12/24-hour and timezone choice in [Settings](13-settings.md) applies to report timestamps.

---
**Related:** [08. OSINT](08-osint.md), [09. Surus](09-surus.md), [10. Parser](10-parser.md), [14. Audit log](14-audit-log.md)
