# Dashboard tour

> [Documentation](README.md) / Dashboard tour

**What it is.** The Command Post dashboard is a single server-rendered page the team lead uses to watch and manage an engagement. It is delivered as one HTML document (server-side, no framework), polls the metrics API every 8 seconds, and re-renders only when the data actually changed. This page covers the layout, login, and how the five tabs fit together; each tab then gets its own page.

## Reaching the dashboard

The dashboard lives on the **lead door**: the app's own port, never the public mTLS operator port. The base compose publishes it on `127.0.0.1:8009` (loopback-only). There are two ways to reach it:

- **SSH tunnel** to the loopback port, then browse `http://localhost:8009`. No extra certs; the SSH key is the outer auth. See the [AWS runbook](../deploy-aws.md) §7.
- **The lead browser door** (optional): a separate mTLS front on a public port (`CP_LEAD_PORT`, default `8219`), so you reach the dashboard in a browser with no tunnel. You import a lead client cert once, then browse `https://<box>:8219/`. It is gated by a dedicated lead CA that operator certs cannot pass, plus the same lead password. See the [AWS runbook](../deploy-aws.md) §12 and the [Security model](14-security-model.md).

Either way you log in with a **lead** account (HTTP Basic); if a dedicated read-only `VIEWER` credential is configured, that works too. Operators never see this page. Their view is their own Hannibal Client.

> [!NOTE]
> The `/admin/*` management surface the dashboard calls is blocked at the nginx operator door (it returns 404 there). Management is only reachable on the lead door. This is defense-in-depth on top of the app's own lead-auth. See [Security model](14-security-model.md).

## The layout

- **Header**: the `ĦΔΠΠΙΒΔŁ` wordmark and a decorative Greek-key frieze (one of four variants, chosen per load). Purely chrome.
- **Sub-bar**: the engagement **picker** (shown when more than one engagement has data), a live/paused/offline indicator, and the **Settings** gear.
- **Tabs**: Overview, Operators, Coverage, Assets, Audit.

The engagement picker drives everything: switch it and the whole board reloads for that engagement. It appears on the Overview, Assets, Coverage, and Audit tabs.

## The five tabs

| Tab | Panel | What it does | Page |
|---|---|---|---|
| **Overview** | live scorecard | The command board plus a grid of panels: severity, exploitability & CVEs, top assets, tool mix, coverage, command tempo, timeline, operators, audit integrity. | [06](06-overview-tab.md) |
| **Operators** | management | Invite an operator (issue a join token), the roster with grant/revoke, assign work, and the deconfliction map. | [07](07-operators-tab.md) |
| **Coverage** | who's-on-what | A coverage ring, per-operator progress bars, priority gaps, and an all-assets grid with a filter. | [08](08-coverage-tab.md) |
| **Assets** | triage grid | Every asset as a triage row (priority, tech, CVEs, KEV, assigned operators), multi-select bulk-assign, and a per-asset detail modal with scan output and the operator commands run against the asset. | [09](09-assets-tab.md) |
| **Audit** | operator command log | Every command each operator ran, synced from their local Hannibal audit log and grouped per operator, each with a verified or tampered badge; blocked and failed commands are flagged. | [15](15-audit-chain.md) |

Switching tabs lazy-loads that tab's data: Operators loads the roster and assignments, Coverage builds its who's-on-what map, Assets fetches the grid, Audit pulls the per-operator command log. Only Overview is loaded on first paint.

## Polling and live state

The board fetches `/v1/metrics?engagement_id=…` every 8 seconds. Two details make that smooth:

- **Change detection**: it compares the raw response to the last one and re-renders only on a difference, so your scroll position and focus survive the poll.
- **Sequence guarding**: an in-flight request for the old engagement is superseded when you switch engagements, so a slow response can't overwrite the new board.

The live indicator reads **Live** when polling succeeds, **Paused**/**Offline** when it can't reach the server.

## Data, not documents

Every number on the board comes from the metrics rollup (`core.metrics.compute_metrics`) over the engagement's findings, command log, assignments, and an audit-chain verification. The dashboard renders that dict; it holds no state of its own beyond your browser-local [Settings](11-settings.md).

## Tips & gotchas

- **One engagement at a time.** The board is always scoped to the picked engagement. "Where did my findings go?" is almost always the wrong engagement selected.
- **8-second cadence.** New pushes appear within a poll cycle; there is no manual refresh button because you rarely need one.
- **Chrome is ciphered, data is not.** All-caps interface labels are rendered in a Greek-letterform cipher for brand flavor; actual finding data is never transformed.

---
**Related:** [06. Overview tab](06-overview-tab.md), [11. Settings](11-settings.md), [14. Security model](14-security-model.md)
