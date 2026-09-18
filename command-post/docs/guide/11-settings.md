# Settings

> [Documentation](README.md) / Settings

**What it is.** The dashboard's personalization panel, opened from the **gear** in the sub-bar. It holds five groups: **Appearance** (light/dark/beige mode and a 36-swatch accent palette), **Time & Locale** (date and clock format), **Notifications** (browser desktop alerts, plus lead-managed **server-push alerts** to Slack / webhook / email), **Lead account** (change your own dashboard username and password), and **Health** (live box status; see [Security model](14-security-model.md)). Appearance, Time & Locale, and the desktop half of Notifications are **browser-local**: stored in `localStorage`, applied instantly, and sent to no server, so switching browsers or machines carries none of them. The **server-push alerts**, **Lead account**, and **Health** groups are the exceptions: they read or write the server.

## Appearance

### Mode

Pick the neutral base palette: **Dark** (default), **Light**, or **Beige**, a warm parchment tone. Mode is independent of the accent color; it re-skins backgrounds, text, borders, and semantic colors by setting a `data-mode` attribute on the page. The choice is saved in `localStorage` under `cp.mode`.

> [!NOTE]
> **Beige is a hidden mode.** It only appears in the mode picker once unlocked with the Konami code (`↑ ↑ ↓ ↓ ← → ← → B A`) typed anywhere on the dashboard. Once unlocked (stored under `cp.beige`) the Beige button stays available. It is a bit of flavor, not a functional difference.

### Accent theme

The accent color drives every highlight, active tab, badge, and selected state. There are **12 antiquity hues**: Scarlet, Ember, Saffron, Laurel, Aegean, Lapis, Amethyst, Oxblood, **Bronze** (the default), Verdigris, Tyrian, and Steel. Each comes in a **light**, **normal**, and **dark** shade, for **36 swatches** in all, laid out as a grid of three shade rows across twelve hues. Pick one and it applies live: the page rebinds its accent CSS variables with no reload, and the active swatch is marked. The choice is saved under `cp.accent` (default `bronze-normal`).

The accent themes are the exact same palette the Hannibal Client ships, ported hue-for-hue and value-for-value, so a team's CP and HC can wear the same colors.

> [!NOTE]
> Accent text stays readable in every mode automatically. A derived `--accent-text` token blends the accent toward the current mode's text color, so a bright accent that would wash out on a light or beige background is darkened just for text. The swatches themselves keep their true color.

## Time & Locale

- **Date format**: choose `YYYY-MM-DD` (ISO, default), `MM/DD/YYYY`, `DD/MM/YYYY`, `Mon DD, YYYY`, or `DD Mon YYYY`. Saved under `cp.datefmt`.
- **Clock**: 24-hour (default) or 12-hour with AM/PM. Saved under `cp.timefmt`.

Changing either re-renders the visible timestamps immediately (the active tab reloads its data). The format applies everywhere the dashboard shows a time.

## Notifications

The Notifications group has two halves: **desktop notifications**, which are browser-local and only reach the machine you're sitting at, and **server-push alerts**, which the Command Post delivers itself and which every lead shares.

### Desktop notifications

Desktop notifications alert the lead to changes without watching the board. A **main toggle** (`cp.notif`, off by default) requests browser permission and enables the feature; four per-event checkboxes then control what fires:

| Event | Fires when | Key |
|---|---|---|
| **New findings pushed** | the total finding count rises | `cp.notif.findings` |
| **KEV detected** | the known-exploited count rises | `cp.notif.kev` |
| **Operator joined** | the operator count rises | `cp.notif.operators` |
| **Coverage changed** | the assigned-asset count rises | `cp.notif.coverage` |

Each event type defaults on (once the main toggle is enabled). Detection works by comparing each 8-second poll's metrics against the previous poll's, so notifications track real movement, not every refresh.

> [!NOTE]
> If the browser has **blocked** notifications for the site, the panel shows a "blocked: allow in site settings" message instead of the toggles. The browser's permission is the outer gate; the in-app toggle only works once permission is granted.

### Server-push alerts

Desktop notifications live in one browser; **server-push alerts** are box-wide and delivered by the Command Post itself, so every lead and every device gets them and they keep firing when no dashboard is open. The lead configures them here and they persist on the server (in the `cp_settings` table), separate from the browser-local desktop toggles above. Configuring them takes effect live, with no container restart.

Three backends, in any combination:

- **Webhook**: an `http(s)` URL the box POSTs a JSON `{event, text, payload}` to. Redirects are refused, so a collector that is later compromised can't bounce the request onto an internal target.
- **Slack**: an incoming-webhook URL; the box POSTs the Slack `{text}` shape.
- **Email (SMTP)**: host, port (587 by default), optional user and password, a from address, and a recipient. STARTTLS is attempted; a plain relay still works.

The **Events** checkboxes choose which changes fire: findings, KEV, operator-join, assignment, and coverage. Unchecking every box keeps the config but delivers nothing. Alerts are **enabled** the moment any backend is set: a URL, or an SMTP host plus a recipient.

- **Save** persists the config and hot-reloads the notifier.
- **Send test** delivers a test alert to every configured backend using the values in the form *right now*, so you can verify a URL before saving, and reports per-backend success or the error it hit.
- **Reset** removes the stored config and reverts to the box's env default (`COMMAND_POST_NOTIFY_*`, off on a stock box).

> [!NOTE]
> The SMTP password is write-only from the dashboard. The form never shows it back (only whether one is set), and leaving the field blank on a later save keeps the stored one. It rides the same database as the lead password hash; turn on [at-rest encryption](../deploy-aws.md#11-hardening-follow-ups-not-blocking) to cover it in exports.

## Lead account

The one group that is not browser-local. It changes your **own** lead login for the dashboard, so it posts to the server (`POST /admin/account`) instead of writing `localStorage`.

Enter a **new username**, a **new password** (with a confirmation), or both, then your **current password** to confirm, and Save. Leave a field blank to keep it. The rules: a username is 1 to 64 characters of letters, digits, and `. _ -`; a password is at least 14 characters; a username already taken by another lead is refused.

A successful change invalidates your current browser session, so the dashboard prompts you to sign in again with the new credentials. This is self-service for the signed-in lead only. It does not add or remove other lead accounts. See [Security model](14-security-model.md) for how lead auth works.

## Where it all lives

Every Appearance, Locale, and Notification setting is a `localStorage` key under the `cp.*` namespace: `cp.mode`, `cp.beige`, `cp.accent`, `cp.datefmt`, `cp.timefmt`, `cp.notif`, and `cp.notif.{findings,kev,operators,coverage}`. Those have no server round-trip. The **Lead account** group is the exception: it stores nothing locally and posts your change to the server.

## Tips & gotchas

- **Only Lead account touches the server.** Appearance, locale, and notifications are yours, in your browser, only. Changing your lead username or password is the one action here that reaches the server, and it affects only your own login.
- **Beige needs the Konami code.** If you can't find Beige in the mode picker, you haven't unlocked it yet.
- **Notifications need two yeses.** The browser must grant permission *and* the in-app toggle must be on. A blocked browser permission overrides the toggle.
- **Desktop vs. server-push.** Desktop notifications are yours, in this browser. Server-push alerts are the box's: configured once by the lead, shared across everyone, and firing even with no dashboard open. Use **Send test** to prove a backend works before you rely on it.
- **Clearing site data resets everything.** Wiping `localStorage` returns the dashboard to dark / bronze-normal / ISO / 24-hour / notifications-off.

---
**Related:** [05. Dashboard tour](05-dashboard.md), [06. Overview tab](06-overview-tab.md)
