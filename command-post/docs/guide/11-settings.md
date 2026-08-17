# Settings

> [Documentation](README.md) / Settings

**What it is.** The dashboard's personalization panel, opened from the **gear** in the sub-bar. It holds three groups: **Appearance** (light/dark/beige mode and a 36-swatch accent palette), **Time & Locale** (date and clock format), and **Notifications** (desktop alerts on key changes). Everything here is **browser-local**: stored in `localStorage`, applied instantly, and sent to no server. Switching browsers or machines carries none of it, and none of it affects any operator or any data.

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

## Where it all lives

Every setting is a `localStorage` key under the `cp.*` namespace: `cp.mode`, `cp.beige`, `cp.accent`, `cp.datefmt`, `cp.timefmt`, `cp.notif`, and `cp.notif.{findings,kev,operators,coverage}`. There is no server round-trip and no account association; the panel is purely a rendering-side preference store.

## Tips & gotchas

- **Nothing here touches the server or operators.** Appearance, locale, and notifications are yours, in your browser, only.
- **Beige needs the Konami code.** If you can't find Beige in the mode picker, you haven't unlocked it yet.
- **Notifications need two yeses.** The browser must grant permission *and* the in-app toggle must be on. A blocked browser permission overrides the toggle.
- **Clearing site data resets everything.** Wiping `localStorage` returns the dashboard to dark / bronze-normal / ISO / 24-hour / notifications-off.

---
**Related:** [05. Dashboard tour](05-dashboard.md), [06. Overview tab](06-overview-tab.md)
