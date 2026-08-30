# Keyboard & command palette

> [Documentation](README.md) / Keyboard & command palette

**What it is.** Hannibal is built to be driven without leaving the keyboard. A command palette jumps to any tab or global toggle, and a small set of global shortcuts switches tabs, opens search, and closes the audit log. This page lists everything and how it behaves.

## The command palette (Ctrl/Cmd+K)

Press **Ctrl+K** (or **Cmd+K** on macOS) to open the palette from anywhere. It is a single fuzzy-searchable list of every action Hannibal exposes globally: tab switches plus the layout and appearance toggles.

1. Press **Ctrl/Cmd+K**. The palette opens centered over the app and focuses its search box.
2. Type to filter. Matching is a forgiving subsequence search: the characters you type must appear *in order* in an action's label or keywords, but not adjacently, so `gos` finds "Go to OSINT" and `dark` finds "Switch to dark mode".
3. Move the selection with the up and down arrow keys.
4. Press **Enter** to run the highlighted action, or click it.
5. Press **Esc** (or click outside the panel) to dismiss without running anything.

> [!NOTE]
> Ctrl/Cmd+K works even while you are typing in a text field: it is the one shortcut that fires regardless of focus. Pressing it again while the palette is open closes it (it toggles).

### What's in the palette

The palette is assembled from the live app state, so the exact list reflects your current layout:

| Action | What it does |
|---|---|
| **Go to <tab>** | Switches the center panel to that tab. Each carries its `Alt+N` shortcut as a hint. One entry per visible tab. |
| **Show / Hide audit log** | Toggles the right-hand audit panel. Label flips to match the current state. |
| **Show / Hide engagements panel** | Collapses or expands the left engagements rail. |
| **Switch to dark / light / beige mode** | Changes the appearance mode. Only the modes you are *not* currently in appear. |
| **Reset panel widths** | Restores the left and right panels to their default widths and expands the left rail. |

If the hidden **Autopilot** tab is enabled (see [Autonomous mode](16-autonomous-mode.md)), a "Go to Autopilot" action appears too.

## Global keyboard shortcuts

These fire anywhere in the app. Tab switches and the palette work even while a field is focused; the search and audit-close shortcuts are suppressed while you are typing so they don't fight your input.

| Shortcut | Action |
|---|---|
| **Ctrl/Cmd+K** | Toggle the command palette. |
| **Alt+1** … **Alt+8** | Jump straight to a tab by position (see the mapping below). |
| **/** | Focus the search box in the active tab, if it has one. |
| **Esc** | Close the audit log (when it is open). |

### Alt+number tab mapping

The number keys map to tabs by their left-to-right order. **Alt+1** is the first tab and **Alt+8** is the eighth (Report). The **Team Server** and **Settings** tabs sit past position 8, so they have no Alt shortcut — reach them from the palette:

| Key | Tab |
|---|---|
| Alt+1 | ĦΔΠΠΙΒΔŁ (Chat) |
| Alt+2 | Commands |
| Alt+3 | OSINT |
| Alt+4 | Active |
| Alt+5 | Surus |
| Alt+6 | Parser |
| Alt+7 | Tools |
| Alt+8 | Report |

> [!NOTE]
> Hannibal uses **Alt**+number rather than Ctrl/Cmd+number because browsers reserve Ctrl/Cmd+1..9 for switching browser tabs. The mapping is also keyboard-layout-independent: it reads the physical `Digit1` through `Digit8` keys, so it works even on layouts where Alt remaps the character. There is no Alt shortcut for the Team Server, Settings, or hidden Autopilot tabs; reach them from the palette instead.

## Layout: resizable and collapsible panels

The three-column layout is adjustable, and your adjustments persist across reloads:

- **Resize** the left (engagements) and right (audit) panels by dragging their inner edge. Widths are clamped to sensible minimums and maximums.
- **Double-click** a resize handle to reset that panel to its default width.
- **Collapse** the left rail to a thin strip with the collapse toggle in the engagements panel header (or the "Hide engagements panel" palette action). Click the rail to expand it again.
- **Reset everything** with the palette's "Reset panel widths" action.

The active tab, active engagement, panel widths, and left-collapse state are all saved to the browser's local storage, so a reload returns you to exactly where you were.

## Tips & gotchas

- The **/** search shortcut only does something on tabs that have a search box, and only when you are not already typing in a field. On a tab with no search box it does nothing.
- **Esc** is scoped: it closes the audit log when open, but it does not close tabs or the app. Inside the command palette, Esc dismisses the palette.
- Screenshots and long-running scans don't interrupt shortcuts: the key handler runs in the capture phase so nothing downstream can swallow a shortcut first.
- Appearance modes (dark / light / beige) are separate from color **themes**: the palette switches modes; the theme picker lives in [Settings](13-settings.md).

> _Screenshot pending: the command palette open with a filtered action list._

---
**Related:** [01. Overview](01-overview.md), [13. Settings](13-settings.md), [16. Autonomous mode](16-autonomous-mode.md)
