// Pure session / tab / pane model (§3.1, §8). No React, no globals: every
// function returns a new SessionSet and preserves the identity of sessions it
// did not touch, so memoized panes skip re-rendering.

import { pushHistory } from "./history";

export type LayoutKey = "single" | "duo" | "stack" | "quad";
export type OutputStatus = "running" | "done" | "blocked" | "halted";

export interface OutputEntry {
  id: number;
  command: string;
  lines: string[]; // streamed chunks, joined for display
  status: OutputStatus;
  collapsed?: boolean;
  exitCode?: number | null;
  note?: string; // why it was blocked/halted
  startedAt?: number;
  endedAt?: number;
}

export interface Session {
  id: number;
  title: string;
  custom: boolean;
  command: string; // draft input
  outputs: OutputEntry[];
  history: string[];
  search: string;
  noWrap: number[];
}

export interface SessionSet {
  sessions: Session[];
  paneIds: number[];
  activeId: number;
  seq: number;
  layout: LayoutKey;
}

export const LAYOUTS: Record<LayoutKey, { panes: number; label: string }> = {
  single: { panes: 1, label: "Single" },
  duo: { panes: 2, label: "Side by side" },
  stack: { panes: 2, label: "Stacked" },
  quad: { panes: 4, label: "2 × 2 grid" },
};

export function paneCount(layout: LayoutKey): number {
  return LAYOUTS[layout].panes;
}

export const defaultTitle = (id: number) => `Console ${id}`;

export function createSession(id: number): Session {
  return { id, title: defaultTitle(id), custom: false, command: "", outputs: [], history: [], search: "", noWrap: [] };
}

export function createSessionSet(layout: LayoutKey = "single"): SessionSet {
  return { sessions: [createSession(1)], paneIds: [1], activeId: 1, seq: 2, layout };
}

export function getSession(set: SessionSet, id: number): Session | undefined {
  return set.sessions.find((s) => s.id === id);
}

/** Sessions currently tiled into view, in pane order. */
export function visibleSessions(set: SessionSet, maxPanes = paneCount(set.layout)): Session[] {
  const ids = set.paneIds.slice(0, maxPanes);
  if (!ids.includes(set.activeId)) ids.splice(Math.max(ids.length - 1, 0), 1, set.activeId);
  return ids.map((id) => getSession(set, id)).filter((s): s is Session => !!s);
}

/** Open a new tab and focus it. It fills an empty pane if one exists, else the focused pane. */
export function addSession(set: SessionSet): SessionSet {
  const id = set.seq;
  const session = createSession(id);
  const count = paneCount(set.layout);
  const paneIds = set.paneIds.length < count ? [...set.paneIds, id] : set.paneIds.map((p) => (p === set.activeId ? id : p));
  return { ...set, sessions: [...set.sessions, session], paneIds, activeId: id, seq: set.seq + 1 };
}

/** Close a tab. Never leaves zero tabs; a freed pane is refilled from hidden tabs in strip order. */
export function closeSession(set: SessionSet, id: number): SessionSet {
  const idx = set.sessions.findIndex((s) => s.id === id);
  if (idx < 0) return set;
  if (set.sessions.length === 1) {
    const fresh = createSession(set.seq);
    return { ...set, sessions: [fresh], paneIds: [fresh.id], activeId: fresh.id, seq: set.seq + 1 };
  }
  const sessions = set.sessions.filter((s) => s.id !== id);
  let paneIds = set.paneIds.filter((p) => p !== id);
  const count = paneCount(set.layout);
  if (set.paneIds.includes(id)) {
    const hidden = sessions.find((s) => !paneIds.includes(s.id));
    if (hidden && paneIds.length < count) {
      const slot = set.paneIds.indexOf(id);
      paneIds = [...paneIds.slice(0, slot), hidden.id, ...paneIds.slice(slot)];
    }
  }
  let activeId = set.activeId;
  if (activeId === id) {
    const slot = set.paneIds.indexOf(id);
    activeId = paneIds[Math.min(Math.max(slot, 0), paneIds.length - 1)] ?? sessions[Math.min(idx, sessions.length - 1)].id;
  }
  if (!paneIds.includes(activeId)) paneIds = [...paneIds, activeId].slice(-count);
  return { ...set, sessions, paneIds, activeId };
}

/** Rename a tab. A blank title reverts to the default label and re-enables auto naming. */
export function renameSession(set: SessionSet, id: number, title: string): SessionSet {
  const t = title.trim();
  return updateSession(set, id, (s) => (t ? { ...s, title: t.slice(0, 60), custom: true } : { ...s, title: defaultTitle(s.id), custom: false }));
}

/** Focus a tab. A hidden tab is loaded into the focused pane; the strip order never changes. */
export function focusSession(set: SessionSet, id: number): SessionSet {
  if (!getSession(set, id) || set.activeId === id) return set;
  const visible = set.paneIds.slice(0, paneCount(set.layout));
  if (visible.includes(id)) return { ...set, activeId: id };
  const paneIds = set.paneIds.map((p) => (p === set.activeId ? id : p));
  return { ...set, paneIds, activeId: id };
}

/** Change layout: grow by tiling hidden tabs in strip order; shrink keeping the focused tab in view. */
export function setLayout(set: SessionSet, layout: LayoutKey): SessionSet {
  const count = paneCount(layout);
  let paneIds = set.paneIds.slice(0, paneCount(set.layout));
  if (paneIds.length > count) {
    const keep = paneIds.filter((p) => p !== set.activeId).slice(0, count - 1);
    const at = Math.min(paneIds.indexOf(set.activeId), count - 1);
    keep.splice(at, 0, set.activeId);
    paneIds = keep;
  } else {
    for (const s of set.sessions) {
      if (paneIds.length >= count) break;
      if (!paneIds.includes(s.id)) paneIds = [...paneIds, s.id];
    }
  }
  return { ...set, layout, paneIds };
}

/** Apply `fn` to one session, keeping the set (and other sessions) identical when nothing changed. */
export function updateSession(set: SessionSet, id: number, fn: (s: Session) => Session): SessionSet {
  let changed = false;
  const sessions = set.sessions.map((s) => {
    if (s.id !== id) return s;
    const next = fn(s);
    if (next !== s) changed = true;
    return next;
  });
  return changed ? { ...set, sessions } : set;
}

/** Mark still-running entries as halted (used when leaving a project). */
export function finalize(set: SessionSet, note = "stopped when leaving the project"): SessionSet {
  const now = Date.now();
  let changed = false;
  const sessions = set.sessions.map((s) => {
    if (!s.outputs.some((o) => o.status === "running")) return s;
    changed = true;
    return { ...s, outputs: s.outputs.map((o) => (o.status === "running" ? { ...o, status: "halted" as const, note, endedAt: now } : o)) };
  });
  return changed ? { ...set, sessions } : set;
}

// ---- per-session helpers -------------------------------------------------

export const setDraft = (set: SessionSet, id: number, command: string) => updateSession(set, id, (s) => (s.command === command ? s : { ...s, command }));

export const setSearch = (set: SessionSet, id: number, search: string) => updateSession(set, id, (s) => (s.search === search ? s : { ...s, search }));

export const recordHistory = (set: SessionSet, id: number, command: string) =>
  updateSession(set, id, (s) => {
    const history = pushHistory(s.history, command);
    return history === s.history ? s : { ...s, history };
  });

export function nextEntryId(s: Session): number {
  return s.outputs.reduce((m, o) => Math.max(m, o.id), 0) + 1;
}

/** Append a running entry for `command`; returns the new set and the entry id. */
export function startEntry(set: SessionSet, id: number, command: string): { set: SessionSet; entryId: number } {
  const s = getSession(set, id);
  if (!s) return { set, entryId: -1 };
  const entryId = nextEntryId(s);
  const entry: OutputEntry = { id: entryId, command, lines: [], status: "running", startedAt: Date.now() };
  return { set: updateSession(set, id, (x) => ({ ...x, outputs: [...x.outputs, entry] })), entryId };
}

export function updateEntry(set: SessionSet, id: number, entryId: number, fn: (e: OutputEntry) => OutputEntry): SessionSet {
  return updateSession(set, id, (s) => {
    let changed = false;
    const outputs = s.outputs.map((o) => {
      if (o.id !== entryId) return o;
      const n = fn(o);
      if (n !== o) changed = true;
      return n;
    });
    return changed ? { ...s, outputs } : s;
  });
}

export const appendOutput = (set: SessionSet, id: number, entryId: number, text: string) =>
  text ? updateEntry(set, id, entryId, (e) => ({ ...e, lines: [...e.lines, text] })) : set;

export const toggleCollapse = (set: SessionSet, id: number, entryId: number) => updateEntry(set, id, entryId, (e) => ({ ...e, collapsed: !e.collapsed }));

export const toggleWrap = (set: SessionSet, id: number, entryId: number) =>
  updateSession(set, id, (s) => ({ ...s, noWrap: s.noWrap.includes(entryId) ? s.noWrap.filter((n) => n !== entryId) : [...s.noWrap, entryId] }));

/** Clear finished output; running entries stay so their streams have somewhere to land. */
export const clearOutputs = (set: SessionSet, id: number) =>
  updateSession(set, id, (s) => {
    const outputs = s.outputs.filter((o) => o.status === "running");
    return { ...s, outputs, noWrap: s.noWrap.filter((n) => outputs.some((o) => o.id === n)) };
  });

/** Auto-title an un-renamed tab after the first command it runs. */
export const autoTitle = (set: SessionSet, id: number, command: string) =>
  updateSession(set, id, (s) => {
    if (s.custom) return s;
    const word = command.trim().split(/\s+/).filter((w) => w !== "sudo")[0];
    const title = word ? `${word} · ${s.id}` : defaultTitle(s.id);
    return title === s.title ? s : { ...s, title };
  });
