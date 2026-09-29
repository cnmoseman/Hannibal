// Pure session-collection logic for the Commands tab. CommandPane holds an array
// of independent command sessions ("tabs") per engagement — each with its own
// draft input, output history, filter and wrap state — instead of one shared
// input + outputs[]. This module owns the fiddly parts (add / close / active
// selection, title derivation, rename) so they can be unit-tested without React;
// all IO (command streaming) stays in the component. Persistence keys a whole
// SessionSet per engagement, mirroring CommandPane's old per-engagement Map.
//
// Ids and default labels come from the set's own `seq` counter (not a module
// global), so building a set is a pure function of its input — no side effect
// during render, which means React StrictMode's double-invoke can't burn ids and
// the first tab is always "Command 1".

export type OutputStatus = 'running' | 'done' | 'blocked' | 'halted';

export interface OutputEntry {
  id: number;
  command: string;
  lines: string[];
  status: OutputStatus;
}

export interface CmdSession {
  id: number;              // stable tab id (React key + stream/abort routing), unique within the set
  title: string;           // tab label
  custom: boolean;         // operator renamed it → don't auto-rename it on run
  command: string;         // draft input for this tab
  outputs: OutputEntry[];  // this tab's command history
  search: string;          // per-tab output filter
  noWrap: number[];        // entry ids rendered without soft-wrap (exceptions to the pre-wrap default)
  collapsed: number[];     // entry ids whose output is folded away (command line stays visible)
}

// Pane arrangements the operator can pick. `single` is the classic one-pane view
// (the tab strip switches sessions); the others tile several sessions at once.
export type LayoutKey = 'single' | 'duo' | 'stack' | 'quad';
export const LAYOUT_PANES: Record<LayoutKey, number> = { single: 1, duo: 2, stack: 2, quad: 4 };
export const paneCountOf = (set: SessionSet): number => LAYOUT_PANES[set.layout];

export interface SessionSet {
  sessions: CmdSession[];  // the tab strip — a stable order that focusing never reshuffles
  paneIds: number[];       // which sessions occupy panes (≤ paneCount), in pane order
  activeId: number;        // the focused session (always one of paneIds)
  seq: number;             // next id / default-label number
  layout: LayoutKey;       // how the open sessions are tiled
}

// Recompute which sessions occupy panes for a layout: keep the still-valid current
// panes, guarantee the focused session is shown, then fill any spare slots from the
// strip in order. The strip order (`sessions`) is never touched — panes are a
// separate viewport onto it, so exposing a hidden tab can't reshuffle the strip.
function resolvePanes(sessions: CmdSession[], paneIds: number[], activeId: number, n: number): number[] {
  const ids = sessions.map(s => s.id);
  const has = new Set(ids);
  let panes = Array.from(new Set(paneIds.filter(id => has.has(id)))).slice(0, n);
  if (!panes.includes(activeId) && has.has(activeId)) {
    if (panes.length < n) panes.push(activeId);
    else panes[panes.length - 1] = activeId;
  }
  for (const id of ids) {
    if (panes.length >= n) break;
    if (!panes.includes(id)) panes.push(id);
  }
  return panes;
}

const defaultTitle = (n: number): string => `Command ${n}`;

function makeSession(n: number): CmdSession {
  return { id: n, title: defaultTitle(n), custom: false, command: '', outputs: [], search: '', noWrap: [], collapsed: [] };
}

// A brand-new set with a single empty "Command 1" tab — the state for a fresh
// engagement or after the last tab is closed.
export function initialSet(): SessionSet {
  return { sessions: [makeSession(1)], paneIds: [1], activeId: 1, seq: 2, layout: 'single' };
}

// The sessions currently shown as panes, in pane order.
export function visibleSessions(set: SessionSet): CmdSession[] {
  const byId = new Map(set.sessions.map(s => [s.id, s]));
  return set.paneIds.map(id => byId.get(id)).filter((s): s is CmdSession => !!s);
}

// Focus a session. If it already occupies a pane, just move the active marker;
// otherwise load it into the currently-focused pane's slot — the strip order is
// untouched, so clicking a tab never reshuffles the strip.
export function focusSession(set: SessionSet, id: number): SessionSet {
  if (set.activeId === id) return set;   // already focused — return the same ref so React bails
  if (!set.sessions.some(s => s.id === id)) return set;
  if (set.paneIds.includes(id)) return { ...set, activeId: id };
  const paneIds = set.paneIds.slice();
  const slot = paneIds.indexOf(set.activeId);
  if (slot >= 0) paneIds[slot] = id;
  else if (paneIds.length) paneIds[paneIds.length - 1] = id;
  else paneIds.push(id);
  return { ...set, paneIds, activeId: id };
}

// Switch the pane arrangement, re-resolving which sessions are shown.
export function setLayout(set: SessionSet, layout: LayoutKey): SessionSet {
  return { ...set, layout, paneIds: resolvePanes(set.sessions, set.paneIds, set.activeId, LAYOUT_PANES[layout]) };
}

// First whitespace-delimited token of a command, basename-only and length-capped,
// used as the tab label so a running tab reads "nmap" / "gobuster" rather than a
// bare number. Returns '' for blank input (callers keep the previous title then).
export function deriveTitle(cmd: string): string {
  const first = cmd.trim().split(/\s+/)[0] ?? '';
  if (!first) return '';
  const base = first.split(/[\\/]/).pop() || first;
  return base.length > 14 ? base.slice(0, 13) + '…' : base;
}

export const activeSession = (set: SessionSet): CmdSession | undefined =>
  set.sessions.find(s => s.id === set.activeId) ?? set.sessions[0];

export const isSessionRunning = (s: CmdSession): boolean =>
  s.outputs.some(e => e.status === 'running');

// Append a fresh empty tab (numbered from the set's counter) and focus it. It opens
// in its own pane when the layout has a free slot, otherwise takes the focused pane.
export function addSession(set: SessionSet): SessionSet {
  const s = makeSession(set.seq);
  const n = LAYOUT_PANES[set.layout];
  const paneIds = set.paneIds.slice();
  if (paneIds.length < n) paneIds.push(s.id);
  else {
    const slot = paneIds.indexOf(set.activeId);
    paneIds[slot >= 0 ? slot : paneIds.length - 1] = s.id;
  }
  return { ...set, sessions: [...set.sessions, s], seq: set.seq + 1, activeId: s.id, paneIds };
}

// Immutably patch one tab by id; a no-op if the id is gone.
export function updateSession(
  set: SessionSet,
  id: number,
  patch: (s: CmdSession) => CmdSession,
): SessionSet {
  return { ...set, sessions: set.sessions.map(s => (s.id === id ? patch(s) : s)) };
}

// Rename a tab. A non-blank title becomes the operator's own (custom = true, so a
// later run won't overwrite it); clearing it reverts to the default "Command N"
// label and re-enables auto-naming.
export function renameSession(set: SessionSet, id: number, rawTitle: string): SessionSet {
  const t = rawTitle.trim();
  return updateSession(set, id, s =>
    t ? { ...s, title: t, custom: true }
      : { ...s, title: defaultTitle(s.id), custom: false });
}

// Finalize every still-running output entry across all tabs. Used when leaving an
// engagement (its streams are aborted): a returning operator then sees a stopped
// entry with a note rather than a spinner for a stream that was detached — and may
// have since completed — on the backend. Returns the same reference when nothing ran.
export function finalizeRunning(set: SessionSet): SessionSet {
  let changed = false;
  const sessions = set.sessions.map(s => {
    if (!isSessionRunning(s)) return s;
    changed = true;
    return {
      ...s,
      outputs: s.outputs.map(e =>
        e.status === 'running'
          ? { ...e, status: 'halted' as const, lines: [...e.lines, '\n[DETACHED] Engagement changed; stream stopped.\n'] }
          : e),
    };
  });
  return changed ? { ...set, sessions } : set;
}

// Remove a tab, always leaving at least one alive: closing the last tab yields a
// fresh empty "Command 1". When the closed tab was active, focus its left
// neighbour (or the new first tab), so the active tab never dangles.
export function closeSession(set: SessionSet, closeId: number): SessionSet {
  const idx = set.sessions.findIndex(s => s.id === closeId);
  if (idx === -1) return set;
  const remaining = set.sessions.filter(s => s.id !== closeId);
  if (remaining.length === 0) {
    const fresh = initialSet();
    return { ...fresh, layout: set.layout, paneIds: resolvePanes(fresh.sessions, fresh.paneIds, fresh.activeId, LAYOUT_PANES[set.layout]) };
  }
  let { activeId } = set;
  if (closeId === activeId) activeId = remaining[Math.max(0, idx - 1)].id;
  const paneIds = resolvePanes(remaining, set.paneIds.filter(id => id !== closeId), activeId, LAYOUT_PANES[set.layout]);
  return { ...set, sessions: remaining, activeId, paneIds };
}
