// Pure session-collection logic for the Commands tab. CommandPane holds an array
// of independent command sessions ("tabs") per engagement — each with its own
// draft input, output history, filter and wrap state — instead of one shared
// input + outputs[]. This module owns the fiddly parts (add / close / active
// selection, title derivation) so they can be unit-tested without React; all IO
// (command streaming) stays in the component. Persistence keys a whole SessionSet
// per engagement, mirroring CommandPane's old per-engagement outputs Map.

export type OutputStatus = 'running' | 'done' | 'blocked' | 'halted';

export interface OutputEntry {
  id: number;
  command: string;
  lines: string[];
  status: OutputStatus;
}

export interface CmdSession {
  id: number;              // stable tab id (React key + stream/abort routing)
  title: string;           // tab label
  command: string;         // draft input for this tab
  outputs: OutputEntry[];  // this tab's command history
  search: string;          // per-tab output filter
  noWrap: number[];        // entry ids rendered without soft-wrap (exceptions to the pre-wrap default)
}

export interface SessionSet {
  sessions: CmdSession[];
  activeId: number;
}

// Monotonic tab-id source — module-level so ids never collide across engagements
// within a browser session (mirrors CommandPane's entry-id counter).
let _seq = 1;
export const nextSessionId = (): number => _seq++;
// test seam
export const __resetSeqForTest = (n = 1): void => { _seq = n; };

const defaultTitle = (id: number): string => `Command ${id}`;

export function newSession(): CmdSession {
  const id = nextSessionId();
  return { id, title: defaultTitle(id), command: '', outputs: [], search: '', noWrap: [] };
}

// A brand-new set with a single empty tab — the state for a fresh engagement or
// after the last tab is closed.
export function initialSet(): SessionSet {
  const s = newSession();
  return { sessions: [s], activeId: s.id };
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
  set.sessions.find(s => s.id === set.activeId);

export const isSessionRunning = (s: CmdSession): boolean =>
  s.outputs.some(e => e.status === 'running');

// Append a fresh empty tab and focus it.
export function addSession(set: SessionSet): SessionSet {
  const s = newSession();
  return { sessions: [...set.sessions, s], activeId: s.id };
}

// Immutably patch one tab by id; a no-op if the id is gone.
export function updateSession(
  set: SessionSet,
  id: number,
  patch: (s: CmdSession) => CmdSession,
): SessionSet {
  return { ...set, sessions: set.sessions.map(s => (s.id === id ? patch(s) : s)) };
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
// fresh empty one. When the closed tab was active, focus its left neighbour (or
// the new first tab), so the active tab never dangles.
export function closeSession(set: SessionSet, closeId: number): SessionSet {
  const idx = set.sessions.findIndex(s => s.id === closeId);
  if (idx === -1) return set;
  const remaining = set.sessions.filter(s => s.id !== closeId);
  if (remaining.length === 0) return initialSet();
  let { activeId } = set;
  if (closeId === activeId) activeId = remaining[Math.max(0, idx - 1)].id;
  return { sessions: remaining, activeId };
}
