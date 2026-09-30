// Command history (§5.1): a capped ring, most-recent last, with prefix-filtered
// Up/Down navigation. Pure — the input line keeps the nav state.

export const HISTORY_CAP = 500;

export function pushHistory(history: string[], command: string, cap = HISTORY_CAP): string[] {
  const c = command.trim();
  if (!c || history[history.length - 1] === c) return history;
  const next = [...history, c];
  return next.length > cap ? next.slice(next.length - cap) : next;
}

export interface HistoryNav {
  index: number | null; // position in history, null = editing the draft
  prefix: string; // filter captured when navigation started
  draft: string; // what the user had typed before navigating
}

export const idleNav: HistoryNav = { index: null, prefix: "", draft: "" };

/**
 * Step through history. `dir` -1 = older (Up), +1 = newer (Down).
 * Returns the new nav state and the value to show, or null when there is nowhere to go.
 */
export function historyStep(history: string[], nav: HistoryNav, input: string, dir: -1 | 1): { nav: HistoryNav; value: string } | null {
  const start = nav.index === null ? { index: null, prefix: input, draft: input } : nav;
  const matches = (h: string) => h.startsWith(start.prefix) && h !== start.prefix;
  if (dir === -1) {
    const from = start.index === null ? history.length - 1 : start.index - 1;
    for (let i = from; i >= 0; i--) {
      // Skip consecutive values equal to what is already shown.
      if (matches(history[i]) && history[i] !== input) return { nav: { ...start, index: i }, value: history[i] };
    }
    return null;
  }
  if (start.index === null) return null;
  for (let i = start.index + 1; i < history.length; i++) {
    if (matches(history[i]) && history[i] !== input) return { nav: { ...start, index: i }, value: history[i] };
  }
  return { nav: idleNav, value: start.draft };
}

/** Merge session + project history, newest first, without duplicates. */
export function mergeHistories(...lists: string[][]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of lists) {
    for (let i = list.length - 1; i >= 0; i--) {
      if (!seen.has(list[i])) {
        seen.add(list[i]);
        out.push(list[i]);
      }
    }
  }
  return out;
}
