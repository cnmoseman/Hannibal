// Per-finding triage metadata (star / false-positive / tags), kept client-side in
// localStorage so we avoid a backend schema change — same approach as
// engagementMeta. Keyed `${engagementId}:${findingId}`. Tiny pub/sub so the
// findings list re-renders via useSyncExternalStore.

export interface Triage { star: boolean; fp: boolean; tags: string[]; }
export const EMPTY_TRIAGE: Triage = { star: false, fp: false, tags: [] };

const KEY = 'redteam.findingTriage';
type Store = Record<string, Triage>;

function load(): Store {
  try { const v = JSON.parse(localStorage.getItem(KEY) || '{}'); return v && typeof v === 'object' ? v : {}; }
  catch { return {}; }
}

let store: Store = load();
const listeners = new Set<() => void>();
function persist() { try { localStorage.setItem(KEY, JSON.stringify(store)); } catch { /* ignore */ } }
function emit() { for (const l of listeners) l(); }

export function subscribeTriage(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
// Stable snapshot: `store` is only reassigned on mutation (required by useSyncExternalStore).
export function getTriageStore(): Store { return store; }

const k = (engId: string, id: number) => `${engId}:${id}`;
export function getTriage(engId: string, id: number): Triage { return store[k(engId, id)] ?? EMPTY_TRIAGE; }

function update(engId: string, id: number, patch: Partial<Triage>) {
  const key = k(engId, id);
  const cur = store[key] ?? EMPTY_TRIAGE;
  const next: Triage = { ...cur, ...patch };
  // Drop empty entries so the blob stays small.
  if (!next.star && !next.fp && next.tags.length === 0) {
    if (!(key in store)) return;
    const rest = { ...store }; delete rest[key]; store = rest;
  } else {
    store = { ...store, [key]: next };
  }
  persist(); emit();
}

export function toggleStar(engId: string, id: number) { update(engId, id, { star: !getTriage(engId, id).star }); }
export function toggleFp(engId: string, id: number) { update(engId, id, { fp: !getTriage(engId, id).fp }); }
export function setTags(engId: string, id: number, tags: string[]) {
  // Normalise: trim, drop empties, dedupe (case-insensitive), keep first-seen order.
  const seen = new Set<string>();
  const clean: string[] = [];
  for (const raw of tags) {
    const t = raw.trim();
    if (!t) continue;
    const lc = t.toLowerCase();
    if (seen.has(lc)) continue;
    seen.add(lc); clean.push(t);
  }
  update(engId, id, { tags: clean });
}
