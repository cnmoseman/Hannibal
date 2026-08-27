// Client-side engagement metadata: pins, archives, and saved templates.
// Kept in localStorage so we don't need backend schema changes for these QOL bits.
import type { Scope } from './types';

const PIN_KEY = 'redteam.pinned';
const ARCH_KEY = 'redteam.archived';
const TPL_KEY = 'redteam.templates';
const ORDER_KEY = 'redteam.engOrder';

function loadSet(key: string): Set<string> {
  try { const v = JSON.parse(localStorage.getItem(key) || '[]'); return new Set(Array.isArray(v) ? v : []); }
  catch { return new Set(); }
}
function saveSet(key: string, s: Set<string>) {
  try { localStorage.setItem(key, JSON.stringify([...s])); } catch { /* ignore */ }
}

export const loadPinned = () => loadSet(PIN_KEY);
export const savePinned = (s: Set<string>) => saveSet(PIN_KEY, s);
export const loadArchived = () => loadSet(ARCH_KEY);
export const saveArchived = (s: Set<string>) => saveSet(ARCH_KEY, s);

// Manual drag-and-drop ordering: an explicit list of engagement ids.
export function loadOrder(): string[] {
  try { const v = JSON.parse(localStorage.getItem(ORDER_KEY) || '[]'); return Array.isArray(v) ? v : []; }
  catch { return []; }
}
export function saveOrder(ids: string[]) {
  try { localStorage.setItem(ORDER_KEY, JSON.stringify(ids)); } catch { /* ignore */ }
}

// ── Templates ────────────────────────────────────────────────────────────────
export interface EngTemplate {
  id: string;
  name: string;                 // template name (what the user calls it)
  engagement_type: string;
  brief?: string;
  ips: string[];
  domains: string[];
  cidrs: string[];
  phase: string;
  tools: string[];
  auto_config?: Scope['auto_config'];
}

// Templates are now HC-local server-side (data/engagement_templates.json) so a saved preset
// survives a browser-cache clear and isn't trapped in one browser (audit U7, option A). Pins /
// order / archived stay localStorage above — per-browser view state, not portable presets. The
// three functions are async now; any legacy localStorage templates migrate up on first load.
const TPL_URL = '/api/templates';
const TPL_MAX = 200;   // mirrors the server cap so a read-modify-write never PUTs an over-cap list

// Serialize every read-modify-write (add/remove/migrate) through one promise chain: each does
// GET → mutate → PUT, so overlapping mutations (e.g. a fast delete during an in-flight save)
// can't each build on the same stale read and clobber one another (review finding).
let _tplChain: Promise<unknown> = Promise.resolve();
function _serialize<T>(fn: () => Promise<T>): Promise<T> {
  const next = _tplChain.then(fn, fn);
  _tplChain = next.catch(() => {});   // a failed op must not poison the chain for the next
  return next;
}

async function fetchTemplates(): Promise<EngTemplate[]> {
  const r = await fetch(TPL_URL);
  if (!r.ok) throw new Error(`templates GET ${r.status}`);
  const v = await r.json();
  return Array.isArray(v) ? v : [];
}
async function putTemplates(list: EngTemplate[]): Promise<EngTemplate[]> {
  const r = await fetch(TPL_URL, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(list),
  });
  if (!r.ok) throw new Error(`templates PUT ${r.status}`);
  const v = await r.json();
  return Array.isArray(v) ? v : list;
}

export function loadTemplates(): Promise<EngTemplate[]> {
  return _serialize(async () => {
    const server = await fetchTemplates();
    // One-time migration: fold any legacy browser-local templates into the server store, then
    // clear the local copy so it happens exactly once (server wins on a same-name collision).
    let legacy: EngTemplate[] = [];
    try { const v = JSON.parse(localStorage.getItem(TPL_KEY) || '[]'); legacy = Array.isArray(v) ? v : []; }
    catch { legacy = []; }
    if (!legacy.length) return server;
    try {
      const names = new Set(server.map(t => t.name));
      // Cap the merged list to the server max so an over-cap merge can't 413 forever and wedge
      // the migration (which would leave localStorage uncleared and legacy presets invisible).
      const merged = [...server, ...legacy.filter(t => !names.has(t.name))].slice(0, TPL_MAX);
      const saved = await putTemplates(merged);
      try { localStorage.removeItem(TPL_KEY); } catch { /* ignore */ }
      return saved;
    } catch { return server; }   // transient failure: keep legacy in localStorage, retry next mount
  });
}
export function addTemplate(t: EngTemplate): Promise<EngTemplate[]> {
  return _serialize(async () => {
    const list = (await fetchTemplates()).filter(x => x.name !== t.name); // overwrite same-name
    return putTemplates([t, ...list].slice(0, TPL_MAX));
  });
}
export function removeTemplate(id: string): Promise<EngTemplate[]> {
  return _serialize(async () => {
    const list = (await fetchTemplates()).filter(x => x.id !== id);
    return putTemplates(list);
  });
}
