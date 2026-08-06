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

export function loadTemplates(): EngTemplate[] {
  try { const v = JSON.parse(localStorage.getItem(TPL_KEY) || '[]'); return Array.isArray(v) ? v : []; }
  catch { return []; }
}
export function saveTemplates(list: EngTemplate[]) {
  try { localStorage.setItem(TPL_KEY, JSON.stringify(list)); } catch { /* ignore */ }
}
export function addTemplate(t: EngTemplate): EngTemplate[] {
  const list = loadTemplates().filter(x => x.name !== t.name); // overwrite same-name
  const next = [t, ...list];
  saveTemplates(next);
  return next;
}
export function removeTemplate(id: string): EngTemplate[] {
  const next = loadTemplates().filter(x => x.id !== id);
  saveTemplates(next);
  return next;
}
