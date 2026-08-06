// Global OSINT scan store — keyed by engagement id so a scan keeps running (and
// stays visible) when you switch engagements. The OSINTPanel renders the slot for
// the active engagement; the engagement sidebar shows a live light for any slot
// that is currently running. One shared instance, many concurrent scans.
import type { OsintDiff } from './api';

export type OsintMode = 'passive' | 'active' | 'both';
export interface FindingEvent { check: string; source: string; status: string; data: Record<string, unknown>; }
export interface NextStep { command: string; rationale: string; technique_id: string; }
export interface LogLine { kind: 'progress' | 'finding' | 'error' | 'info'; text: string; detail?: string; finding?: FindingEvent; }
export interface ScanParams { target: string; mode: OsintMode; darkweb: boolean; thSources: string[] | null; aiRecon?: boolean; useSerpapi?: boolean; companyName?: string; amass?: boolean; }

export interface ScanSlot {
  running: boolean;
  completed: boolean;
  log: LogLine[];
  nextSteps: NextStep[];
  diff: OsintDiff | null;
  runId: number | null;
  foundEmails: string[];
  last: ScanParams | null;  // params of the most recent scan, for one-click re-scan
}

const EMPTY: ScanSlot = {
  running: false, completed: false, log: [], nextSteps: [], diff: null, runId: null, foundEmails: [], last: null,
};

let slots: Record<string, ScanSlot> = {};
const stops: Record<string, () => void> = {};   // per-engagement stream aborters
const listeners = new Set<() => void>();
function emit() { for (const l of listeners) l(); }

export function subscribeScans(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
// Stable snapshot per id (slots[id] only changes on mutation; EMPTY is a constant).
export function getSlot(id: string | null | undefined): ScanSlot { return (id && slots[id]) || EMPTY; }
export function isScanning(id: string): boolean { return !!slots[id]?.running; }
// Stable-by-value snapshot of which engagements are scanning (for useSyncExternalStore).
export function scanningKey(): string {
  return Object.keys(slots).filter(k => slots[k].running).sort().join(',');
}

export function updateSlot(id: string, patch: Partial<ScanSlot> | ((s: ScanSlot) => Partial<ScanSlot>)) {
  const cur = slots[id] ?? EMPTY;
  const p = typeof patch === 'function' ? patch(cur) : patch;
  slots = { ...slots, [id]: { ...cur, ...p } };
  emit();
}
export function appendLog(id: string, line: LogLine) {
  const cur = slots[id] ?? EMPTY;
  slots = { ...slots, [id]: { ...cur, log: [...cur.log, line] } };
  emit();
}
// Begin a fresh scan slot (clears prior output, keeps it marked running).
export function beginScan(id: string, params: ScanParams) {
  slots = { ...slots, [id]: { ...EMPTY, running: true, last: params } };
  emit();
}
export function setStop(id: string, fn: (() => void) | null) {
  if (fn) stops[id] = fn; else delete stops[id];
}
export function stopScan(id: string) {
  stops[id]?.();
  delete stops[id];
  updateSlot(id, { running: false });
}
