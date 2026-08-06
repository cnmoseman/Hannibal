// Cross-tab "pivot" bus: send a discovered host from one tab (e.g. an OSINT
// finding) over to the Commands tab — prefilling a scan command — while the app
// also folds the host into the active engagement's scope. Panels stay mounted
// (visibility-toggled), so subscribers receive pivots live regardless of which
// tab is showing. Tiny pub/sub, same shape as tabBadges / scanManager.

export interface PivotEvent { host: string; command: string; }

const listeners = new Set<(e: PivotEvent) => void>();

// Default scan command for a host — mirrors the Commands tab placeholder.
export function scanCommandFor(host: string): string {
  return `nmap -sV ${host}`;
}

export function pivotHost(host: string): void {
  const h = host.trim();
  if (!h) return;
  const e: PivotEvent = { host: h, command: scanCommandFor(h) };
  for (const l of listeners) l(e);
}

export function onPivot(l: (e: PivotEvent) => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
