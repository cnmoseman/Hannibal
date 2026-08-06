// Persisted visibility of the Hannibal side-panel co-pilot (the opt-in right dock
// available on every tab). Off by default; the single boolean is the one source of
// truth driven by three affordances — the ✦ header button, the panel's own ›
// collapse handle, and the Settings → Appearance row — and it survives reloads, so
// "start open/collapsed" is simply "however you left it". Pub/sub over a module var
// + localStorage, mirroring chime.ts; consumed via useSyncExternalStore.

const KEY = 'hannibal.sidepanel';   // '1' = shown, anything else = hidden (default)

let open: boolean = (() => {
  try { return localStorage.getItem(KEY) === '1'; } catch { return false; }
})();

const listeners = new Set<() => void>();

export function subscribeSidePanel(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}

export function isSidePanelOpen(): boolean { return open; }

export function setSidePanelOpen(v: boolean): void {
  if (v === open) return;
  open = v;
  try { localStorage.setItem(KEY, v ? '1' : '0'); } catch { /* ignore */ }
  for (const l of Array.from(listeners)) l();
}

export function toggleSidePanel(): void { setSidePanelOpen(!open); }
