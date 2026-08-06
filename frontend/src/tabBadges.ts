// Global per-tab notification badges — e.g. an OSINT scan finishing while you're
// on another tab. Tiny pub/sub so any panel can bump and the tab bar can render.
let badges: Record<string, number> = {};
const listeners = new Set<() => void>();
function emit() { for (const l of listeners) l(); }

export function subscribeBadges(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
// Stable snapshot: `badges` is only reassigned on change (required by useSyncExternalStore).
export function getBadges(): Record<string, number> { return badges; }

export function bumpBadge(tab: string) {
  badges = { ...badges, [tab]: (badges[tab] ?? 0) + 1 };
  emit();
}
export function clearBadge(tab: string) {
  if (badges[tab]) { badges = { ...badges, [tab]: 0 }; emit(); }
}
