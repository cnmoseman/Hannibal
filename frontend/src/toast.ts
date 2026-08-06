// Global toast store — tiny pub/sub so any component can raise a toast without
// context wiring. Render <ToastHost/> once (in App) to display them.
export type ToastKind = 'success' | 'error' | 'info';
export interface ToastAction { label: string; onClick: () => void; }
export interface ToastItem { id: number; kind: ToastKind; msg: string; action?: ToastAction; leaving?: boolean; }
interface ToastOpts { action?: ToastAction; ttl?: number; }

let items: ToastItem[] = [];
const listeners = new Set<() => void>();
let seq = 1;

function emit() { for (const l of listeners) l(); }

export function subscribeToasts(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}

// Stable snapshot: `items` is only reassigned on change, so the reference is
// constant between renders when nothing changed (required by useSyncExternalStore).
export function getToastsSnapshot(): ToastItem[] { return items; }

// Two-phase dismiss: flag the toast as `leaving` so it can play its exit animation, then
// drop it from the store once the animation has run. Guards a double dismiss (ttl + click).
export function dismissToast(id: number) {
  const t = items.find(x => x.id === id);
  if (!t || t.leaving) return;
  items = items.map(x => (x.id === id ? { ...x, leaving: true } : x));
  emit();
  window.setTimeout(() => { items = items.filter(x => x.id !== id); emit(); }, 180);
}

// Update an existing toast in place (id from pushToast). Used for a single long-running
// progress toast so repeated updates don't spawn a stack of toasts. Pass ttl to (re)arm an
// auto-dismiss — e.g. push with {ttl:0} while in progress, then updateToast(id,{ttl:7000}) on done.
export function updateToast(id: number, patch: { kind?: ToastKind; msg?: string; ttl?: number }) {
  const cur = items.find(x => x.id === id);
  if (!cur || cur.leaving) return;
  items = items.map(x => (x.id === id
    ? { ...x, ...(patch.kind ? { kind: patch.kind } : {}), ...(patch.msg !== undefined ? { msg: patch.msg } : {}) }
    : x));
  emit();
  if (patch.ttl && patch.ttl > 0) window.setTimeout(() => dismissToast(id), patch.ttl);
}

export function pushToast(kind: ToastKind, msg: string, opts?: ToastOpts): number {
  const id = seq++;
  items = [...items, { id, kind, msg, action: opts?.action }];
  emit();
  const ttl = opts?.ttl ?? 7000;
  if (ttl > 0) window.setTimeout(() => dismissToast(id), ttl);
  return id;
}

export const toast = {
  success: (msg: string, opts?: ToastOpts) => pushToast('success', msg, opts),
  error: (msg: string, opts?: ToastOpts) => pushToast('error', msg, opts),
  info: (msg: string, opts?: ToastOpts) => pushToast('info', msg, opts),
};

// Console diagnostic hook: run `hannibalToast.success('hi', {ttl: 6000})` to
// test the toast pipeline + duration independently of any feature.
if (typeof window !== 'undefined') (window as unknown as { hannibalToast: typeof toast }).hannibalToast = toast;
