// Tiny app-wide pub/sub so a change made in one tab (saving an OSINT API key,
// toggling a tool, …) can nudge other tabs to re-fetch their derived state without
// a full browser refresh. Kept deliberately minimal — one EventTarget, string names.
import { useEffect, useRef } from 'react';

export type AppEvent =
  | 'osint-credentials-changed'   // an OSINT API key was saved (grey-out / configured flags move)
  | 'tools-changed'               // a tool's global enabled state changed
  | 'start-tour'                  // request to (re)launch the guided tour
  | 'replay-intro';               // request to replay the intro splash in place

const bus = new EventTarget();

export function emitAppEvent(name: AppEvent): void {
  bus.dispatchEvent(new Event(name));
}

/** Subscribe imperatively; returns an unsubscribe fn (drop into a useEffect return). */
export function onAppEvent(name: AppEvent, handler: () => void): () => void {
  bus.addEventListener(name, handler);
  return () => bus.removeEventListener(name, handler);
}

/** React hook: run `handler` whenever `name` fires. The latest handler is always
 *  invoked (via a ref), so callers don't need to memoize it to keep a stable sub. */
export function useAppEvent(name: AppEvent, handler: () => void): void {
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => onAppEvent(name, () => ref.current()), [name]);
}
