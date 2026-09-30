// In-memory store: one SessionSet per project (§3.1). Updates apply pure
// functions synchronously, so callers can read the result immediately.

import { useSyncExternalStore } from "react";
import { type SessionSet, createSessionSet } from "./sessionSet";

type Listener = () => void;

export class ConsoleStore {
  private sets = new Map<string, SessionSet>();
  private listeners = new Set<Listener>();

  get(projectId: string): SessionSet {
    let s = this.sets.get(projectId);
    if (!s) {
      s = createSessionSet();
      this.sets.set(projectId, s);
    }
    return s;
  }

  update(projectId: string, fn: (s: SessionSet) => SessionSet): SessionSet {
    const prev = this.get(projectId);
    const next = fn(prev);
    if (next !== prev) {
      this.sets.set(projectId, next);
      this.listeners.forEach((l) => l());
    }
    return next;
  }

  subscribe = (l: Listener) => {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  };
}

export function useSessionSet(store: ConsoleStore, projectId: string): SessionSet {
  return useSyncExternalStore(store.subscribe, () => store.get(projectId));
}
