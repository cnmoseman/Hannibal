// Per-viewer persistence in localStorage (project history, snippets, theme).
// Every access is guarded: storage can be unavailable and the app must still work.

import { HISTORY_CAP, pushHistory } from "../model/history";

function read<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage full or blocked: keep working in memory */
  }
}

const historyKey = (projectId: string) => `console.history.${projectId}`;
const snippetKey = (projectId: string) => `console.snippets.${projectId}`;

const projectHistoryCache = new Map<string, string[]>();

/** Project-wide command history; persists across restarts (§6.2). */
export function getProjectHistory(projectId: string): string[] {
  let h = projectHistoryCache.get(projectId);
  if (!h) {
    h = read<string[]>(historyKey(projectId), []).filter((x) => typeof x === "string");
    projectHistoryCache.set(projectId, h);
  }
  return h;
}

export function addProjectHistory(projectId: string, command: string) {
  const next = pushHistory(getProjectHistory(projectId), command, HISTORY_CAP * 4);
  projectHistoryCache.set(projectId, next);
  write(historyKey(projectId), next);
}

export interface Snippet {
  id: string;
  name: string;
  text: string;
}

export function getSnippets(projectId: string): Snippet[] {
  return read<Snippet[]>(snippetKey(projectId), []);
}

export function saveSnippet(projectId: string, name: string, text: string): Snippet[] {
  const next = [...getSnippets(projectId), { id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, name, text }];
  write(snippetKey(projectId), next);
  return next;
}

export function deleteSnippet(projectId: string, id: string): Snippet[] {
  const next = getSnippets(projectId).filter((s) => s.id !== id);
  write(snippetKey(projectId), next);
  return next;
}

export type Theme = "light" | "dark";

export function getTheme(): Theme | null {
  const t = read<string | null>("console.theme", null);
  return t === "light" || t === "dark" ? t : null;
}

export function setTheme(t: Theme) {
  write("console.theme", t);
}
