// Named chat threads, persisted per engagement in localStorage. Today's chat keeps
// one in-memory conversation per engagement (lost on reload); threads let the operator
// keep several separate, named conversations and — as a side effect — survive reloads.
//
// Frontend-only by design: the backend is stateless per chat turn (it gets the message
// + context each turn), so threads live entirely client-side, mirroring engagementMeta.ts.
import type { ChatMessage } from './types';

export interface ChatThread {
  id: string;
  name: string;
  messages: ChatMessage[];
  createdAt: number;
  updatedAt: number;
}

const THREADS_KEY = 'redteam.chatThreads';       // { [engId]: ChatThread[] }
const ACTIVE_KEY = 'redteam.chatActiveThread';   // { [engId]: threadId }

function loadAll(): Record<string, ChatThread[]> {
  try { return JSON.parse(localStorage.getItem(THREADS_KEY) || '{}'); } catch { return {}; }
}
function saveAll(all: Record<string, ChatThread[]>): void {
  // On quota overflow we silently keep whatever is in memory — matches the old
  // in-memory-only behavior rather than throwing in the middle of a chat turn.
  try { localStorage.setItem(THREADS_KEY, JSON.stringify(all)); } catch { /* quota */ }
}
function loadActiveMap(): Record<string, string> {
  try { return JSON.parse(localStorage.getItem(ACTIVE_KEY) || '{}'); } catch { return {}; }
}
function saveActiveMap(m: Record<string, string>): void {
  try { localStorage.setItem(ACTIVE_KEY, JSON.stringify(m)); } catch { /* ignore */ }
}

let _seq = 0;
export function newThreadId(): string {
  return `t${Date.now().toString(36)}${(_seq++).toString(36)}`;
}

let _msgSeq = 0;
/** Stable per-message id. Mirrors newThreadId; monotonic within a session. */
export function newMsgId(): string {
  return `m${Date.now().toString(36)}${(_msgSeq++).toString(36)}`;
}

/**
 * Backfill id/ts on messages persisted before the message-id migration. A message
 * that already carries a string id is returned untouched (identity preserved so
 * React keys stay stable); only legacy id-less messages get a fresh id.
 */
function withIds(messages: ChatMessage[] | undefined): ChatMessage[] {
  if (!Array.isArray(messages)) return [];
  return messages.map(m =>
    m && typeof m.id === 'string'
      ? m
      : { ...m, id: newMsgId(), ts: (m as Partial<ChatMessage>)?.ts ?? Date.now() });
}

export function getThreads(engId: string): ChatThread[] {
  return (loadAll()[engId] ?? []).map(t => ({ ...t, messages: withIds(t.messages) }));
}

export function saveThreads(engId: string, threads: ChatThread[]): void {
  const all = loadAll();
  all[engId] = threads;
  saveAll(all);
}

export function getActiveThreadId(engId: string): string | null {
  return loadActiveMap()[engId] ?? null;
}

export function setActiveThreadId(engId: string, threadId: string): void {
  const m = loadActiveMap();
  m[engId] = threadId;
  saveActiveMap(m);
}

/** Create a thread, prepend it to the engagement's list, and make it active. */
export function createThread(engId: string, name = 'New thread'): ChatThread {
  const t: ChatThread = { id: newThreadId(), name, messages: [], createdAt: Date.now(), updatedAt: Date.now() };
  saveThreads(engId, [t, ...getThreads(engId)]);
  setActiveThreadId(engId, t.id);
  return t;
}

/** Persist a thread's messages (and bump updatedAt). No-op if the thread is gone. */
export function updateThreadMessages(engId: string, threadId: string, messages: ChatMessage[]): ChatThread[] {
  const threads = getThreads(engId).map(t =>
    t.id === threadId ? { ...t, messages, updatedAt: Date.now() } : t);
  saveThreads(engId, threads);
  return threads;
}

export function renameThread(engId: string, threadId: string, name: string): ChatThread[] {
  const clean = name.trim() || 'Untitled';
  const threads = getThreads(engId).map(t => t.id === threadId ? { ...t, name: clean } : t);
  saveThreads(engId, threads);
  return threads;
}

export function deleteThread(engId: string, threadId: string): ChatThread[] {
  const threads = getThreads(engId).filter(t => t.id !== threadId);
  saveThreads(engId, threads);
  return threads;
}

// The backend persists failed chat turns as an assistant message whose content
// starts with "Agent error:" (see src/api/websocket.py). Those render as ugly
// "[Error] Agent error: …" lines forever once they land in a thread. This is the
// signature we scrub on.
const ERROR_SIGNATURE = 'Agent error:';

/**
 * One-time self-healing pass over EVERY engagement's threads: drop any assistant
 * message whose content carries the backend error signature. Safe to run on each
 * app mount — it only rewrites storage when it actually removed something, and it
 * never throws (a corrupt store just leaves everything as-is).
 */
export function scrubErrorTurns(): void {
  try {
    const all = loadAll();
    let changed = false;
    for (const engId of Object.keys(all)) {
      const threads = all[engId];
      if (!Array.isArray(threads)) continue;
      for (const t of threads) {
        if (!t || !Array.isArray(t.messages)) continue;
        const kept = t.messages.filter(
          m => !(m && m.role === 'assistant' && typeof m.content === 'string' && m.content.includes(ERROR_SIGNATURE)),
        );
        if (kept.length !== t.messages.length) {
          t.messages = kept;
          changed = true;
        }
      }
    }
    if (changed) saveAll(all);
  } catch { /* never break app mount over storage hygiene */ }
}

/**
 * One-time migration: give every persisted message a stable id/ts and write it
 * back, so keys are stable from the first render (rather than reassigned on each
 * read by withIds). Safe to run on every app mount — only rewrites storage when it
 * actually added an id, and never throws.
 */
export function migrateMsgIds(): void {
  try {
    const all = loadAll();
    let changed = false;
    for (const engId of Object.keys(all)) {
      const threads = all[engId];
      if (!Array.isArray(threads)) continue;
      for (const t of threads) {
        if (!t || !Array.isArray(t.messages)) continue;
        for (const m of t.messages) {
          if (m && typeof m.id !== 'string') {
            m.id = newMsgId();
            if (typeof m.ts !== 'number') m.ts = Date.now();
            changed = true;
          }
        }
      }
    }
    if (changed) saveAll(all);
  } catch { /* never break app mount over storage hygiene */ }
}

/**
 * Remove threads + active-thread pointers for engagement ids that no longer exist
 * (stale demo ids, UUIDs from old testing). Guarded: an empty/undefined list is a
 * no-op so we never nuke everything before the engagement list has loaded.
 */
export function pruneOrphanThreads(validEngIds: string[]): void {
  try {
    if (!Array.isArray(validEngIds) || validEngIds.length === 0) return;
    const valid = new Set(validEngIds);

    const all = loadAll();
    let threadsChanged = false;
    for (const engId of Object.keys(all)) {
      if (!valid.has(engId)) { delete all[engId]; threadsChanged = true; }
    }
    if (threadsChanged) saveAll(all);

    const active = loadActiveMap();
    let activeChanged = false;
    for (const engId of Object.keys(active)) {
      if (!valid.has(engId)) { delete active[engId]; activeChanged = true; }
    }
    if (activeChanged) saveActiveMap(active);
  } catch { /* defensive: hygiene must never throw */ }
}

/** Derive a thread name from its first operator message (falls back to "New thread"). */
export function autoName(messages: ChatMessage[]): string {
  const firstUser = messages.find(m => m.role === 'user');
  const s = (firstUser?.content ?? '').trim().replace(/\s+/g, ' ');
  if (!s) return 'New thread';
  return s.length > 40 ? s.slice(0, 40) + '…' : s;
}

/** Case-insensitive match on a thread's name OR any message content. */
export function threadMatches(t: ChatThread, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  if (t.name.toLowerCase().includes(q)) return true;
  return t.messages.some(m => m.content.toLowerCase().includes(q));
}
