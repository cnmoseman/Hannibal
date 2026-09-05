// Shared chat-session store — ONE conversation (messages + threads + the single
// WebSocket) for the active engagement, consumed by BOTH the HANNIBAL tab and the
// opt-in side panel through useChatSession(). Lifting this state out of ChatConsole
// is what lets two surfaces render the SAME conversation instead of each opening a
// second socket + a second messages array that clobber the same localStorage thread.
//
// Backend is stateless per turn (the client sends its own history each turn), so this
// is a pure frontend state-share; persistence rides chatThreads.ts exactly as before.
// Module singleton + useSyncExternalStore, mirroring tabBadges.ts / chime.ts.
import { useEffect, useSyncExternalStore } from 'react';
import type { ChatMessage, Engagement } from './types';
import { chime } from './chime';
import {
  getThreads, getActiveThreadId, setActiveThreadId, createThread, updateThreadMessages,
  renameThread as renameThreadStore, deleteThread as deleteThreadStore, autoName, newMsgId,
  type ChatThread,
} from './chatThreads';

export type ChatMode = 'command' | 'advise' | 'research';

export interface ChatSessionState {
  engId: string | null;
  messages: ChatMessage[];
  threads: ChatThread[];
  activeThreadId: string | null;
  mode: ChatMode;
  sending: boolean;
  connected: boolean;
  lastUserMsg: string;   // most recent prompt — restored to the input on Stop, resent on Regenerate
}

// Sentinel greeting — fixed id so it keeps a stable React key; only ever a
// placeholder, replaced once a real conversation begins.
const GREETING: ChatMessage = { id: 'greeting', ts: 0, role: 'assistant', content: `What are your orders for this campaign?` };
export const GREETING_CONTENT = GREETING.content;

// ── module state ────────────────────────────────────────────────────────────
let state: ChatSessionState = {
  engId: null, messages: [], threads: [], activeThreadId: null,
  mode: 'command', sending: false, connected: false, lastUserMsg: '',
};
const listeners = new Set<() => void>();
function emit() { for (const l of Array.from(listeners)) l(); }
function setState(patch: Partial<ChatSessionState>) { state = { ...state, ...patch }; emit(); }

export function subscribe(l: () => void): () => void { listeners.add(l); return () => { listeners.delete(l); }; }
export function getSnapshot(): ChatSessionState { return state; }

// Cross-cutting guards that used to be refs in ChatConsole. They gate whether
// async WS frames / persistence apply to the CURRENT engagement+thread — a single
// owner (this module) now holds them instead of a single component.
let cancelled = false;          // set on Stop / engagement / thread switch; drops in-flight chunks
let msgEngId: string | null = null;    // engagement the live `messages` belong to
let msgThreadId: string | null = null; // thread the live `messages` belong to

// ── persistence ──────────────────────────────────────────────────────────────
// Mirror of ChatConsole's [messages] effect: write the active thread to localStorage,
// skipping while the last reply streams (so we never rewrite on every token), and
// auto-name a fresh thread from its first operator line.
function persist(): void {
  const eid = msgEngId, tid = msgThreadId;
  if (!eid || !tid || state.messages.length === 0) return;
  if (state.messages[state.messages.length - 1]?.streaming) return;
  const updated = updateThreadMessages(eid, tid, state.messages);
  const cur = updated.find(t => t.id === tid);
  if (cur && (cur.name === 'New thread' || cur.name === 'Main')) {
    const nm = autoName(state.messages);
    if (nm !== cur.name) { setState({ threads: renameThreadStore(eid, tid, nm) }); return; }
  }
  setState({ threads: updated });
}

// Every message mutation goes through here so persistence stays in lockstep with
// state — persist() self-guards against per-token writes while streaming.
function commitMessages(messages: ChatMessage[], extra: Partial<ChatSessionState> = {}): void {
  setState({ messages, ...extra });
  persist();
}

// ── the single WebSocket (lazy, self-reconnecting) ───────────────────────────
let ws: WebSocket | null = null;

function wsSend(payload: object): void {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(payload));
}

// The streaming reducer. Extracted from the socket so it's a pure, unit-testable
// unit: streaming is modeled as a `streaming:true` flag on the LAST message (there
// is no separate accumulator) — chunk replaces the last element, done settles it in
// place (reusing its id so the DOM node never remounts), error drops the partial.
function applyFrame(data: { type?: string; content?: string }): void {
  if (cancelled && data.type !== 'error') return;
  const msgs = state.messages;
  const last = msgs[msgs.length - 1];
  switch (data.type) {
    case 'start':
      commitMessages([...msgs, { id: newMsgId(), ts: Date.now(), role: 'assistant', content: '', streaming: true }], { sending: true });
      break;
    case 'chunk':
      if (last?.streaming) commitMessages([...msgs.slice(0, -1), { ...last, content: last.content + (data.content ?? '') }]);
      break;
    case 'done':
      if (last?.streaming) commitMessages([...msgs.slice(0, -1), { ...last, content: data.content ?? last.content, streaming: false }], { sending: false });
      else setState({ sending: false });
      chime('chat');
      break;
    case 'error': {
      const base = last?.streaming ? msgs.slice(0, -1) : msgs;
      commitMessages([...base, { id: newMsgId(), ts: Date.now(), role: 'assistant', content: `[Error] ${data.content}` }], { sending: false });
      break;
    }
  }
}

// A turn in flight when the socket drops (backend restart, LLM host unreachable,
// scan process killed) would otherwise hang on the "sending" spinner forever, with
// an orphaned streaming placeholder. Settle it gracefully: drop any partial reply,
// clear `sending`, and tell the operator so they can retry once reconnected. No-op
// when nothing is in flight or the turn was cancelled on purpose (Stop / switch).
function interruptInFlight(): void {
  if (!state.sending || cancelled) return;
  const last = state.messages[state.messages.length - 1];
  const base = (last?.role === 'assistant' && last?.streaming)
    ? state.messages.slice(0, -1) : state.messages;
  commitMessages(
    [...base, { id: newMsgId(), ts: Date.now(), role: 'assistant',
      content: '[Error] Connection lost — the reply was interrupted. Retry once reconnected.' }],
    { sending: false });
}

function connect(): void {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const sock = new WebSocket(`${protocol}//${window.location.host}/ws/chat`);
  sock.onopen = () => setState({ connected: true });
  sock.onclose = (e) => {
    setState({ connected: false });
    // 1008 (policy violation) = the auth gate rejected us (missing/expired hb_auth
    // cookie). Retrying can't fix it, so instead of a silently-dead chat, settle any
    // in-flight turn and tell the operator to reload to re-authenticate, then STOP the
    // reconnect loop. All other codes settle + reconnect as before.
    if (e.code === 1008) {
      // Null the socket so a later ensureConnected() can retry once the cookie is
      // restored (ensureConnected no-ops while `ws` is truthy, even if dead).
      ws = null;
      const last = state.messages[state.messages.length - 1];
      const alreadyWarned = last?.role === 'assistant'
        && typeof last.content === 'string' && last.content.startsWith('[Auth]');
      // Post the notice only when it adds signal: not on a deliberate cancel (Stop /
      // switch) and not if it's already the last message (avoid piling up on retries).
      if (!cancelled && !alreadyWarned) {
        const base = (last?.role === 'assistant' && last?.streaming)
          ? state.messages.slice(0, -1) : state.messages;
        commitMessages(
          [...base, { id: newMsgId(), ts: Date.now(), role: 'assistant',
            content: '[Auth] Session not authorized — reload the page to re-authenticate.' }],
          { sending: false });
      } else {
        setState({ sending: false });
      }
      return;
    }
    interruptInFlight();
    setTimeout(connect, 3000);
  };
  sock.onerror = () => sock.close();
  sock.onmessage = (evt) => {
    try {
      applyFrame(JSON.parse(evt.data));
    } catch {
      // Ignore malformed frames rather than letting a bad JSON payload throw.
    }
  };
  ws = sock;
}

/** Open the single WebSocket if it isn't already. Idempotent across subscribers. */
export function ensureConnected(): void { if (!ws) connect(); }

// ── engagement + threads ─────────────────────────────────────────────────────
/**
 * Load (or seed) an engagement's threads and its active conversation. Idempotent:
 * called by every consumer's effect, but a no-op once the engagement is already open,
 * so the tab and the panel don't reload each other.
 */
export function openEngagement(engagement: Engagement): void {
  const engId = engagement.id;
  if (engId === state.engId) return;
  // Cancel any reply still streaming for the previous engagement so its chunks/done
  // don't append to — and get persisted under — the new engagement.
  cancelled = true;
  msgEngId = engId;
  let ts = getThreads(engId);
  if (ts.length === 0) { createThread(engId, 'Main'); ts = getThreads(engId); }
  let activeId = getActiveThreadId(engId);
  if (!activeId || !ts.some(t => t.id === activeId)) { activeId = ts[0].id; setActiveThreadId(engId, activeId); }
  msgThreadId = activeId;
  const active = ts.find(t => t.id === activeId);
  commitMessages(active && active.messages.length > 0 ? active.messages : [GREETING],
    { engId, threads: ts, activeThreadId: activeId, sending: false });
}

function loadThread(engId: string, id: string): void {
  const t = getThreads(engId).find(x => x.id === id);
  setActiveThreadId(engId, id);
  msgThreadId = id;
  commitMessages(t && t.messages.length > 0 ? t.messages : [GREETING], { activeThreadId: id });
}

function persistCurrent(): void {
  if (msgEngId && msgThreadId && state.messages.length > 0) updateThreadMessages(msgEngId, msgThreadId, state.messages);
}

export function switchThread(engagement: Engagement, id: string): void {
  if (id === state.activeThreadId) return;
  persistCurrent();
  cancelled = true; setState({ sending: false });
  loadThread(engagement.id, id);
}

export function newThread(engagement: Engagement): void {
  persistCurrent();
  cancelled = true; setState({ sending: false });
  const t = createThread(engagement.id, 'New thread');
  setState({ threads: getThreads(engagement.id) });
  loadThread(engagement.id, t.id);
}

export function renameThread(engagement: Engagement, id: string, name: string): void {
  setState({ threads: renameThreadStore(engagement.id, id, name) });
}

export function deleteThread(engagement: Engagement, id: string): void {
  const engId = engagement.id;
  let remaining = deleteThreadStore(engId, id);
  if (remaining.length === 0) { createThread(engId, 'Main'); remaining = getThreads(engId); }
  setState({ threads: remaining });
  if (id === state.activeThreadId) {
    cancelled = true; setState({ sending: false });
    loadThread(engId, remaining[0].id);
  }
}

// ── turns ────────────────────────────────────────────────────────────────────
export function setMode(mode: ChatMode): void { setState({ mode }); }

export function clearMessages(): void { commitMessages([GREETING]); }

/** Send a turn. `targets` are the operator-selected scope values (per-view). */
export function sendChat(engagement: Engagement, text: string, targets: string[]): void {
  const msg = text.trim();
  if (!msg || !state.connected || state.sending) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  cancelled = false;
  // Send THIS thread's recent turns so the backend grounds the reply in the active
  // thread. Drop the greeting, failed turns, and in-flight streams; cap the window.
  const history = state.messages
    .filter(m => (m.role === 'user' || m.role === 'assistant')
      && !m.streaming && !!m.content?.trim()
      && m.content !== GREETING_CONTENT
      && !m.content.startsWith('Agent error:'))
    .slice(-12)
    .map(m => ({ role: m.role, content: m.content }));
  commitMessages([...state.messages, { id: newMsgId(), ts: Date.now(), role: 'user', content: msg }],
    { sending: true, lastUserMsg: msg });
  wsSend({ type: 'chat', engagement_id: engagement.id, message: msg, targets, mode: state.mode, history });
}

/** Interrupt the in-flight turn: drop the partial reply, detach the socket (it
 *  auto-reconnects). The caller restores state.lastUserMsg to its own input. */
export function stop(): void {
  if (!state.sending) return;
  cancelled = true;
  const last = state.messages[state.messages.length - 1];
  const messages = (last?.role === 'assistant' && last?.streaming) ? state.messages.slice(0, -1) : state.messages;
  commitMessages(messages, { sending: false });
  try { ws?.close(); } catch { /* reconnect handles it */ }
}

/** Re-run the last operator turn: drop the completed reply + the order that produced
 *  it (sendChat re-appends the user message), then resend. */
export function regenerate(engagement: Engagement, targets: string[]): void {
  const last = state.lastUserMsg;
  if (!last || !state.connected || state.sending) return;
  let end = state.messages.length;
  if (state.messages[end - 1]?.role === 'assistant' && !state.messages[end - 1]?.streaming) end--;
  if (state.messages[end - 1]?.role === 'user') end--;
  setState({ messages: state.messages.slice(0, end) });
  sendChat(engagement, last, targets);
}

// ── hook ─────────────────────────────────────────────────────────────────────
/**
 * Subscribe a component to the shared session. Pass the active engagement so the
 * store loads it (idempotent — the tab and the panel can both call this). Every
 * consumer sees the identical snapshot → literally one conversation.
 */
export function useChatSession(engagement: Engagement | null): ChatSessionState {
  const snap = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  useEffect(() => { ensureConnected(); }, []);
  useEffect(() => { if (engagement) openEngagement(engagement); }, [engagement?.id]);
  return snap;
}

// ── test surface ─────────────────────────────────────────────────────────────
// applyFrame is the streaming reducer; feed it decoded WS frames directly in unit
// tests. __resetSessionForTest wipes module state + guards between cases. Not for
// production callers.
export { applyFrame as __applyFrameForTest };
export { interruptInFlight as __interruptInFlightForTest };
export function __resetSessionForTest(): void {
  state = { engId: null, messages: [], threads: [], activeThreadId: null, mode: 'command', sending: false, connected: false, lastUserMsg: '' };
  listeners.clear();
  cancelled = false; msgEngId = null; msgThreadId = null; ws = null;
}
export function __setEngContextForTest(engId: string, threadId: string): void {
  msgEngId = engId; msgThreadId = threadId; state = { ...state, engId };
}
// Mimic the guard reset that sendChat performs at the start of a real turn, so a
// test can drive applyFrame after openEngagement (which sets cancelled=true).
export function __primeSendForTest(): void { cancelled = false; }
