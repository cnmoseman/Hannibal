import { useState, useEffect, useRef } from 'react';
import type { Engagement } from '../types';
import { fetchLLMSettings, type LLMSettings } from '../api';
import { onChatPrefill } from '../chatPrefill';
import { ChatThreadBar } from './ChatThreadBar';
import { ChatMessages } from './ChatMessages';
import { ChatComposer } from './ChatComposer';
import {
  useChatSession, sendChat as sessionSend, regenerate as sessionRegen,
  switchThread as sessionSwitch, newThread as sessionNew, renameThread as sessionRename,
  deleteThread as sessionDelete,
} from '../chatSession';

interface Props {
  engagement: Engagement | null;
}

// Thin composition root for the HANNIBAL tab: the shared conversation (messages,
// threads, mode, the single WebSocket) lives in the chatSession store; this owns
// only per-view concerns (input draft, target selection, LLM indicator, prefill)
// and stitches together the thread bar + message list + composer. The side panel
// reuses ChatMessages/ChatComposer against the same store to show ONE conversation.
export function ChatConsole({ engagement }: Props) {
  const session = useChatSession(engagement);
  const { messages, threads, activeThreadId, mode, sending, connected, lastUserMsg } = session;

  const [input, setInput] = useState('');
  // Which engagement targets fill command placeholders (<ip>/<domain>/<cidr>/<target>).
  // Defaults to the first of each scope category; per-view selection.
  const [selTargets, setSelTargets] = useState<Set<string>>(new Set());
  // Current LLM provider/model for the chat indicator (fetched once from config).
  const [llm, setLlm] = useState<LLMSettings | null>(null);
  useEffect(() => { fetchLLMSettings().then(setLlm).catch(() => {}); }, []);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  // Live handle to the current sendChat wrapper, read by the stable prefill
  // subscription (empty-dep effect) so it never closes over first-render values.
  const sendChatRef = useRef<(text: string) => void>(() => {});

  // Operator-selected scope values, in scope order — passed to the store per send.
  function selectedTargets(): string[] {
    if (!engagement) return [];
    const s = engagement.scope;
    const allVals = [...(s.ips ?? []), ...(s.domains ?? []), ...(s.cidrs ?? [])];
    return allVals.filter(v => selTargets.has(v));
  }

  // Reset the target selection to the first of each scope category when the
  // engagement changes (matches the prior single-target auto-fill behavior).
  useEffect(() => {
    const s = engagement?.scope;
    const init = new Set<string>();
    if (s?.ips?.[0]) init.add(s.ips[0]);
    if (s?.domains?.[0]) init.add(s.domains[0]);
    if (s?.cidrs?.[0]) init.add(s.cidrs[0]);
    setSelTargets(init);
  }, [engagement?.id]);

  function sendChat(text: string) {
    if (engagement) sessionSend(engagement, text, selectedTargets());
  }
  sendChatRef.current = sendChat;

  // Chat-prefill bus: another tab (e.g. Parser's top targets) pushes composed text
  // into the input for the operator to review; autoSend fires it immediately (the
  // store's sendChat self-guards on connected/sending). Owned by the tab ONLY (not
  // the side panel) so prefill never double-sends. Stable subscription — reads the
  // live sendChat wrapper via a ref.
  useEffect(() => onChatPrefill(e => {
    setInput(e.text);
    inputRef.current?.focus();
    if (e.autoSend) { sendChatRef.current(e.text); setInput(''); }
  }), []);

  // ── Thread actions (delegate to the shared session store) ────────────────
  function switchThread(id: string) { if (engagement) sessionSwitch(engagement, id); }
  function newThread() { if (engagement) sessionNew(engagement); }
  function renameThreadAction(id: string, name: string) { if (engagement) sessionRename(engagement, id, name); }
  function deleteThreadAction(id: string) { if (engagement) sessionDelete(engagement, id); }

  function handleRegenerate() {
    if (engagement) sessionRegen(engagement, selectedTargets());
  }

  return (
    <div className="chat-container">
      {!engagement && (
        <div className="empty-state" style={{ flex: 1 }}>
          Select an engagement to brief ĦΔΠΠΙΒΔŁ.
        </div>
      )}

      {engagement && (
        <>
          <ChatThreadBar
            threads={threads}
            activeId={activeThreadId}
            onSwitch={switchThread}
            onNew={newThread}
            onRename={renameThreadAction}
            onDelete={deleteThreadAction}
          />
          <ChatMessages
            engagement={engagement}
            messages={messages}
            sending={sending}
            connected={connected}
            lastUserMsg={lastUserMsg}
            mode={mode}
            selTargets={selTargets}
            activeThreadId={activeThreadId}
            onRegenerate={handleRegenerate}
          />
          <ChatComposer
            engagement={engagement}
            messages={messages}
            mode={mode}
            sending={sending}
            connected={connected}
            llm={llm}
            lastUserMsg={lastUserMsg}
            activeThreadId={activeThreadId}
            selTargets={selTargets}
            setSelTargets={setSelTargets}
            input={input}
            setInput={setInput}
            inputRef={inputRef}
          />
        </>
      )}
    </div>
  );
}
