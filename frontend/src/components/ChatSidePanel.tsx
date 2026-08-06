import { useState, useEffect, useRef } from 'react';
import type { Engagement } from '../types';
import { fetchLLMSettings, type LLMSettings } from '../api';
import TabIcon from './TabIcons';
import { ChatThreadBar } from './ChatThreadBar';
import { ChatMessages } from './ChatMessages';
import { ChatComposer } from './ChatComposer';
import {
  useChatSession, regenerate as sessionRegen,
  switchThread as sessionSwitch, newThread as sessionNew, renameThread as sessionRename,
  deleteThread as sessionDelete,
} from '../chatSession';

interface Props {
  engagement: Engagement | null;
  onCollapse: () => void;
}

// Compact right-dock co-pilot. Consumes the SAME chatSession store as the HANNIBAL
// tab, so it renders ONE conversation (start in the tab → open here → same chat).
// Owns only its own per-view draft/target selection (input is deliberately NOT
// mirrored); it does NOT subscribe to the chat-prefill bus — the tab is the single
// prefill owner, so pushes from other tabs never double-send.
export function ChatSidePanel({ engagement, onCollapse }: Props) {
  const session = useChatSession(engagement);
  const { messages, threads, activeThreadId, mode, sending, connected, lastUserMsg } = session;

  const [input, setInput] = useState('');
  const [selTargets, setSelTargets] = useState<Set<string>>(new Set());
  const [llm, setLlm] = useState<LLMSettings | null>(null);
  useEffect(() => { fetchLLMSettings().then(setLlm).catch(() => {}); }, []);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // Seed the target selection to the first of each scope category on engagement change.
  useEffect(() => {
    const s = engagement?.scope;
    const init = new Set<string>();
    if (s?.ips?.[0]) init.add(s.ips[0]);
    if (s?.domains?.[0]) init.add(s.domains[0]);
    if (s?.cidrs?.[0]) init.add(s.cidrs[0]);
    setSelTargets(init);
  }, [engagement?.id]);

  function selectedTargets(): string[] {
    if (!engagement) return [];
    const s = engagement.scope;
    return [...(s.ips ?? []), ...(s.domains ?? []), ...(s.cidrs ?? [])].filter(v => selTargets.has(v));
  }

  function switchThread(id: string) { if (engagement) sessionSwitch(engagement, id); }
  function newThread() { if (engagement) sessionNew(engagement); }
  function renameThreadAction(id: string, name: string) { if (engagement) sessionRename(engagement, id, name); }
  function deleteThreadAction(id: string) { if (engagement) sessionDelete(engagement, id); }
  function handleRegenerate() { if (engagement) sessionRegen(engagement, selectedTargets()); }

  return (
    <aside className="chat-sidepanel" aria-label="ĦΔΠΠΙΒΔŁ panel" style={{
      // flex:1 + width:100% make the panel always fill its fixed-width dock wrapper. Without them
      // the aside is content-sized (flex:0 1 auto); an empty thread (e.g. just after "+ New")
      // has no wide content, so it collapsed to min-content and left a grey gap on its right.
      display: 'flex', flexDirection: 'column', height: '100%', flex: 1, width: '100%',
      borderLeft: '1px solid var(--border)', background: 'var(--bg-base)', minWidth: 0,
    }}>
      <div className="chat-sidepanel-header" data-nogreek style={{
        display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
        padding: '7px var(--space-3)', borderBottom: '1px solid var(--border)',
        background: 'var(--bg-panel)', flex: '0 0 auto',
      }}>
        <span style={{ color: 'var(--purple-bright)', display: 'inline-flex' }}><TabIcon name="laurel" size={16} /></span>
        <span style={{
          fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', letterSpacing: '0.14em',
          textTransform: 'uppercase', color: 'var(--text-secondary)',
        }}>ĦΔΠΠΙΒΔŁ</span>
        <button
          onClick={onCollapse}
          title="Collapse panel"
          aria-label="Collapse panel"
          className="btn-glyph"
          style={{
            marginLeft: 'auto', cursor: 'pointer', border: '1px solid var(--border)',
            borderRadius: 'var(--radius-xs)', background: 'transparent', color: 'var(--text-secondary)',
            fontSize: 'var(--text-sm)', lineHeight: 1, padding: '2px 8px',
          }}
        >›</button>
      </div>

      {!engagement ? (
        <div className="empty-state" style={{ flex: 1, padding: 'var(--space-4)' }}>
          Select an engagement to brief ĦΔΠΠΙΒΔŁ.
        </div>
      ) : (
        <div className="chat-container" style={{ flex: 1, minHeight: 0 }}>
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
            compact
          />
        </div>
      )}
    </aside>
  );
}
