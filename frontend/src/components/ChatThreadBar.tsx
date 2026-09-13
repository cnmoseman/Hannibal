import { useState } from 'react';
import type { ChatThread } from '../chatThreads';
import { threadMatches } from '../chatThreads';
import { IconButton, Chevron } from './ui';

interface Props {
  threads: ChatThread[];
  activeId: string | null;
  onSwitch: (id: string) => void;
  onNew: () => void;
  onRename: (id: string, name: string) => void;
  onDelete: (id: string) => void;
}

// Thread switcher for the chat: shows the active thread with a dropdown of all
// threads for the engagement, a search box (matches name OR message content),
// new/rename/delete. Frontend-only — see chatThreads.ts.
export function ChatThreadBar({ threads, activeId, onSwitch, onNew, onRename, onDelete }: Props) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState('');

  const active = threads.find(t => t.id === activeId);
  const shown = threads.filter(t => threadMatches(t, search));

  const commitRename = (id: string) => {
    if (draft.trim()) onRename(id, draft.trim());
    setEditingId(null);
  };

  return (
    <div data-nogreek style={{ position: 'relative', borderBottom: '1px solid var(--border)', background: 'var(--bg-panel)', zIndex: 3 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', padding: '12px var(--space-3) 8px' }}>
        <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.12em', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Thread</span>
        <button
          onClick={() => setOpen(o => !o)}
          title="Switch, rename, or search chat threads"
          aria-expanded={open}
          style={{
            display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer',
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', maxWidth: 320,
            padding: '2px var(--space-2)', borderRadius: 'var(--radius-xs)',
            border: '1px solid var(--border)', background: 'transparent', color: 'var(--text-secondary)',
          }}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{active?.name ?? 'New thread'}</span>
          <Chevron open={open} style={{ opacity: 0.6 }} />
        </button>
        <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{threads.length}</span>
        <button
          onClick={onNew}
          title="New thread"
          style={{
            marginLeft: 'auto', cursor: 'pointer', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
            padding: '2px var(--space-2)', borderRadius: 'var(--radius-xs)',
            border: '1px solid var(--border)', background: 'transparent', color: 'var(--text-secondary)',
          }}>+ New</button>
      </div>

      {open && (
        <div style={{
          position: 'absolute', top: '100%', left: 'var(--space-3)', right: 'var(--space-3)',
          background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)',
          boxShadow: '0 8px 24px rgba(0,0,0,0.35)', maxHeight: 320, overflowY: 'auto', zIndex: 20,
        }}>
          <div style={{ padding: 'var(--space-1-5)', borderBottom: '1px solid var(--border)' }}>
            <input
              type="search" value={search} onChange={e => setSearch(e.target.value)} autoFocus
              placeholder="Search threads (name or message)…"
              style={{
                width: '100%', boxSizing: 'border-box', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                padding: '4px 8px', borderRadius: 'var(--radius-xs)', border: '1px solid var(--border)',
                background: 'var(--bg-black)', color: 'var(--text-primary)',
              }} />
          </div>
          {shown.length === 0 && (
            <div style={{ padding: 'var(--space-2) var(--space-3)', fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
              No threads match "{search.trim()}".
            </div>
          )}
          {shown.map(t => {
            const on = t.id === activeId;
            return (
              <div key={t.id} style={{
                display: 'flex', alignItems: 'center', gap: 6, padding: '5px var(--space-2)',
                borderBottom: '1px solid var(--border)',
                background: on ? 'var(--purple-bg)' : 'transparent',
              }}>
                {editingId === t.id ? (
                  <input
                    value={draft} onChange={e => setDraft(e.target.value)} autoFocus
                    onKeyDown={e => { if (e.key === 'Enter') commitRename(t.id); if (e.key === 'Escape') setEditingId(null); }}
                    onBlur={() => commitRename(t.id)}
                    style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: '2px 6px',
                      borderRadius: 'var(--radius-xs)', border: '1px solid var(--purple)', background: 'var(--bg-black)', color: 'var(--text-primary)' }} />
                ) : (
                  <button
                    onClick={() => { onSwitch(t.id); setOpen(false); }}
                    title={t.name}
                    style={{ flex: 1, textAlign: 'left', cursor: 'pointer', border: 'none', background: 'transparent',
                      fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                      color: on ? 'var(--purple-bright)' : 'var(--text-secondary)' }}>
                    {on ? '● ' : ''}{t.name}
                  </button>
                )}
                <IconButton title="Rename" onClick={() => { setEditingId(t.id); setDraft(t.name); }}>✎</IconButton>
                <IconButton title="Delete thread" onClick={() => onDelete(t.id)}>✕</IconButton>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
