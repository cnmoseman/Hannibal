import { useRef, useEffect, useMemo, useState } from 'react';
import type { Engagement } from '../types';
import type { CmdSession } from '../commandSessions';
import { isSessionRunning } from '../commandSessions';
import { outOfScopeTargets } from '../scopeGuard';
import { downloadText } from '../download';
import { copyText } from '../clipboard';
import { Button, Alert, Chevron } from './ui';
import { CopyButton } from './CopyButton';

interface Props {
  session: CmdSession;
  engagement: Engagement;   // for the scope guard + placeholder target
  focused: boolean;         // is this the last-focused terminal (drives strip highlight, pivot target)?
  tiled: boolean;           // part of a multi-pane layout → show a pane header + border
  closable: boolean;        // may this terminal be closed (false when it's the only tab)
  showScopeWarnings: boolean;  // false when scope enforcement is off (the red banner already says so)
  onFocus: () => void;
  onClose: () => void;
  onCommandChange: (v: string) => void;
  onRun: (command: string) => void;
  onHalt: () => void;
  onRename: (title: string) => void;
  onScopeFocus: () => void;   // re-check scope enforcement when the input takes focus
  onSearch: (v: string) => void;
  onToggleWrap: (entryId: number) => void;
}

// A self-contained terminal for one command session: its own command input, run /
// halt controls, scope guard, and output history. Several of these tile side by
// side, each driving and streaming its own session independently. Each manages its
// own auto-scroll so simultaneous streams don't fight over one scroll anchor.
export function CommandTerminal({
  session, engagement, focused, tiled, closable, showScopeWarnings,
  onFocus, onClose, onCommandChange, onRun, onHalt, onRename, onScopeFocus, onSearch, onToggleWrap,
}: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);   // auto-scroll only while the operator is at the bottom
  // Inline rename of the pane header (double-click the title). Kept local; commits
  // up through onRename. Empty reverts to the auto-name (handled by renameSession).
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const startEdit = () => { setDraft(session.title); setEditing(true); };
  const commitEdit = () => { setEditing(false); onRename(draft); };
  // Per-entry output collapse — the command line stays visible, its output folds away.
  const [collapsed, setCollapsed] = useState<Set<number>>(new Set());
  const toggleCollapsed = (id: number) => setCollapsed(prev => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  // Scroll only this terminal's own container (never ancestors), so tiled panes
  // streaming at once don't jerk the surrounding view.
  useEffect(() => {
    const el = scrollRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [session.outputs]);

  const oosTargets = useMemo(
    () => outOfScopeTargets(session.command, engagement.scope),
    [session.command, engagement],
  );

  const visible = useMemo(() => {
    const q = session.search.trim().toLowerCase();
    if (!q) return session.outputs;
    return session.outputs.filter(e =>
      e.status === 'running' ||
      e.command.toLowerCase().includes(q) || e.lines.join('').toLowerCase().includes(q),
    );
  }, [session.outputs, session.search]);

  const running = isSessionRunning(session);
  const placeholder = (() => {
    const t = [...(engagement.scope.ips ?? []), ...(engagement.scope.domains ?? []), ...(engagement.scope.cidrs ?? [])][0];
    return t ? `nmap -sV ${t}` : 'nmap -sV <target>';
  })();

  return (
    <div
      onMouseDown={focused ? undefined : onFocus}
      style={{
        display: 'flex', flexDirection: 'column', minWidth: 0, minHeight: 0, height: '100%',
        ...(tiled ? {
          border: `1px solid ${focused ? 'var(--bronze)' : 'var(--border)'}`,
          borderRadius: 'var(--radius-xs)', overflow: 'hidden',
          boxShadow: focused ? 'inset 0 0 0 1px var(--bronze)' : 'none',
        } : {}),
      }}
    >
      {tiled && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: 6, padding: '5px 8px', flexShrink: 0,
          borderBottom: '1px solid var(--border)',
          background: focused ? 'color-mix(in srgb, var(--bronze) 12%, transparent)' : 'var(--bg-panel)',
        }}>
          {running && <span className="stat-dot pulse" style={{ color: 'var(--green)' }} aria-hidden="true" />}
          {editing ? (
            <input
              autoFocus
              data-nogreek
              value={draft}
              onMouseDown={e => e.stopPropagation()}
              onChange={e => setDraft(e.target.value)}
              onBlur={commitEdit}
              onKeyDown={e => {
                if (e.key === 'Enter') { e.preventDefault(); commitEdit(); }
                else if (e.key === 'Escape') { e.preventDefault(); setEditing(false); }
              }}
              style={{
                flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                color: 'var(--text-primary)', background: 'var(--bg-panel)',
                border: '1px solid var(--bronze)', borderRadius: 'var(--radius-xs)', padding: '0 4px',
              }}
            />
          ) : (
            <span data-nogreek title="Double-click to rename"
              onDoubleClick={e => { e.stopPropagation(); startEdit(); }}
              style={{
                flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', cursor: 'text',
                color: focused ? 'var(--text-primary)' : 'var(--text-muted)',
                overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
              }}>{session.title}</span>
          )}
          {!editing && closable && (
            <span role="button" aria-label="Close pane" title="Close"
              onMouseDown={e => { e.stopPropagation(); onClose(); }}
              style={{ opacity: 0.55, fontSize: 'var(--text-sm)', lineHeight: 1, cursor: 'pointer', flexShrink: 0 }}>×</span>
          )}
        </div>
      )}

      {/* Command input + controls */}
      <div style={{ padding: tiled ? 8 : 12, flexShrink: 0, display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div style={{ display: 'flex', gap: 6, alignItems: 'flex-end' }}>
          <textarea
            value={session.command}
            onChange={e => onCommandChange(e.target.value)}
            onFocus={() => { onFocus(); onScopeFocus(); }}
            onKeyDown={e => {
              // Ctrl/Cmd+Enter runs; plain Enter still inserts a newline.
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); if (session.command.trim() && !running) onRun(session.command.trim()); }
            }}
            placeholder={placeholder}
            rows={tiled ? 1 : 2}
            aria-label={`Command for ${session.title}`}
            style={{ flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', resize: 'vertical' }}
          />
          {running
            ? <Button variant="danger" size="sm" onClick={onHalt}>Halt</Button>
            : <Button variant="primary" size="sm" onClick={() => onRun(session.command.trim())} disabled={!session.command.trim()}>Run</Button>}
        </div>
        {showScopeWarnings && oosTargets.length > 0 && (
          <Alert tone="warning" style={{ margin: 0 }}>
            ⚠ Out of scope: {oosTargets.join(', ')}. Not in this engagement's scope.
          </Alert>
        )}
      </div>

      {/* Output history */}
      <div ref={scrollRef}
        onScroll={() => { const el = scrollRef.current; if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; }}
        style={{ flex: 1, minHeight: 0, overflowY: 'auto', padding: tiled ? '0 8px 8px' : '0 12px 12px', borderTop: '1px solid var(--border)' }}>
        {session.outputs.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '10px 0' }}>
            <input
              type="search"
              value={session.search}
              onChange={e => onSearch(e.target.value)}
              placeholder="Filter output…"
              style={{
                flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-primary)',
                background: 'var(--bg-panel)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-xs)', padding: '4px 8px',
              }}
            />
            {session.search.trim() && (
              <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                showing {visible.length} of {session.outputs.length}
              </span>
            )}
          </div>
        )}
        {session.outputs.length === 0 && (
          <div className="empty-state" style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>Command output appears here.</div>
        )}
        {session.outputs.length > 0 && visible.length === 0 && (
          <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', padding: '4px 2px' }}>
            No output matches "{session.search.trim()}"
          </div>
        )}
        {visible.map(entry => (
          <div key={entry.id} style={{ marginBottom: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
              {/* Collapse toggle — folds the output away, keeps the command visible. */}
              <button type="button" onClick={() => toggleCollapsed(entry.id)}
                aria-expanded={!collapsed.has(entry.id)}
                title={collapsed.has(entry.id) ? 'Show output' : 'Hide output'}
                aria-label={collapsed.has(entry.id) ? 'Show output' : 'Hide output'}
                style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'center', background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, flexShrink: 0 }}>
                <Chevron open={!collapsed.has(entry.id)} size={12} />
              </button>
              {/* The command — click to copy it to the clipboard. */}
              <button type="button" onClick={() => copyText(entry.command, 'Command copied')}
                title="Click to copy command" data-nogreek
                style={{ flex: 1, minWidth: 0, textAlign: 'left', background: 'none', border: 'none', cursor: 'pointer', padding: 0, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                $ {entry.command}
              </button>
              {entry.lines.length > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, fontFamily: 'var(--font-mono)' }}>
                  <CopyButton value={entry.lines.join('')} label="Copied output" title="Copy output" />
                  <Button size="sm" onClick={() => downloadText(`output_${entry.id}.txt`, entry.lines.join(''))} title="Download output as .txt" style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    ⭳
                  </Button>
                  <Button size="sm" onClick={() => onToggleWrap(entry.id)} title={session.noWrap.includes(entry.id) ? 'Enable soft-wrap' : 'Disable soft-wrap'} style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    {session.noWrap.includes(entry.id) ? 'wrap' : 'no-wrap'}
                  </Button>
                </div>
              )}
            </div>
            {!collapsed.has(entry.id) && (
              <div
                className={`terminal-output ${entry.status === 'blocked' ? 'output-blocked' : entry.status === 'halted' ? 'output-blocked' : ''}`}
                style={session.noWrap.includes(entry.id) ? { whiteSpace: 'pre', overflowX: 'auto' } : { whiteSpace: 'pre-wrap' }}
              >
                {entry.status === 'running' && <span className="spinner" style={{ marginRight: 6 }} />}
                {entry.lines.join('')}
                {entry.status === 'running' && !entry.lines.length && 'Running…'}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
