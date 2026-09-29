import { useRef, useEffect, useMemo } from 'react';
import type { CmdSession } from '../commandSessions';
import { isSessionRunning } from '../commandSessions';
import { downloadText } from '../download';
import { Button } from './ui';
import { CopyButton } from './CopyButton';

interface Props {
  session: CmdSession;
  focused: boolean;        // is this the pane the command box drives?
  tiled: boolean;          // part of a multi-pane layout → show a pane header + border
  closable: boolean;       // may this pane be closed (false when it's the only tab)
  onFocus: () => void;
  onClose: () => void;
  onSearch: (v: string) => void;
  onToggleWrap: (entryId: number) => void;
}

// One command session rendered as a pane: its output history with a filter box and
// per-entry copy / download / wrap controls, plus (in a tiled layout) a header that
// names the session and marks it running / focused. Each pane manages its own
// auto-scroll so several can stream at once without fighting over one scroll anchor.
export function CommandOutputPane({ session, focused, tiled, closable, onFocus, onClose, onSearch, onToggleWrap }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);   // auto-scroll only while the operator is at the bottom

  // Scroll only this pane's own container (never ancestors), so several tiled panes
  // streaming at once don't fight over the surrounding view.
  useEffect(() => {
    const el = scrollRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [session.outputs]);

  const visible = useMemo(() => {
    const q = session.search.trim().toLowerCase();
    if (!q) return session.outputs;
    return session.outputs.filter(e =>
      e.status === 'running' ||
      e.command.toLowerCase().includes(q) || e.lines.join('').toLowerCase().includes(q),
    );
  }, [session.outputs, session.search]);

  const running = isSessionRunning(session);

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
          <span data-nogreek style={{
            flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
            color: focused ? 'var(--text-primary)' : 'var(--text-muted)',
            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
          }}>{session.title}</span>
          {closable && (
            <span role="button" aria-label="Close pane" title="Close"
              onMouseDown={e => { e.stopPropagation(); onClose(); }}
              style={{ opacity: 0.55, fontSize: 'var(--text-sm)', lineHeight: 1, cursor: 'pointer', flexShrink: 0 }}>×</span>
          )}
        </div>
      )}

      <div ref={scrollRef}
        onScroll={() => { const el = scrollRef.current; if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; }}
        style={{ flex: 1, minHeight: 0, overflowY: 'auto', padding: tiled ? 8 : 12 }}>
        {session.outputs.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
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
              <div style={{ flex: 1, minWidth: 0, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                $ {entry.command}
              </div>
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
            <div
              className={`terminal-output ${entry.status === 'blocked' ? 'output-blocked' : entry.status === 'halted' ? 'output-blocked' : ''}`}
              style={session.noWrap.includes(entry.id) ? { whiteSpace: 'pre', overflowX: 'auto' } : { whiteSpace: 'pre-wrap' }}
            >
              {entry.status === 'running' && <span className="spinner" style={{ marginRight: 6 }} />}
              {entry.lines.join('')}
              {entry.status === 'running' && !entry.lines.length && 'Running…'}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
