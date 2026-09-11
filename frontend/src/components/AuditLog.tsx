import { useState, useEffect } from 'react';
import type { Engagement, AuditEntry } from '../types';
import { fetchAuditLog, fetchOperatorSettings } from '../api';
import { CopyButton } from './CopyButton';
import { isActivationKey } from './ui';
import { formatTs, useTimePrefVersion, getAuditPageSize } from '../time';

interface Props {
  engagement: Engagement | null;
  refreshSignal?: number;
  active?: boolean;        // false while the panel is collapsed — skip polling invisible data
}

function EventBadge({ type }: { type: string }) {
  const cls = `audit-event-type event-${type}`;
  const labels: Record<string, string> = {
    executed: '▶ EXECUTED',
  };
  return <div className={cls}>{labels[type] ?? type.toUpperCase()}</div>;
}

// Glyph + colour per audit event type, for the timeline nodes.
const EVENT_STYLE: Record<string, { icon: string; color: string }> = {
  executed: { icon: '▶', color: 'var(--green)' },
  blocked: { icon: '⊘', color: 'var(--red)' },
  error: { icon: '✗', color: 'var(--red)' },
  scan: { icon: '◎', color: 'var(--purple-bright)' },
  finding: { icon: '⬡', color: 'var(--purple-bright)' },
};
const eventStyle = (t: string) => EVENT_STYLE[t] ?? { icon: '•', color: 'var(--text-muted)' };

// One audit entry as a single tab-separated spreadsheet ROW — paste appends it with each
// field in its own column: Date/Time · Operator · Egress IP · Target · Command · Output.
// A field with tabs/newlines/quotes (mainly multi-line command output) is wrapped RFC-4180
// style — double-quoted, with internal quotes doubled — so its ORIGINAL formatting (line
// breaks and all) is preserved inside a SINGLE cell instead of being flattened to spaces.
// Sheets/Excel honour the opening quote and keep reading across newlines until the close,
// so the grid never breaks even though the output keeps its shape.
function cell(v: string | null | undefined): string {
  const s = (v ?? '').replace(/\r\n?/g, '\n').replace(/\s+$/, '');  // normalise EOL, drop trailing ws
  return /[\t\n"]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
function buildAuditRow(e: AuditEntry, operator: string): string {
  // The Operator column is ALWAYS the configured operator identity, regardless of where the
  // command ran or what agent_name the row carries — this copy is the operator's own record.
  const op = operator.trim() || 'operator';
  return [formatTs(e.timestamp), op, e.source_ip,
          e.target, e.command, e.output].map(cell).join('\t');
}

function relTime(iso: string): string {
  const then = new Date(iso).getTime();
  const s = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
function dayLabel(iso: string): string {
  const d = new Date(iso); d.setHours(0, 0, 0, 0);
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const diff = Math.round((today.getTime() - d.getTime()) / 86400000);
  if (diff === 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function AuditLog({ engagement, refreshSignal, active = true }: Props) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [view, setView] = useState<'list' | 'timeline'>('list');
  const [query, setQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');   // server-side search term (debounced)
  const [pageCount, setPageCount] = useState(1);              // grows with "Load more"
  const [operator, setOperator] = useState('operator');   // configured operator name (Settings)
  useTimePrefVersion();   // re-render when a display setting (clock/date/page size) changes

  // Pagination window. The audit log can hold thousands of rows (OSINT/funnel bursts), so we page
  // it: `pageSize` (an operator setting) rows at a time, `limit` grows by one page per "Load more".
  // The list view shows executed commands; the timeline adds proposed. The server filters BOTH the
  // event kinds and the search query, so search covers the whole log — not just the loaded page.
  const pageSize = getAuditPageSize();
  const limit = pageSize * pageCount;
  const eventTypes = view === 'list' ? ['executed'] : ['proposed', 'executed'];
  const hasMore = entries.length >= limit;   // a full page came back → there may be more

  // Debounce the search box; a new term resets paging to the first page.
  useEffect(() => {
    const t = setTimeout(() => { setDebouncedQuery(query.trim()); setPageCount(1); }, 300);
    return () => clearTimeout(t);
  }, [query]);

  useEffect(() => {
    if (!engagement || !active) return;          // don't poll while the panel is collapsed/hidden
    load(true);                                  // initial load shows the spinner (also refreshes on open)
    const t = setInterval(() => load(false), 5000);  // background polls stay silent
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engagement?.id, refreshSignal, active, view, debouncedQuery, pageCount, pageSize]);

  // Pull the configured operator name when the panel opens, so copied rows show it (picks
  // up an edit made in Settings on the next open).
  useEffect(() => {
    if (!active) return;
    fetchOperatorSettings().then(s => setOperator(s.name || 'operator')).catch(() => {});
  }, [active]);

  // sig() lets a background poll skip the state update when nothing changed, so an
  // idle audit log never re-renders (no flicker). Rows are immutable inserts, so an
  // id + exit_code signature is sufficient.
  function sig(es: AuditEntry[]): string {
    return es.map(e => `${e.id}:${e.exit_code}`).join(',');
  }

  async function load(showSpinner = false) {
    if (!engagement) return;
    if (showSpinner) setLoading(true);
    try {
      const next = await fetchAuditLog(engagement.id, { limit, offset: 0, q: debouncedQuery, eventTypes });
      setEntries(prev => (sig(prev) === sig(next) ? prev : next));
    } catch {} finally {
      if (showSpinner) setLoading(false);
    }
  }

  // The server already scoped the page to this view's event kinds and the search query, so the
  // loaded rows are exactly what we render.
  const shown = entries;

  return (
    <>
      <div className="panel-header">
        <span className="panel-icon">≡</span>
        AUDIT LOG
        {loading && <span className="spinner" style={{ marginLeft: 6 }} />}
        <span style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ display: 'inline-flex', gap: 2 }}>
            {(['list', 'timeline'] as const).map(v => (
              <button key={v} onClick={() => { setView(v); setPageCount(1); }} aria-pressed={view === v} className="btn-glyph"
                title={v === 'list' ? 'Command list' : 'Activity timeline'}
                style={{
                  background: view === v ? 'var(--purple)' : 'var(--bg-black)',
                  color: view === v ? 'var(--on-accent)' : 'var(--text-muted)',
                  border: `1px solid ${view === v ? 'var(--purple)' : 'var(--border)'}`,
                  borderRadius: 3, cursor: 'pointer', lineHeight: 1, padding: '4px 6px', minWidth: 22,
                }}>
                {v === 'list' ? (
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M9 7h10M9 12h10M9 17h10" />
                    <circle cx="5" cy="7" r="1.1" fill="currentColor" stroke="none" />
                    <circle cx="5" cy="12" r="1.1" fill="currentColor" stroke="none" />
                    <circle cx="5" cy="17" r="1.1" fill="currentColor" stroke="none" />
                  </svg>
                ) : (
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                    <circle cx="12" cy="6" r="1.5" fill="currentColor" stroke="none" />
                    <circle cx="12" cy="12" r="1.5" fill="currentColor" stroke="none" />
                    <circle cx="12" cy="18" r="1.5" fill="currentColor" stroke="none" />
                  </svg>
                )}
                </button>
            ))}
          </span>
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}
            title={hasMore ? 'More entries are available. Use Load more at the bottom.' : undefined}>
            {shown.length}{hasMore ? '+' : ''} {view === 'list' ? 'entries' : 'events'}
          </span>
        </span>
      </div>
      <div className="panel-body">
        {engagement && (
          <div style={{ position: 'relative', marginBottom: 8 }}>
            <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search commands…"
              style={{ width: '100%', boxSizing: 'border-box', padding: '5px 26px 5px 9px', fontSize: 'var(--text-sm)',
                fontFamily: 'var(--font-mono)' }} />
            {query && (
              <button onClick={() => setQuery('')} title="Clear" aria-label="Clear search"
                style={{ position: 'absolute', right: 6, top: '50%', transform: 'translateY(-50%)', background: 'none',
                  border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 'var(--text-md)', lineHeight: 1 }}>✕</button>
            )}
          </div>
        )}
        {!engagement && <div className="empty-state">Select an engagement.</div>}
        {engagement && shown.length === 0 && !loading && (
          <div className="empty-state">{debouncedQuery ? `No commands match "${debouncedQuery}".` : 'No activity yet.'}</div>
        )}

        {engagement && view === 'list' && shown.map(entry => (
          <div
            key={entry.id}
            className="audit-entry"
            // role=button + keyboard: the whole card toggles the output detail. It carries its
            // own copy <button>s, so it stays a div (a real <button> can't nest buttons). The
            // key guard fires only when the card itself is focused, never when a copy button is.
            role="button"
            tabIndex={0}
            aria-expanded={expanded === entry.id}
            onClick={() => setExpanded(expanded === entry.id ? null : entry.id)}
            onKeyDown={e => {
              if (e.target === e.currentTarget && isActivationKey(e.key)) {
                e.preventDefault();
                setExpanded(expanded === entry.id ? null : entry.id);
              }
            }}
            style={{ cursor: 'pointer' }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              <EventBadge type={entry.event_type} />
              <span style={{ marginLeft: 'auto', display: 'inline-flex', gap: 4 }}>
                <CopyButton value={buildAuditRow(entry, operator)} label="Copied row. Paste into a sheet."
                  title="Copy this entry as a spreadsheet row: Date/Time, Operator, Egress IP, Target, Command, Output">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                    strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" style={{ display: 'block' }} aria-hidden="true">
                    <rect x="4" y="4" width="16" height="16" rx="2" /><path d="M4 9h16M4 14h16" />
                  </svg>
                </CopyButton>
                {entry.command && (
                  <CopyButton value={entry.command} label="Copied command" title="Copy command" />
                )}
              </span>
            </div>
            {entry.command && (
              <div className="audit-command" style={{
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: expanded === entry.id ? 'normal' : 'nowrap',
              }}>
                {entry.command}
              </div>
            )}
            {entry.agent_name && (
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginBottom: 2 }}>
                Agent: {entry.agent_name}
              </div>
            )}
            {entry.source_ip && (
              <div title="Source IP the command ran from" style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 2 }}>
                src: {entry.source_ip}
              </div>
            )}
            {entry.exit_code !== null && entry.exit_code !== undefined && (
              <div style={{
                fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)',
                color: entry.exit_code === 0 ? 'var(--green)' : 'var(--red)',
              }}>
                exit: {entry.exit_code}
              </div>
            )}
            {expanded === entry.id && entry.output && (
              <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                <CopyButton value={entry.output} label="Copied output" title="Copy output" />
              </div>
            )}
            {expanded === entry.id && entry.output && (
              <pre style={{
                marginTop: 6, padding: '6px 8px',
                background: 'var(--bg-black)',
                border: '1px solid var(--border)',
                borderRadius: 3,
                fontSize: 'var(--text-xs)',
                fontFamily: 'var(--font-mono)',
                maxHeight: 160,
                overflowY: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
                color: 'var(--text-secondary)',
              }}>
                {entry.output.slice(0, 2000)}{entry.output.length > 2000 ? '\n…(truncated)' : ''}
              </pre>
            )}
            <div className="audit-timestamp">
              {formatTs(entry.timestamp)}
            </div>
          </div>
        ))}

        {engagement && view === 'timeline' && (
          // data-nogreek: this is live audit DATA (commands/timestamps). Without it the
          // brand cipher re-scrambles the text on every 5s poll re-render (the "glitch").
          // The list view is already protected via the denylisted `audit-entry` class.
          <div data-nogreek style={{ paddingLeft: 4 }}>
            {shown.map((entry, i) => {
              const st = eventStyle(entry.event_type);
              const showDay = i === 0 || dayLabel(entry.timestamp) !== dayLabel(shown[i - 1].timestamp);
              const last = i === shown.length - 1;
              return (
                <div key={entry.id}>
                  {showDay && (
                    <div style={{ fontSize: 'var(--text-xs)', letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', margin: '10px 0 4px' }}>
                      {dayLabel(entry.timestamp)}
                    </div>
                  )}
                  <div style={{ display: 'flex', gap: 8 }}>
                    {/* Node + connector */}
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', flexShrink: 0 }}>
                      <span style={{ fontSize: 'var(--text-xs)', color: st.color, lineHeight: '14px' }}>{st.icon}</span>
                      {!last && <span style={{ flex: 1, width: 1, background: 'var(--border)', marginTop: 2 }} />}
                    </div>
                    <div style={{ flex: 1, minWidth: 0, paddingBottom: 10 }}>
                      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6 }}>
                        <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: st.color, textTransform: 'uppercase' }}>{entry.event_type}</span>
                        <span style={{ marginLeft: 'auto', fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }} title={formatTs(entry.timestamp)}>{relTime(entry.timestamp)}</span>
                      </div>
                      {entry.command && (
                        <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={entry.command}>
                          {entry.command}
                        </div>
                      )}
                      {entry.target && !entry.command && (
                        <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{entry.target}</div>
                      )}
                      {entry.exit_code !== null && entry.exit_code !== undefined && (
                        <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: entry.exit_code === 0 ? 'var(--green)' : 'var(--red)' }}>exit {entry.exit_code}</span>
                      )}
                      {entry.source_ip && (
                        <span title="Source IP the command ran from" style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginLeft: 6 }}>from {entry.source_ip}</span>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {engagement && hasMore && (
          <button
            onClick={() => setPageCount(c => c + 1)}
            disabled={loading}
            style={{
              width: '100%', marginTop: 8, padding: '7px 10px',
              background: 'var(--bg-black)', color: 'var(--text-secondary)',
              border: '1px solid var(--border)', borderRadius: 3,
              cursor: loading ? 'default' : 'pointer', fontFamily: 'var(--font-mono)',
              fontSize: 'var(--text-xs)', letterSpacing: '0.03em',
            }}
            title={`Load ${pageSize} more ${view === 'list' ? 'entries' : 'events'}`}
          >
            {loading ? 'Loading…' : `Load ${pageSize} more`}
          </button>
        )}
      </div>
    </>
  );
}
