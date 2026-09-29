import { useState, useRef, useEffect, useCallback } from 'react';
import type { CSSProperties } from 'react';
import type { Engagement } from '../types';
import { runCommandStream, sudoStatus, sudoClear, fetchExecutionSettings } from '../api';
import { onPivot } from '../pivot';
import { SudoModal } from './SudoModal';
import { CommandTerminal } from './CommandTerminal';
import { InlineRename } from './InlineRename';
import { Button, Alert } from './ui';
import { chime } from '../chime';
import {
  type OutputEntry, type SessionSet, type LayoutKey,
  initialSet, addSession, closeSession, updateSession, renameSession, activeSession,
  isSessionRunning, deriveTitle, finalizeRunning, focusSession, setLayout, visibleSessions,
} from '../commandSessions';

interface Props {
  engagement: Engagement | null;
  onCommandRun?: () => void;
}

// Output-entry id counter (per command run), distinct from the session/tab ids.
let _nextEntryId = 1;
const nextEntryId = () => _nextEntryId++;

// Pane arrangements offered by the layout picker.
const LAYOUT_OPTS: { key: LayoutKey; label: string }[] = [
  { key: 'single', label: 'Focus — one pane' },
  { key: 'duo', label: 'Duo — two columns' },
  { key: 'stack', label: 'Stack — two rows' },
  { key: 'quad', label: 'Grid — 2×2' },
];

// The tiles each layout draws, as [x, y, w, h] in a 16×16 box. Rendered as filled
// rounded rects in currentColor so the icon inherits the button's active/idle color.
const LAYOUT_TILES: Record<LayoutKey, [number, number, number, number][]> = {
  single: [[2, 2, 12, 12]],
  duo: [[2, 2, 5.25, 12], [8.75, 2, 5.25, 12]],
  stack: [[2, 2, 12, 5.25], [2, 8.75, 12, 5.25]],
  quad: [[2, 2, 5.25, 5.25], [8.75, 2, 5.25, 5.25], [2, 8.75, 5.25, 5.25], [8.75, 8.75, 5.25, 5.25]],
};
function LayoutIcon({ layout, size = 15 }: { layout: LayoutKey; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" style={{ display: 'block' }}>
      {LAYOUT_TILES[layout].map(([x, y, w, h], i) => <rect key={i} x={x} y={y} width={w} height={h} rx={1.5} />)}
    </svg>
  );
}
// Auto-rows so the grid grows to the actual pane count instead of reserving empty
// cells (Grid with two tabs is one clean row of two, not a 2×2 with gaps).
const GRID_STYLE: Record<LayoutKey, CSSProperties> = {
  single: { gridTemplateColumns: '1fr', gridTemplateRows: '1fr' },
  duo: { gridTemplateColumns: '1fr 1fr', gridAutoRows: '1fr' },
  stack: { gridTemplateColumns: '1fr', gridAutoRows: '1fr' },
  quad: { gridTemplateColumns: '1fr 1fr', gridAutoRows: '1fr' },
};
const NARROW_PX = 680;   // below this, a tiled layout collapses to a single focused pane

export function CommandPane({ engagement, onCommandRun }: Props) {
  // Several independent command sessions ("tabs"), each with its own draft input,
  // output history, filter, wrap and collapse state, plus how they're tiled into panes.
  const [set, setSet] = useState<SessionSet>(() => initialSet());
  const active = activeSession(set);
  // Sudo prompts as a queue: multiple tabs can stream at once and each hit
  // [SUDO_REQUIRED], so we show one modal at a time and re-run each on its own tab
  // once the password is entered, instead of the later prompt clobbering the earlier.
  const [sudoQueue, setSudoQueue] = useState<{ command: string; tabId: number; entryId: number }[]>([]);
  const [sudoInfo, setSudoInfo] = useState<{ active: boolean; remaining: number }>({ active: false, remaining: 0 });
  // One AbortController per tab, so a command running in one tab is never aborted
  // by launching (or halting) a command in another.
  const abortRef = useRef<Map<number, AbortController>>(new Map());
  // Mirror of the active tab id for the (mount-once) pivot handler to read.
  const activeIdRef = useRef(set.activeId);
  useEffect(() => { activeIdRef.current = set.activeId; }, [set.activeId]);
  // Keep the latest onCommandRun without making runStream depend on it (the parent
  // may pass a fresh function each render; we don't want that to churn callbacks).
  const onCommandRunRef = useRef(onCommandRun);
  useEffect(() => { onCommandRunRef.current = onCommandRun; });

  // Collapse a tiled layout to a single pane when the pane area is too narrow to
  // usefully split (a half-screen laptop). Measured, not a media query, since the
  // Commands tab doesn't own the full viewport width.
  const gridRef = useRef<HTMLDivElement>(null);
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const el = gridRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(entries => {
      const w = entries[0]?.contentRect.width ?? 0;
      if (w) setNarrow(w < NARROW_PX);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Throttled (with a force override for revoke): several panes finishing near-
  // simultaneously shouldn't each hit /sudo-status.
  const lastSudoFetch = useRef(0);
  const refreshSudo = useCallback((force = false) => {
    const now = Date.now();
    if (!force && now - lastSudoFetch.current < 1000) return;
    lastSudoFetch.current = now;
    sudoStatus().then(setSudoInfo).catch(() => {});
  }, []);
  useEffect(() => { refreshSudo(); }, [refreshSudo]);
  // Whether operator scope enforcement is on. When off, the command tab runs against any
  // target — surface a persistent banner. Refetched on input focus (lightly throttled, since
  // several panes each fire it) so a Settings change is picked up shortly after you return.
  const [enforceScope, setEnforceScope] = useState<boolean | null>(null);
  const lastScopeFetch = useRef(0);
  const refreshScope = useCallback(() => {
    const now = Date.now();
    if (now - lastScopeFetch.current < 1000) return;
    lastScopeFetch.current = now;
    fetchExecutionSettings().then(s => setEnforceScope(s.enforce_scope)).catch(() => {});
  }, []);
  useEffect(() => { refreshScope(); }, [refreshScope]);

  // Per-engagement session set — persists (all tabs + layout) when navigating away and back.
  const setByEngRef = useRef<Map<string, SessionSet>>(new Map());
  // Which engagement the current `set` belongs to. Tagging the persist by this (not by
  // the live prop) prevents the switch-render — where engagement.id is already B but
  // `set` is still A's — from writing A's tabs into B's slot.
  const setEngRef = useRef<string | undefined>(engagement?.id);

  // Persist the session set under the engagement it was actually produced for.
  useEffect(() => {
    const id = setEngRef.current;
    if (id) setByEngRef.current.set(id, set);
  }, [set]);

  // Abort every in-flight stream when the component unmounts.
  useEffect(() => {
    const controllers = abortRef.current;
    return () => { for (const c of controllers.values()) c.abort(); };
  }, []);

  // Pivot from another tab (e.g. an OSINT finding) prefills a scan command into the
  // active session. The engagement keeps its id when its scope gains the host, so the
  // engagement-change effect below won't clobber this.
  useEffect(() => onPivot(e => {
    const id = activeIdRef.current;
    setSet(prev => updateSession(prev, id, s => ({ ...s, command: e.command })));
  }), []);

  // On engagement change: abort + finalize the outgoing engagement's in-flight
  // streams (so returning never shows a spinner for a command that has since
  // finished on the backend), then restore the new engagement's saved tabs.
  useEffect(() => {
    for (const c of abortRef.current.values()) c.abort();
    abortRef.current.clear();
    const prevId = setEngRef.current;
    // Only finalize when actually leaving a different engagement (not on mount or a
    // StrictMode re-run where the engagement is unchanged).
    if (prevId && prevId !== engagement?.id) {
      const prev = setByEngRef.current.get(prevId);
      if (prev) setByEngRef.current.set(prevId, finalizeRunning(prev));
    }
    setSudoQueue([]);   // a pending sudo must not carry over and run against the new engagement
    setEngRef.current = engagement?.id;
    const saved = engagement?.id ? setByEngRef.current.get(engagement.id) : undefined;
    setSet(saved && saved.sessions.length ? saved : initialSet());
  }, [engagement?.id]);

  // ── tab / session helpers (stable callbacks so panes memoize cleanly) ─────────
  const focusPane = useCallback((id: number) => setSet(prev => focusSession(prev, id)), []);
  const cmdChange = useCallback((id: number, v: string) => setSet(prev => updateSession(prev, id, s => ({ ...s, command: v }))), []);
  const setSearch = useCallback((id: number, v: string) => setSet(prev => updateSession(prev, id, s => ({ ...s, search: v }))), []);
  const renameTab = useCallback((id: number, title: string) => setSet(prev => renameSession(prev, id, title)), []);
  const toggleWrap = useCallback((id: number, entryId: number) => setSet(prev => updateSession(prev, id, s => ({
    ...s, noWrap: s.noWrap.includes(entryId) ? s.noWrap.filter(x => x !== entryId) : [...s.noWrap, entryId],
  }))), []);
  const toggleCollapse = useCallback((id: number, entryId: number) => setSet(prev => updateSession(prev, id, s => ({
    ...s, collapsed: s.collapsed.includes(entryId) ? s.collapsed.filter(x => x !== entryId) : [...s.collapsed, entryId],
  }))), []);
  const closeTab = useCallback((id: number) => {
    abortRef.current.get(id)?.abort();
    abortRef.current.delete(id);
    // Drop any queued sudo prompt for the tab being closed, so its password
    // submission can't fire against a tab that no longer exists.
    setSudoQueue(q => q.filter(p => p.tabId !== id));
    setSet(prev => closeSession(prev, id));
  }, []);
  const setLayoutTo = (key: LayoutKey) => setSet(prev => setLayout(prev, key));
  const addTab = () => setSet(prev => addSession(prev));

  // Stream a command into an output entry on a specific tab. Reuses `entryId` when
  // re-running after the sudo popup; otherwise creates a fresh entry. `sudoPassword`
  // is sent once to unlock the in-memory cache and is never retained in state.
  const runStream = useCallback(async (tabId: number, cmd: string, entryId?: number, sudoPassword?: string) => {
    if (!engagement) return;

    abortRef.current.get(tabId)?.abort();
    const ctrl = new AbortController();
    abortRef.current.set(tabId, ctrl);
    const { signal } = ctrl;

    // Update just this tab's outputs immutably.
    const setOutputs = (fn: (o: OutputEntry[]) => OutputEntry[]) =>
      setSet(prev => updateSession(prev, tabId, s => ({ ...s, outputs: fn(s.outputs) })));

    // Create (or reset, on sudo re-run) the entry and — unless the operator renamed
    // this tab — name it after the program it's running. One state update.
    const id = entryId ?? nextEntryId();
    setSet(prev => updateSession(prev, tabId, s => ({
      ...s,
      title: s.custom ? s.title : (deriveTitle(cmd) || s.title),
      outputs: entryId == null
        ? [...s.outputs, { id, command: cmd, lines: [], status: 'running' }]
        : s.outputs.map(e => e.id === id ? { ...e, lines: [], status: 'running' } : e),
    })));

    const updateEntry = (patch: Partial<OutputEntry>) =>
      setOutputs(o => o.map(e => e.id === id ? { ...e, ...patch } : e));

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let interrupted = false;   // true when the command was blocked / needs sudo — not a real completion
    try {
      const res = await runCommandStream(engagement.id, cmd, 'operator', '', signal, sudoPassword);
      if (!res.body) return;
      reader = res.body.getReader();
      const decoder = new TextDecoder();

      while (true) {
        const { done, value } = await reader.read();
        if (done || signal.aborted) break;
        const text = decoder.decode(value, { stream: true });  // stream:true → don't mangle a multi-byte char split across chunks

        // Backend needs a sudo password before it can run this command.
        if (text.includes('[SUDO_REQUIRED]')) {
          updateEntry({ status: 'blocked', lines: ['▲ awaiting sudo password…'] });
          setSudoQueue(q => [...q, { command: cmd, tabId, entryId: id }]);
          interrupted = true;
          break;
        }
        if (text.includes('[BLOCKED]')) {
          updateEntry({ status: 'blocked', lines: [text] });
          interrupted = true;
          break;
        }

        setOutputs(o => o.map(e => e.id === id ? { ...e, lines: [...e.lines, text] } : e));
      }

      // Only treat it as a real completion when it wasn't blocked / awaiting sudo,
      // so we don't chime or refresh findings for a command that never ran.
      if (!signal.aborted && !interrupted) {
        setOutputs(o => o.map(e => e.id === id && e.status === 'running' ? { ...e, status: 'done' } : e));
        onCommandRunRef.current?.();
        refreshSudo();
        chime('command');
      }
    } catch (err) {
      if ((err as Error).name === 'AbortError') return;
      updateEntry({ status: 'done', lines: [`[ERROR] ${err}`] });
    } finally {
      try { reader?.releaseLock(); } catch {}
      // Drop this tab's settled controller unless a re-run already replaced it.
      if (abortRef.current.get(tabId) === ctrl) abortRef.current.delete(tabId);
    }
  }, [engagement, refreshSudo]);

  // Run / halt a specific terminal (each pane drives its own session). The terminal
  // passes the command it already holds, so we don't re-scan the sessions array.
  const runWith = useCallback((id: number, command: string) => {
    if (!engagement || !command) return;
    runStream(id, command);
  }, [engagement, runStream]);
  const haltFor = useCallback((id: number) => {
    abortRef.current.get(id)?.abort();
    abortRef.current.delete(id);
    setSet(prev => updateSession(prev, id, s => ({
      ...s,
      outputs: s.outputs.map(e =>
        e.status === 'running' ? { ...e, status: 'halted', lines: [...e.lines, '\n[HALTED] Stopped by operator.\n'] } : e),
    })));
  }, []);

  function submitSudo(pw: string) {
    const head = sudoQueue[0];
    if (!head) return;
    setSudoQueue(q => q.slice(1));
    runStream(head.tabId, head.command, head.entryId, pw);
  }
  function cancelSudo() { setSudoQueue(q => q.slice(1)); }

  async function lockSudo() {
    await sudoClear();
    refreshSudo(true);   // revoke must reflect at once, not wait out the throttle
  }

  // Which sessions render as panes, and how. A tiled layout collapses to the single
  // focused pane when the area is too narrow to split.
  const tiledVisible = visibleSessions(set);
  const collapsed = narrow && tiledVisible.length > 1;
  const panes = collapsed && active ? [active] : tiledVisible;
  const tiled = panes.length > 1;
  const effLayout: LayoutKey = tiled ? set.layout : 'single';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', position: 'relative', overflow: 'hidden' }}>
      <div style={{ padding: 12, borderBottom: '1px solid var(--border)', flexShrink: 0, position: 'relative', zIndex: 1 }}>
        {!engagement && <div style={{ color: 'var(--text-muted)', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)' }}>Select an engagement first.</div>}
        {engagement && (
          <>
            {/* ── Command tabs + layout picker ── */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap', flex: 1, minWidth: 0 }}>
                {set.sessions.map(s => {
                  const on = s.id === set.activeId;
                  const running = isSessionRunning(s);
                  return (
                    // Key by engagement too, so the inline-rename's local edit state can't
                    // bleed across engagements (session ids restart at 1 per engagement).
                    <div key={`${engagement.id}:${s.id}`} onClick={() => focusPane(s.id)}
                      title={s.command.trim() || s.title}
                      style={{
                        display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer',
                        fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                        padding: '3px 8px', borderRadius: 'var(--radius-xs)', maxWidth: 180,
                        border: `1px solid ${on ? 'var(--bronze)' : 'var(--border)'}`,
                        background: on ? 'color-mix(in srgb, var(--bronze) 12%, transparent)' : 'transparent',
                        color: on ? 'var(--text-primary)' : 'var(--text-muted)',
                      }}>
                      {running && <span className="stat-dot pulse" style={{ color: 'var(--green)' }} aria-hidden="true" />}
                      {tiled && panes.some(p => p.id === s.id) ? (
                        // Already shown in a pane header (which offers rename) — plain label
                        // here, so one session isn't editable in two diverging places.
                        <span data-nogreek style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'inherit' }}>{s.title}</span>
                      ) : (
                        <InlineRename
                          value={s.title}
                          onCommit={t => renameTab(s.id, t)}
                          displayStyle={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'inherit' }}
                          inputStyle={{
                            width: 96, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                            color: 'var(--text-primary)', background: 'var(--bg-panel)',
                            border: '1px solid var(--bronze)', borderRadius: 'var(--radius-xs)', padding: '0 4px',
                          }}
                        />
                      )}
                      {set.sessions.length > 1 && (
                        <button type="button" aria-label="Close tab" title="Close tab"
                          onClick={e => { e.stopPropagation(); closeTab(s.id); }}
                          style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer', color: 'inherit', opacity: 0.55, fontSize: 'var(--text-sm)', lineHeight: 1, flexShrink: 0 }}>×</button>
                      )}
                    </div>
                  );
                })}
                <Button size="sm" onClick={addTab} title="New command tab" style={{ padding: '1px 8px' }}>+</Button>
              </div>
              {/* Layout picker — tile the open tabs into panes. Dims when the area is
                  too narrow to split and the view has collapsed to one pane. */}
              <div role="group" aria-label="Pane layout"
                title={collapsed ? 'Area too narrow to tile — showing one pane' : undefined}
                style={{ display: 'inline-flex', gap: 2, flexShrink: 0, opacity: collapsed ? 0.5 : 1 }}>
                {LAYOUT_OPTS.map(opt => (
                  <Button key={opt.key} size="sm" variant="tool" active={set.layout === opt.key}
                    onClick={() => setLayoutTo(opt.key)} title={opt.label} aria-label={opt.label}
                    style={{ padding: '3px 6px', display: 'inline-flex', alignItems: 'center' }}>
                    <LayoutIcon layout={opt.key} />
                  </Button>
                ))}
              </div>
            </div>

            {enforceScope === false && (
              <Alert tone="error" style={{ textAlign: 'center', marginBottom: 0 }}>
                ⚠ Scope enforcement is OFF. Commands run against ANY target, in or out of scope. You are responsible for staying within authorization. All commands are still audited. ⚠
              </Alert>
            )}
            {sudoInfo.active && (
              <div style={{ display: 'flex', marginTop: 8 }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>
                  <span style={{ color: 'var(--green)' }}>●</span> sudo · {Math.ceil(sudoInfo.remaining / 60)}m
                  <Button size="sm" onClick={lockSudo} title="Forget the cached sudo password now" style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    Revoke
                  </Button>
                </span>
              </div>
            )}
          </>
        )}
      </div>

      {/* One or more terminals, tiled by the chosen layout. The outer wrapper is what
          we measure for the narrow-collapse — it has no layout-dependent padding, so
          measuring it can't feed back into the narrow/tiled decision and oscillate. */}
      <div ref={gridRef} style={{ flex: 1, minHeight: 0, position: 'relative', zIndex: 1 }}>
        <div style={{
          height: '100%', display: 'grid', gap: tiled ? 8 : 0, padding: tiled ? 8 : 0,
          ...GRID_STYLE[effLayout],
        }}>
          {engagement && panes.map(s => (
            <CommandTerminal
              key={`${engagement.id}:${s.id}`}
              session={s}
              engagement={engagement}
              focused={s.id === set.activeId}
              tiled={tiled}
              closable={set.sessions.length > 1}
              showScopeWarnings={enforceScope !== false}
              onFocus={focusPane}
              onClose={closeTab}
              onCommandChange={cmdChange}
              onRun={runWith}
              onHalt={haltFor}
              onRename={renameTab}
              onScopeFocus={refreshScope}
              onSearch={setSearch}
              onToggleWrap={toggleWrap}
              onToggleCollapse={toggleCollapse}
            />
          ))}
        </div>
      </div>

      {sudoQueue.length > 0 && (
        <SudoModal
          command={sudoQueue[0].command}
          onSubmit={submitSudo}
          onCancel={cancelSudo}
        />
      )}
    </div>
  );
}
