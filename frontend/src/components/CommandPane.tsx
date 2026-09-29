import { useState, useRef, useEffect, useMemo } from 'react';
import type { CSSProperties } from 'react';
import type { Engagement } from '../types';
import { runCommandStream, sudoStatus, sudoClear, fetchExecutionSettings } from '../api';
import { onPivot } from '../pivot';
import { outOfScopeTargets } from '../scopeGuard';
import { SudoModal } from './SudoModal';
import { CommandOutputPane } from './CommandOutputPane';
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
const LAYOUT_OPTS: { key: LayoutKey; glyph: string; label: string }[] = [
  { key: 'single', glyph: '▯', label: 'Focus — one pane' },
  { key: 'duo', glyph: '▚', label: 'Duo — two columns' },
  { key: 'stack', glyph: '▤', label: 'Stack — two rows' },
  { key: 'quad', glyph: '▦', label: 'Grid — 2×2' },
];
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
  // output history, filter and wrap state, plus how they're tiled into panes.
  const [set, setSet] = useState<SessionSet>(() => initialSet());
  const active = activeSession(set);
  // Sudo popup: set to the pending command + its tab/output-entry ids when a run
  // reports [SUDO_REQUIRED]; the modal collects the password and re-runs on that tab.
  const [sudoPrompt, setSudoPrompt] = useState<{ command: string; tabId: number; entryId: number } | null>(null);
  const [sudoInfo, setSudoInfo] = useState<{ active: boolean; remaining: number }>({ active: false, remaining: 0 });
  // One AbortController per tab, so a command running in one tab is never aborted
  // by launching (or halting) a command in another.
  const abortRef = useRef<Map<number, AbortController>>(new Map());
  // Mirror of the active tab id for the (mount-once) pivot handler to read.
  const activeIdRef = useRef(set.activeId);
  useEffect(() => { activeIdRef.current = set.activeId; }, [set.activeId]);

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

  const refreshSudo = () => sudoStatus().then(setSudoInfo).catch(() => {});
  useEffect(() => { refreshSudo(); }, []);
  // Whether operator scope enforcement is on. When off, the command tab runs against any
  // target — surface a persistent banner. Refetched on focus so flipping it in Settings and
  // returning here reflects immediately.
  const [enforceScope, setEnforceScope] = useState<boolean | null>(null);
  const refreshScope = () => fetchExecutionSettings().then(s => setEnforceScope(s.enforce_scope)).catch(() => {});
  useEffect(() => { refreshScope(); }, []);

  // Per-engagement session set — persists (all tabs + layout) when navigating away and back.
  const setByEngRef = useRef<Map<string, SessionSet>>(new Map());
  // Which engagement the current `set` belongs to. Tagging the persist by this (not by
  // the live prop) prevents the switch-render — where engagement.id is already B but
  // `set` is still A's — from writing A's tabs into B's slot.
  const setEngRef = useRef<string | undefined>(engagement?.id);
  // Tab currently being renamed inline (double-click a tab label), plus its draft text.
  const [renaming, setRenaming] = useState<{ id: number; draft: string } | null>(null);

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
    setRenaming(null);
    setEngRef.current = engagement?.id;
    const saved = engagement?.id ? setByEngRef.current.get(engagement.id) : undefined;
    setSet(saved && saved.sessions.length ? saved : initialSet());
  }, [engagement?.id]);

  // Scope guard: targets in the active tab's command that fall outside the scope.
  const oosTargets = useMemo(
    () => (engagement && active ? outOfScopeTargets(active.command, engagement.scope) : []),
    [active?.command, engagement],
  );

  // ── tab / session helpers ───────────────────────────────────────────────────
  const patchActive = (patch: (s: SessionSet['sessions'][number]) => SessionSet['sessions'][number]) =>
    setSet(prev => updateSession(prev, prev.activeId, patch));

  const focusPane = (id: number) => setSet(prev => focusSession(prev, id));
  const setLayoutTo = (key: LayoutKey) => setSet(prev => setLayout(prev, key));
  function addTab() { setSet(prev => addSession(prev)); }
  function closeTab(id: number) {
    abortRef.current.get(id)?.abort();
    abortRef.current.delete(id);
    // Cancel a sudo prompt that belonged to the tab being closed, so its password
    // submission can't fire against a tab that no longer exists.
    setSudoPrompt(p => (p && p.tabId === id ? null : p));
    if (renaming?.id === id) setRenaming(null);
    setSet(prev => closeSession(prev, id));
  }
  function setSearch(id: number, v: string) {
    setSet(prev => updateSession(prev, id, s => ({ ...s, search: v })));
  }
  function toggleWrap(id: number, entryId: number) {
    setSet(prev => updateSession(prev, id, s => ({
      ...s,
      noWrap: s.noWrap.includes(entryId) ? s.noWrap.filter(x => x !== entryId) : [...s.noWrap, entryId],
    })));
  }
  // Double-click a tab to rename it; Enter / blur commits, Escape cancels. An empty
  // name reverts the tab to its default "Command N" label and re-enables auto-naming.
  function startRename(id: number, current: string) { setRenaming({ id, draft: current }); }
  function commitRename() {
    if (!renaming) return;
    const { id, draft } = renaming;
    setRenaming(null);
    setSet(prev => renameSession(prev, id, draft));
  }

  // Stream a command into an output entry on a specific tab. Reuses `entryId` when
  // re-running after the sudo popup; otherwise creates a fresh entry. `sudoPassword`
  // is sent once to unlock the in-memory cache and is never retained in state.
  async function runStream(tabId: number, cmd: string, entryId?: number, sudoPassword?: string) {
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
          setSudoPrompt({ command: cmd, tabId, entryId: id });
          break;
        }
        if (text.includes('[BLOCKED]')) {
          updateEntry({ status: 'blocked', lines: [text] });
          break;
        }

        setOutputs(o => o.map(e => e.id === id ? { ...e, lines: [...e.lines, text] } : e));
      }

      if (!signal.aborted) {
        setOutputs(o => o.map(e => e.id === id && e.status === 'running' ? { ...e, status: 'done' } : e));
        onCommandRun?.();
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
  }

  const activeRunning = active ? isSessionRunning(active) : false;

  function handleHalt() {
    if (!active) return;
    abortRef.current.get(active.id)?.abort();
    abortRef.current.delete(active.id);
    patchActive(s => ({
      ...s,
      outputs: s.outputs.map(e =>
        e.status === 'running' ? { ...e, status: 'halted', lines: [...e.lines, '\n[HALTED] Stopped by operator.\n'] } : e),
    }));
  }

  function handleRun() {
    if (!engagement || !active || !active.command.trim()) return;
    runStream(active.id, active.command.trim());
  }

  function submitSudo(pw: string) {
    if (!sudoPrompt) return;
    const { command: cmd, tabId, entryId } = sudoPrompt;
    setSudoPrompt(null);
    runStream(tabId, cmd, entryId, pw);
  }

  async function lockSudo() {
    await sudoClear();
    refreshSudo();
  }

  // Which sessions render as panes, and how. A tiled layout collapses to the single
  // focused pane when the area is too narrow to split.
  const tiledVisible = visibleSessions(set);
  const collapsed = narrow && tiledVisible.length > 1;
  const panes = collapsed ? (active ? [active] : []) : tiledVisible;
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
                  const editing = renaming?.id === s.id;
                  return (
                    <div key={s.id} onClick={() => focusPane(s.id)}
                      onDoubleClick={() => startRename(s.id, s.title)}
                      title={editing ? undefined : `${s.command.trim() || s.title} — double-click to rename`}
                      style={{
                        display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer',
                        fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                        padding: '3px 8px', borderRadius: 'var(--radius-xs)', maxWidth: 180,
                        border: `1px solid ${on ? 'var(--bronze)' : 'var(--border)'}`,
                        background: on ? 'color-mix(in srgb, var(--bronze) 12%, transparent)' : 'transparent',
                        color: on ? 'var(--text-primary)' : 'var(--text-muted)',
                      }}>
                      {running && <span className="stat-dot pulse" style={{ color: 'var(--green)' }} aria-hidden="true" />}
                      {editing ? (
                        <input
                          autoFocus
                          data-nogreek
                          value={renaming!.draft}
                          onClick={e => e.stopPropagation()}
                          onChange={e => { const v = e.target.value; setRenaming(r => (r ? { ...r, draft: v } : r)); }}
                          onBlur={commitRename}
                          onKeyDown={e => {
                            if (e.key === 'Enter') { e.preventDefault(); commitRename(); }
                            else if (e.key === 'Escape') { e.preventDefault(); setRenaming(null); }
                          }}
                          style={{
                            width: 96, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                            color: 'var(--text-primary)', background: 'var(--bg-panel)',
                            border: '1px solid var(--bronze)', borderRadius: 'var(--radius-xs)', padding: '0 4px',
                          }}
                        />
                      ) : (
                        <span data-nogreek style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.title}</span>
                      )}
                      {!editing && set.sessions.length > 1 && (
                        <span role="button" aria-label="Close tab" title="Close tab"
                          onClick={e => { e.stopPropagation(); closeTab(s.id); }}
                          style={{ opacity: 0.55, fontSize: 'var(--text-sm)', lineHeight: 1, flexShrink: 0 }}>×</span>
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
                    onClick={() => setLayoutTo(opt.key)} title={opt.label}
                    style={{ padding: '2px 7px', fontFamily: 'var(--font-mono)' }}>
                    <span aria-hidden="true">{opt.glyph}</span>
                  </Button>
                ))}
              </div>
            </div>

            {enforceScope === false && (
              <Alert tone="error" style={{ textAlign: 'center', marginBottom: 8 }}>
                ⚠ Scope enforcement is OFF. Commands run against ANY target, in or out of scope. You are responsible for staying within authorization. All commands are still audited. ⚠
              </Alert>
            )}
            <div className="form-group">
              <label>Command{tiled && active ? <span data-nogreek style={{ color: 'var(--text-muted)', fontWeight: 400 }}> → {active.title}</span> : null}</label>
              <textarea
                value={active?.command ?? ''}
                onChange={e => { const v = e.target.value; patchActive(s => ({ ...s, command: v })); }}
                onFocus={refreshScope}
                placeholder={(() => { const t = [...(engagement.scope.ips ?? []), ...(engagement.scope.domains ?? []), ...(engagement.scope.cidrs ?? [])][0]; return t ? `nmap -sV ${t}` : 'nmap -sV <target>'; })()}
                rows={2}
              />
            </div>
            {oosTargets.length > 0 && (
              <Alert tone="warning" style={{ marginBottom: 8 }}>
                ⚠ Out of scope: {oosTargets.join(', ')}. Not in this engagement's scope.
              </Alert>
            )}
            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <Button variant="primary" size="sm" onClick={handleRun} disabled={!active?.command.trim() || activeRunning}>
                Run
              </Button>
              {activeRunning && (
                <Button variant="danger" size="sm" onClick={handleHalt}>
                  Halt
                </Button>
              )}
              {sudoInfo.active && (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>
                  <span style={{ color: 'var(--green)' }}>●</span> sudo · {Math.ceil(sudoInfo.remaining / 60)}m
                  <Button size="sm" onClick={lockSudo} title="Forget the cached sudo password now" style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    Revoke
                  </Button>
                </span>
              )}
            </div>
          </>
        )}
      </div>

      {/* Output area — one or more panes, tiled by the chosen layout. */}
      <div ref={gridRef} style={{
        flex: 1, minHeight: 0, display: 'grid', gap: tiled ? 8 : 0, padding: tiled ? 8 : 0,
        position: 'relative', zIndex: 1, ...GRID_STYLE[effLayout],
      }}>
        {panes.map(s => (
          <CommandOutputPane
            key={s.id}
            session={s}
            focused={s.id === set.activeId}
            tiled={tiled}
            closable={set.sessions.length > 1}
            onFocus={() => focusPane(s.id)}
            onClose={() => closeTab(s.id)}
            onSearch={v => setSearch(s.id, v)}
            onToggleWrap={entryId => toggleWrap(s.id, entryId)}
          />
        ))}
      </div>

      {sudoPrompt && (
        <SudoModal
          command={sudoPrompt.command}
          onSubmit={submitSudo}
          onCancel={() => setSudoPrompt(null)}
        />
      )}
    </div>
  );
}
