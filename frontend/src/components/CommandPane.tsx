import { useState, useRef, useEffect, useMemo } from 'react';
import type { Engagement } from '../types';
import { runCommandStream, sudoStatus, sudoClear, fetchExecutionSettings } from '../api';
import { onPivot } from '../pivot';
import { outOfScopeTargets } from '../scopeGuard';
import { SudoModal } from './SudoModal';
import { Button, Alert } from './ui';
import { CopyButton } from './CopyButton';
import { chime } from '../chime';
import {
  type OutputEntry, type SessionSet,
  initialSet, addSession, closeSession, updateSession, renameSession, activeSession,
  isSessionRunning, deriveTitle, finalizeRunning,
} from '../commandSessions';

interface Props {
  engagement: Engagement | null;
  onCommandRun?: () => void;
}

// Output-entry id counter (per command run), distinct from the session/tab ids.
let _nextEntryId = 1;
const nextEntryId = () => _nextEntryId++;

export function CommandPane({ engagement, onCommandRun }: Props) {
  // Several independent command sessions ("tabs"), each with its own draft input,
  // output history, filter and wrap state. Replaces the old single command+outputs.
  const [set, setSet] = useState<SessionSet>(() => initialSet());
  const active = activeSession(set);
  // Sudo popup: set to the pending command + its tab/output-entry ids when a run
  // reports [SUDO_REQUIRED]; the modal collects the password and re-runs on that tab.
  const [sudoPrompt, setSudoPrompt] = useState<{ command: string; tabId: number; entryId: number } | null>(null);
  const [sudoInfo, setSudoInfo] = useState<{ active: boolean; remaining: number }>({ active: false, remaining: 0 });
  const outputBottomRef = useRef<HTMLDivElement>(null);
  const outputsScrollRef = useRef<HTMLDivElement>(null);
  const outputStick = useRef(true);   // auto-scroll only when the operator is already at the bottom
  // One AbortController per tab, so a command running in one tab is never aborted
  // by launching (or halting) a command in another.
  const abortRef = useRef<Map<number, AbortController>>(new Map());
  // Mirror of the active tab id for the (mount-once) pivot handler to read.
  const activeIdRef = useRef(set.activeId);
  useEffect(() => { activeIdRef.current = set.activeId; }, [set.activeId]);

  const refreshSudo = () => sudoStatus().then(setSudoInfo).catch(() => {});
  useEffect(() => { refreshSudo(); }, []);
  // Whether operator scope enforcement is on. When off, the command tab runs against any
  // target — surface a persistent banner. Refetched on focus so flipping it in Settings and
  // returning here reflects immediately.
  const [enforceScope, setEnforceScope] = useState<boolean | null>(null);
  const refreshScope = () => fetchExecutionSettings().then(s => setEnforceScope(s.enforce_scope)).catch(() => {});
  useEffect(() => { refreshScope(); }, []);

  // Per-engagement session set — persists (all tabs) when navigating away and back.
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
    outputStick.current = true;   // new engagement's output opens pinned to the bottom
    setEngRef.current = engagement?.id;
    const saved = engagement?.id ? setByEngRef.current.get(engagement.id) : undefined;
    setSet(saved && saved.sessions.length ? saved : initialSet());
  }, [engagement?.id]);

  // Follow the active tab's newest output when pinned to the bottom.
  useEffect(() => {
    if (outputStick.current) outputBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [active?.outputs]);

  // Scope guard: targets in the active tab's command that fall outside the scope.
  const oosTargets = useMemo(
    () => (engagement && active ? outOfScopeTargets(active.command, engagement.scope) : []),
    [active?.command, engagement],
  );

  // Active tab's output entries under its search filter. Matches command + joined
  // output text (case-insensitive); a running entry is always kept so a just-launched
  // command doesn't briefly vanish before its output matches.
  const visibleOutputs = useMemo(() => {
    if (!active) return [];
    const q = active.search.trim().toLowerCase();
    if (!q) return active.outputs;
    return active.outputs.filter(e =>
      e.status === 'running' ||
      e.command.toLowerCase().includes(q) || e.lines.join('').toLowerCase().includes(q),
    );
  }, [active?.outputs, active?.search]);

  // ── tab helpers ───────────────────────────────────────────────────────────
  const patchActive = (patch: (s: SessionSet['sessions'][number]) => SessionSet['sessions'][number]) =>
    setSet(prev => updateSession(prev, prev.activeId, patch));

  function switchTab(id: number) {
    outputStick.current = true;   // show the newest output of the tab we land on
    setSet(prev => ({ ...prev, activeId: id }));
  }
  function addTab() {
    outputStick.current = true;
    setSet(prev => addSession(prev));
  }
  function closeTab(id: number) {
    abortRef.current.get(id)?.abort();
    abortRef.current.delete(id);
    // Cancel a sudo prompt that belonged to the tab being closed, so its password
    // submission can't fire against a tab that no longer exists.
    setSudoPrompt(p => (p && p.tabId === id ? null : p));
    if (renaming?.id === id) setRenaming(null);
    setSet(prev => closeSession(prev, id));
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

  // Download an entry's raw output as a .txt file via a transient object URL.
  function downloadEntry(entry: OutputEntry) {
    const blob = new Blob([entry.lines.join('')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `output_${entry.id}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Flip an entry between soft-wrap (default) and no-wrap, within the active tab.
  function toggleWrap(id: number) {
    patchActive(s => ({
      ...s,
      noWrap: s.noWrap.includes(id) ? s.noWrap.filter(x => x !== id) : [...s.noWrap, id],
    }));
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', position: 'relative', overflow: 'hidden' }}>
      <div style={{ padding: 12, borderBottom: '1px solid var(--border)', flexShrink: 0, position: 'relative', zIndex: 1 }}>
        {!engagement && <div style={{ color: 'var(--text-muted)', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)' }}>Select an engagement first.</div>}
        {engagement && (
          <>
            {/* ── Command tabs: independent sessions, each its own input + output ── */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 4, marginBottom: 10, flexWrap: 'wrap' }}>
              {set.sessions.map(s => {
                const on = s.id === set.activeId;
                const running = isSessionRunning(s);
                const editing = renaming?.id === s.id;
                return (
                  <div key={s.id} onClick={() => switchTab(s.id)}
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

            {enforceScope === false && (
              <Alert tone="error" style={{ textAlign: 'center', marginBottom: 8 }}>
                ⚠ Scope enforcement is OFF. Commands run against ANY target, in or out of scope. You are responsible for staying within authorization. All commands are still audited. ⚠
              </Alert>
            )}
            <div className="form-group">
              <label>Command</label>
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

      {/* Output area — active tab */}
      <div ref={outputsScrollRef}
        onScroll={() => { const el = outputsScrollRef.current; if (el) outputStick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; }}
        style={{ flex: 1, overflowY: 'auto', padding: 12, position: 'relative', zIndex: 1 }}>
        {/* Filter box — hidden until there's at least one entry to filter. */}
        {active && active.outputs.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <input
              type="search"
              value={active.search}
              onChange={e => { const v = e.target.value; patchActive(s => ({ ...s, search: v })); }}
              placeholder="Filter output…"
              style={{
                flex: 1, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-primary)',
                background: 'var(--bg-panel)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-xs)', padding: '4px 8px',
              }}
            />
            {active.search.trim() && (
              <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                showing {visibleOutputs.length} of {active.outputs.length}
              </span>
            )}
          </div>
        )}
        {active && active.outputs.length === 0 && (
          <div className="empty-state" style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>Command output appears here.</div>
        )}
        {active && active.outputs.length > 0 && visibleOutputs.length === 0 && (
          <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', padding: '4px 2px' }}>
            No output matches "{active.search.trim()}"
          </div>
        )}
        {visibleOutputs.map(entry => (
          <div key={entry.id} style={{ marginBottom: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
              <div style={{ flex: 1, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                $ {entry.command}
              </div>
              {/* Per-entry output utilities — only meaningful once there's output. */}
              {entry.lines.length > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, fontFamily: 'var(--font-mono)' }}>
                  <CopyButton value={entry.lines.join('')} label="Copied output" title="Copy output" />
                  <Button size="sm" onClick={() => downloadEntry(entry)} title="Download output as .txt" style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    ⭳
                  </Button>
                  <Button size="sm" onClick={() => toggleWrap(entry.id)} title={active?.noWrap.includes(entry.id) ? 'Enable soft-wrap' : 'Disable soft-wrap'} style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    {active?.noWrap.includes(entry.id) ? 'wrap' : 'no-wrap'}
                  </Button>
                </div>
              )}
            </div>
            <div
              className={`terminal-output ${entry.status === 'blocked' ? 'output-blocked' : entry.status === 'halted' ? 'output-blocked' : ''}`}
              style={active?.noWrap.includes(entry.id) ? { whiteSpace: 'pre', overflowX: 'auto' } : { whiteSpace: 'pre-wrap' }}
            >
              {entry.status === 'running' && <span className="spinner" style={{ marginRight: 6 }} />}
              {entry.lines.join('')}
              {entry.status === 'running' && !entry.lines.length && 'Running…'}
            </div>
          </div>
        ))}
        <div ref={outputBottomRef} />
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
