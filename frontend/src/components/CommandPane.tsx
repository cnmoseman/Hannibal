import { useState, useRef, useEffect, useMemo } from 'react';
import type { Engagement } from '../types';
import { runCommandStream, sudoStatus, sudoClear, fetchExecutionSettings } from '../api';
import { onPivot } from '../pivot';
import { outOfScopeTargets } from '../scopeGuard';
import { SudoModal } from './SudoModal';
import { Button } from './ui';
import { CopyButton } from './CopyButton';
import { chime } from '../chime';

interface Props {
  engagement: Engagement | null;
  onCommandRun?: () => void;
}

interface OutputEntry {
  id: number;
  command: string;
  lines: string[];
  status: 'running' | 'done' | 'blocked' | 'halted';
}

let _nextId = 1;
const nextId = () => _nextId++;

export function CommandPane({ engagement, onCommandRun }: Props) {
  const [command, setCommand] = useState('');
  const [outputs, setOutputs] = useState<OutputEntry[]>([]);
  // Sudo popup: set to the pending command + its output-entry id when a run
  // reports [SUDO_REQUIRED]; the modal collects the password and re-runs.
  const [sudoPrompt, setSudoPrompt] = useState<{ command: string; entryId: number } | null>(null);
  const [sudoInfo, setSudoInfo] = useState<{ active: boolean; remaining: number }>({ active: false, remaining: 0 });
  // Filter output entries to those whose command or text matches this (case-insensitive).
  const [outputSearch, setOutputSearch] = useState('');
  // Entry ids whose terminal output is NON-wrapped. Wrap (pre-wrap) is the default, so we
  // only track the exceptions the operator has toggled to no-wrap.
  const [noWrapIds, setNoWrapIds] = useState<Set<number>>(new Set());
  const outputBottomRef = useRef<HTMLDivElement>(null);
  const outputsScrollRef = useRef<HTMLDivElement>(null);
  const outputStick = useRef(true);   // auto-scroll only when the operator is already at the bottom
  const abortRef = useRef<AbortController | null>(null);

  const refreshSudo = () => sudoStatus().then(setSudoInfo).catch(() => {});
  useEffect(() => { refreshSudo(); }, []);
  // Whether operator scope enforcement is on. When off, the command tab runs against any
  // target — surface a persistent banner. Refetched on focus so flipping it in Settings and
  // returning here reflects immediately.
  const [enforceScope, setEnforceScope] = useState<boolean | null>(null);
  const refreshScope = () => fetchExecutionSettings().then(s => setEnforceScope(s.enforce_scope)).catch(() => {});
  useEffect(() => { refreshScope(); }, []);
  // Per-engagement output history — persists when navigating away and back
  const outputsByEngRef = useRef<Map<string, OutputEntry[]>>(new Map());
  // Which engagement the current `outputs` belongs to. Tagging the persist by this
  // (not by the live prop) prevents the switch-render — where engagement.id is already
  // B but `outputs` is still A's — from writing A's output into B's slot.
  const outputsEngRef = useRef<string | undefined>(engagement?.id);

  // Persist outputs under the engagement they were actually produced for.
  useEffect(() => {
    const id = outputsEngRef.current;
    if (id) outputsByEngRef.current.set(id, outputs);
  }, [outputs]);

  // Abort any in-flight stream when the component unmounts
  useEffect(() => {
    return () => { abortRef.current?.abort(); };
  }, []);

  // Pivot from another tab (e.g. an OSINT finding) prefills a scan command here.
  // The engagement keeps its id when its scope gains the host, so the
  // engagement-change effect below won't clobber this.
  useEffect(() => onPivot(e => setCommand(e.command)), []);

  // On engagement change: restore saved outputs instead of clearing
  useEffect(() => {
    setCommand('');
    outputStick.current = true;   // new engagement's output opens pinned to the bottom
    outputsEngRef.current = engagement?.id;
    if (!engagement?.id) { setOutputs([]); return; }
    const saved = outputsByEngRef.current.get(engagement.id) ?? [];
    setOutputs(saved);
  }, [engagement?.id]);

  useEffect(() => {
    if (outputStick.current) outputBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [outputs]);

  // Scope guard: targets in the command that fall outside the engagement scope.
  const oosTargets = useMemo(
    () => (engagement ? outOfScopeTargets(command, engagement.scope) : []),
    [command, engagement],
  );

  // Output entries visible under the current search filter. Matches against the command
  // and the joined output text (case-insensitive). Empty search shows everything.
  const visibleOutputs = useMemo(() => {
    const q = outputSearch.trim().toLowerCase();
    if (!q) return outputs;
    // A running entry is always kept — otherwise a just-launched command (whose
    // output hasn't matched the filter yet) would silently vanish and look dead.
    return outputs.filter(e =>
      e.status === 'running' ||
      e.command.toLowerCase().includes(q) || e.lines.join('').toLowerCase().includes(q),
    );
  }, [outputs, outputSearch]);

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

  // Flip an entry between soft-wrap (default) and no-wrap.
  function toggleWrap(id: number) {
    setNoWrapIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  }

  // Stream a command into an output entry. Reuses `entryId` when re-running after
  // the sudo popup; otherwise creates a fresh entry. `sudoPassword` is sent once
  // to unlock the in-memory cache and is never retained in component state.
  async function runStream(cmd: string, entryId?: number, sudoPassword?: string) {
    if (!engagement) return;

    abortRef.current?.abort();
    abortRef.current = new AbortController();
    const { signal } = abortRef.current;

    const id = entryId ?? nextId();
    if (entryId == null) {
      setOutputs(prev => [...prev, { id, command: cmd, lines: [], status: 'running' }]);
    } else {
      setOutputs(prev => prev.map(e => e.id === id ? { ...e, lines: [], status: 'running' } : e));
    }

    const updateEntry = (patch: Partial<OutputEntry>) =>
      setOutputs(prev => prev.map(e => e.id === id ? { ...e, ...patch } : e));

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
          setSudoPrompt({ command: cmd, entryId: id });
          break;
        }
        if (text.includes('[BLOCKED]')) {
          updateEntry({ status: 'blocked', lines: [text] });
          break;
        }

        setOutputs(prev => prev.map(e =>
          e.id === id ? { ...e, lines: [...e.lines, text] } : e
        ));
      }

      if (!signal.aborted) {
        setOutputs(prev => prev.map(e =>
          e.id === id && e.status === 'running' ? { ...e, status: 'done' } : e
        ));
        onCommandRun?.();
        refreshSudo();
        chime('command');
      }
    } catch (err) {
      if ((err as Error).name === 'AbortError') return;
      updateEntry({ status: 'done', lines: [`[ERROR] ${err}`] });
    } finally {
      try { reader?.releaseLock(); } catch {}
    }
  }

  const isRunning = outputs.some(e => e.status === 'running');

  function handleHalt() {
    abortRef.current?.abort();
    abortRef.current = null;
    setOutputs(prev => prev.map(e =>
      e.status === 'running' ? { ...e, status: 'halted', lines: [...e.lines, '\n[HALTED] Stopped by operator.\n'] } : e
    ));
  }

  function handleRun() {
    if (!engagement || !command.trim()) return;
    runStream(command.trim());
  }

  function submitSudo(pw: string) {
    if (!sudoPrompt) return;
    const { command: cmd, entryId } = sudoPrompt;
    setSudoPrompt(null);
    runStream(cmd, entryId, pw);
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
            {enforceScope === false && (
              <div style={{ textAlign: 'center', marginBottom: 8, padding: '7px 10px', borderRadius: 4, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--red)', background: 'color-mix(in srgb, var(--red) 12%, transparent)', border: '1px solid color-mix(in srgb, var(--red) 45%, transparent)' }}>
                ⚠ Scope enforcement is OFF — commands run against ANY target, in or out of scope. You are responsible for staying within authorization. All commands are still audited. ⚠
              </div>
            )}
            <div className="form-group">
              <label>Command</label>
              <textarea
                value={command}
                onChange={e => setCommand(e.target.value)}
                onFocus={refreshScope}
                placeholder={(() => { const t = [...(engagement.scope.ips ?? []), ...(engagement.scope.domains ?? []), ...(engagement.scope.cidrs ?? [])][0]; return t ? `nmap -sV ${t}` : 'nmap -sV <target>'; })()}
                rows={2}
              />
            </div>
            {oosTargets.length > 0 && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 8, padding: '6px 9px', borderRadius: 4, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--yellow)', background: 'color-mix(in srgb, var(--yellow) 12%, transparent)', border: '1px solid color-mix(in srgb, var(--yellow) 35%, transparent)' }}>
                ⚠ Out of scope: {oosTargets.join(', ')} — not in this engagement's scope.
              </div>
            )}
            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <Button variant="primary" size="sm" onClick={handleRun} disabled={!command.trim() || isRunning}>
                Run
              </Button>
              {isRunning && (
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

      {/* Output area */}
      <div ref={outputsScrollRef}
        onScroll={() => { const el = outputsScrollRef.current; if (el) outputStick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; }}
        style={{ flex: 1, overflowY: 'auto', padding: 12, position: 'relative', zIndex: 1 }}>
        {/* Filter box — hidden until there's at least one entry to filter. */}
        {outputs.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <input
              type="search"
              value={outputSearch}
              onChange={e => setOutputSearch(e.target.value)}
              placeholder="Filter output…"
              style={{
                flex: 1, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-primary)',
                background: 'var(--bg-panel)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-xs)', padding: '4px 8px',
              }}
            />
            {outputSearch.trim() && (
              <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                showing {visibleOutputs.length} of {outputs.length}
              </span>
            )}
          </div>
        )}
        {outputs.length === 0 && (
          <div className="empty-state" style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>Command output appears here.</div>
        )}
        {outputs.length > 0 && visibleOutputs.length === 0 && (
          <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', padding: '4px 2px' }}>
            No output matches "{outputSearch.trim()}"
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
                  <Button size="sm" onClick={() => toggleWrap(entry.id)} title={noWrapIds.has(entry.id) ? 'Enable soft-wrap' : 'Disable soft-wrap'} style={{ padding: '1px 6px', fontSize: 'var(--text-xs)' }}>
                    {noWrapIds.has(entry.id) ? 'wrap' : 'no-wrap'}
                  </Button>
                </div>
              )}
            </div>
            <div
              className={`terminal-output ${entry.status === 'blocked' ? 'output-blocked' : entry.status === 'halted' ? 'output-blocked' : ''}`}
              style={noWrapIds.has(entry.id) ? { whiteSpace: 'pre', overflowX: 'auto' } : { whiteSpace: 'pre-wrap' }}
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
