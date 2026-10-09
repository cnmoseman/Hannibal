import { useCallback, useEffect, useRef, useState } from 'react';
import type { Engagement } from '../types';
import { surusRunStart, autopilotReportUrl, openSurusReport } from '../api';
import { Button, Input } from './ui';
import TabIcon from './TabIcons';
import { chime } from '../chime';
import { parseWireFrame } from '../wireEvent';

// The domain/IP under test for an engagement — first in-scope host, IP, then CIDR.
function primaryTarget(engagement: Engagement | null): string {
  const sc = engagement?.scope;
  if (!sc) return '';
  return (sc.domains?.[0] || sc.ips?.[0] || sc.cidrs?.[0] || '').trim();
}

interface Props { engagement: Engagement | null }

type Mode = 'webapp' | 'vuln';
const MODES: { key: Mode; label: string; desc: string }[] = [
  { key: 'webapp', label: 'Web Application Test', desc: 'AI-driven, adaptive content/path discovery + web vuln testing' },
  { key: 'vuln', label: 'Vulnerability Scan', desc: 'AI-driven broad vuln scan (exposure, misconfig, default-login, CVEs)' },
];

// A wire event from the autopilot driver (the AI-driven Surus reuses that engine).
interface WireEvent {
  type: string;                      // auto_step | auto_paused | auto_done | error
  kind?: string;                     // executed | stage_advanced | stage_skipped | rejected | paused
  stage?: string | null;
  command?: string | null;
  tier?: number | null;
  status?: string | null;
  reason?: string | null;
  pause_kind?: string | null;        // 'tier2' | 'scope'
  blocked_hosts?: string[] | null;
}

const AUTH_PHRASE = 'Hannibal ad portas';
const normOath = (s: string) => s.trim().replace(/\s+/g, ' ').toLowerCase();

export function SurusPanel({ engagement }: Props) {
  const [target, setTarget] = useState('');
  const [mode, setMode] = useState<Mode>('webapp');
  const [phrase, setPhrase] = useState('');
  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<WireEvent[]>([]);
  const [paused, setPaused] = useState<WireEvent | null>(null);
  const [done, setDone] = useState<{ status: string; reason?: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const engIdRef = useRef(engagement?.id);   // latest engagement id — guards the start()-await race
  const logRef = useRef<HTMLDivElement | null>(null);
  // Auto-scroll the log only while pinned to the bottom, so a new event never fights an operator
  // who has scrolled up to read an earlier step (matches AutopilotRunner / OSINTPanel).
  const logPinnedRef = useRef(true);

  const running = runId !== null && done === null;
  const phraseOk = normOath(phrase) === normOath(AUTH_PHRASE);

  useEffect(() => () => { wsRef.current?.close(); wsRef.current = null; }, []);
  useEffect(() => { if (logPinnedRef.current) logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [events]);

  // Reset when the engagement changes.
  useEffect(() => {
    engIdRef.current = engagement?.id;
    wsRef.current?.close(); wsRef.current = null;
    setTarget(primaryTarget(engagement));
    setPhrase(''); setRunId(null); setEvents([]); setPaused(null); setDone(null); setError(null);
  }, [engagement?.id]);

  const send = useCallback((msg: object) => { wsRef.current?.send(JSON.stringify(msg)); }, []);

  async function start() {
    if (!engagement || running || !target.trim() || !phraseOk) return;
    setError(null); setEvents([]); setPaused(null); setDone(null);
    wsRef.current?.close(); wsRef.current = null;   // close any socket left open by a prior finished run before relaunching
    const startedFor = engagement.id;
    try {
      const { run_id } = await surusRunStart(engagement.id, target.trim(), mode, phrase);
      if (engIdRef.current !== startedFor) return;   // engagement switched during the await — abandon this run
      setRunId(run_id);
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${protocol}//${window.location.host}/ws/autopilot`);
      wsRef.current = ws;
      ws.onopen = () => ws.send(JSON.stringify({ type: 'start', run_id }));
      ws.onmessage = (ev) => {
        if (wsRef.current !== ws) return;   // ignore frames from a superseded socket
        const data = parseWireFrame<WireEvent>(ev.data);
        if (!data) return;                  // malformed frame — drop it, don't freeze the run (C2)
        if (data.type === 'auto_paused') setPaused(data);
        else if (data.type === 'auto_done') { setDone({ status: data.status || 'done', reason: data.reason }); chime('surus'); }
        else if (data.type === 'error') { setError(data.reason || 'run error'); return; }
        setEvents((prev) => [...prev, data]);
      };
      // A dropped/errored socket must reach a terminal state so the spinner stops (C1).
      // `prev ?? …` never overwrites a status the server already reported via auto_done.
      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        setError('WebSocket error');
        setDone((prev) => prev ?? { status: 'error', reason: 'connection error' });
      };
      // An UNEXPECTED close (no auto_done first) does NOT mean the run stopped — the autonomous
      // engine keeps executing server-side. Report an honest 'disconnected' (not 'aborted') so
      // the operator knows to reopen to reconnect rather than believing the run ended.
      ws.onclose = () => {
        if (wsRef.current !== ws) return;
        setDone((prev) => prev ?? { status: 'disconnected',
          reason: 'connection lost. The run may still be executing on the server; reopen to reconnect' });
      };
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Surus start failed');
      setRunId(null);
    }
  }

  function confirmStep() { if (runId) { setPaused(null); send({ type: 'confirm', run_id: runId }); } }
  function halt() { if (runId) { setPaused(null); send({ type: 'halt', run_id: runId }); } }

  if (!engagement) return <div className="empty-state">Select an engagement to unleash Surus on a target.</div>;

  return (
    <div style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', color: 'var(--text-primary)', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 6 }}><TabIcon name="mars" size={13} /> Surus · autonomous</div>
        <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', marginTop: 2 }}>
          Overtly loud, <strong style={{ color: 'var(--text-secondary)' }}>AI-driven</strong> offensive testing of an in-scope target. The engine adapts each step to what it finds, following the Surus methodology. Exploitative steps pause for your confirm. For stealth recon, use the OSINT → Active funnel.
        </div>
      </div>

      {/* mode picker */}
      <div style={{ display: 'flex', gap: 8 }}>
        {MODES.map(m => (
          <button key={m.key} type="button" onClick={() => setMode(m.key)} disabled={running}
            style={{
              flex: 1, padding: '12px 8px', borderRadius: 6, cursor: running ? 'default' : 'pointer',
              border: `1px solid ${mode === m.key ? 'var(--bronze)' : 'var(--border)'}`,
              background: mode === m.key ? 'rgba(var(--bronze-rgb),0.15)' : 'var(--bg-surface)',
              textAlign: 'center', opacity: running && mode !== m.key ? 0.5 : 1,
            }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', fontWeight: 600, marginBottom: 4, color: mode === m.key ? 'var(--text-primary)' : 'var(--text-secondary)' }}>{m.label}</div>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.4 }}>{m.desc}</div>
          </button>
        ))}
      </div>

      {/* target */}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <Input value={target} disabled={running} onChange={e => setTarget(e.target.value)}
          placeholder="in-scope target (host or URL)" onKeyDown={e => { if (e.key === 'Enter') start(); }}
          style={{ flex: 1, minWidth: 220, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', padding: '6px 10px' }} />
        {running && <Button onClick={halt}>Halt</Button>}
      </div>

      {/* authorization oath — required before a loud run */}
      {!running && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6,
          border: '1px solid color-mix(in srgb, var(--red) 30%, transparent)', background: 'color-mix(in srgb, var(--red) 8%, transparent)' }}>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
            {target.trim()
              ? <><span style={{ display: 'inline-flex', verticalAlign: '-2px', marginRight: 4 }}><TabIcon name="mars" size={12} /></span>Speak the oath to unleash Surus on <code style={{ color: 'var(--text-primary)' }}>{target.trim()}</code>. Type <code style={{ color: 'var(--bronze-bright)' }}>{AUTH_PHRASE}</code> to authorize.</>
              : <><span style={{ display: 'inline-flex', verticalAlign: '-2px', marginRight: 4 }}><TabIcon name="mars" size={12} /></span>Set a target above, then type <code style={{ color: 'var(--bronze-bright)' }}>{AUTH_PHRASE}</code> to authorize.</>}
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <Input value={phrase} onChange={e => setPhrase(e.target.value)}
              placeholder={AUTH_PHRASE} onKeyDown={e => { if (e.key === 'Enter') start(); }}
              style={{ flex: 1, minWidth: 220, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', padding: '6px 10px' }} />
            <Button variant="danger" onClick={start} disabled={!target.trim() || !phraseOk}>Launch Surus</Button>
          </div>
        </div>
      )}

      {error && <div style={{ fontSize: 'var(--text-base)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{error}</div>}

      {/* Tier-2 confirm / scope-authorize pause */}
      {paused && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6,
          border: '1px solid color-mix(in srgb, var(--red) 40%, transparent)', background: 'color-mix(in srgb, var(--red) 10%, transparent)' }}>
          {paused.pause_kind === 'scope' ? (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
              The engine wants to reach a host outside the authorized scope:&nbsp;
              <code style={{ color: 'var(--red)' }}>{(paused.blocked_hosts || []).join(', ') || 'unknown'}</code>.
              Authorize it into this run, or halt.
            </div>
          ) : (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
              Tier-2 step needs your confirmation:&nbsp;<code style={{ color: 'var(--text-primary)' }}>{paused.command}</code>
            </div>
          )}
          <div style={{ display: 'flex', gap: 8 }}>
            <Button variant="danger" onClick={confirmStep}>{paused.pause_kind === 'scope' ? 'Authorize + run' : 'Confirm + run'}</Button>
            <Button onClick={halt}>Halt</Button>
          </div>
        </div>
      )}

      {/* live adaptive-step stream */}
      {(running || events.length > 0) && (
        <div ref={logRef}
          onScroll={(ev) => { const el = ev.currentTarget; logPinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40; }}
          style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 10, maxHeight: 360, overflowY: 'auto' }}>
          {running && events.length === 0 && (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>Marshalling Surus against {target}…</div>
          )}
          {events.map((e, i) => (
            <div key={i} style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', padding: '3px 0', color: 'var(--text-secondary)' }}>
              {e.stage && <span style={{ color: 'var(--bronze-bright)' }}>[{e.stage}]</span>}{' '}
              {e.command
                ? <span>{e.command}{e.tier === 2 ? <span style={{ color: 'var(--red)' }}> · tier-2</span> : null}</span>
                : <span style={{ color: 'var(--text-muted)' }}>{e.kind}{e.reason ? ` · ${e.reason}` : ''}</span>}
            </div>
          ))}
        </div>
      )}

      {/* done + report link */}
      {done && (
        <div style={{ fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', color: 'var(--bronze-bright)', display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <span>Surus {done.status}{done.reason ? ` (${done.reason})` : ''}.</span>
          {runId && engagement && <a href={autopilotReportUrl(runId, engagement.id)} target="_blank" rel="noreferrer" style={{ color: 'var(--bronze-bright)' }}>▤ View run report</a>}
          {engagement && <a onClick={() => openSurusReport(engagement.id)} style={{ color: 'var(--bronze-bright)', cursor: 'pointer' }}>‡ Surus findings report</a>}
        </div>
      )}
    </div>
  );
}
