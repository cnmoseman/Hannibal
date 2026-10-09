import { useState, useRef, useEffect, useCallback } from 'react';
import type { Engagement } from '../types';
import {
  autopilotPreview, autopilotStart, autopilotReportUrl,
  type AutopilotPreview,
} from '../api';
import { Alert, Button, Input } from './ui';
import { severityColor } from '../severity';
import { parseWireFrame } from '../wireEvent';

/**
 * L3 autonomous run surface (ADR 0001-0006). Preview the scope/tier/budget, authorize with
 * the typed target phrase, then stream the run over /ws/autopilot — Tier-2 steps pause for
 * an explicit confirm, and findings land in the dedicated Autonomous Pentest Report.
 */

type WireEvent = {
  type: string;
  kind?: string;
  stage?: string | null;
  command?: string | null;
  tier?: number | null;
  status?: string;
  reason?: string | null;
  pause_kind?: string | null;        // 'tier2' | 'scope'
  blocked_hosts?: string[] | null;
  finding?: { title: string; severity: string; target: string; description: string };
};

// A long run can emit thousands of events; render only the most recent slice as DOM rows
// (the tail is what matters in a live log) and note the count rather than drop them silently.
const MAX_LOG_EVENTS = 500;


export function AutopilotRunner({ engagement, gate }: { engagement: Engagement | null; gate?: { ok: boolean; reason: string } }) {
  const gated = !!gate && !gate.ok;
  const [preview, setPreview] = useState<AutopilotPreview | null>(null);
  const [phrase, setPhrase] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<WireEvent[]>([]);
  const [paused, setPaused] = useState<WireEvent | null>(null);
  const [done, setDone] = useState<{ status: string; reason?: string | null } | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const engIdRef = useRef(engagement?.id);   // latest engagement id — guards the start()-await race
  const logRef = useRef<HTMLDivElement | null>(null);
  // Auto-scroll the log only while pinned to the bottom, so a new event never fights an
  // operator who has scrolled up to read an earlier step.
  const logPinnedRef = useRef(true);

  // Liveness clock: ticks once a second while a run is active so silence from a
  // slow, output-less tool (nmap -sC, ffuf…) doesn't read as "frozen".
  const [nowTs, setNowTs] = useState(0);
  const runStartTs = useRef(0);
  const lastEventTs = useRef(0);

  useEffect(() => () => { wsRef.current?.close(); wsRef.current = null; }, []);
  useEffect(() => { if (logPinnedRef.current) logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [events]);
  useEffect(() => {
    if (!runId || done) return;
    const id = setInterval(() => setNowTs(Date.now()), 1000);
    return () => clearInterval(id);
  }, [runId, done]);
  // Mark each incoming event as the start of the next (silent) step.
  useEffect(() => { if (events.length) lastEventTs.current = Date.now(); }, [events.length]);

  // Reset everything when the selected engagement changes.
  useEffect(() => {
    engIdRef.current = engagement?.id;
    wsRef.current?.close(); wsRef.current = null;
    setPreview(null); setPhrase(''); setError(null); setRunId(null);
    setEvents([]); setPaused(null); setDone(null);
    runStartTs.current = 0; lastEventTs.current = 0;
  }, [engagement?.id]);

  const send = useCallback((msg: object) => {
    wsRef.current?.send(JSON.stringify(msg));
  }, []);

  async function handlePreview() {
    if (!engagement) return;
    setLoading(true); setError(null);
    try {
      setPreview(await autopilotPreview(engagement.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Preview failed');
    } finally {
      setLoading(false);
    }
  }

  async function handleStart() {
    if (!engagement || !preview) return;
    setLoading(true); setError(null);
    const startedFor = engagement.id;
    try {
      const { run_id } = await autopilotStart(engagement.id, phrase);
      if (engIdRef.current !== startedFor) return;   // engagement switched during the await — abandon this run
      setRunId(run_id);
      setEvents([]); setDone(null); setPaused(null);
      const t0 = Date.now();
      runStartTs.current = t0; lastEventTs.current = t0; setNowTs(t0);
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${protocol}//${window.location.host}/ws/autopilot`);
      wsRef.current = ws;
      ws.onopen = () => ws.send(JSON.stringify({ type: 'start', run_id }));
      ws.onmessage = (ev) => {
        if (wsRef.current !== ws) return;   // ignore frames from a superseded socket
        const data = parseWireFrame<WireEvent>(ev.data);
        if (!data) return;                  // malformed frame — drop it, don't freeze the run (C2)
        if (data.type === 'auto_paused') setPaused(data);
        else if (data.type === 'auto_done') setDone({ status: data.status || 'done', reason: data.reason });
        else if (data.type === 'error') setError(data.reason || 'run error');
        if (data.type !== 'error') setEvents((prev) => [...prev, data]);
      };
      // A dropped/errored socket must reach a terminal state so the spinner stops (C1).
      // `prev ?? …` never overwrites a status the server already reported via auto_done.
      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        setError('WebSocket error');
        setDone((prev) => prev ?? { status: 'error', reason: 'connection error' });
      };
      // An UNEXPECTED close (no auto_done first) does NOT mean the run stopped — the autonomous
      // engine keeps executing server-side. Report an honest 'disconnected' (not 'aborted', which
      // would falsely claim the run ended) so the operator knows to reopen to reconnect.
      ws.onclose = () => {
        if (wsRef.current !== ws) return;
        setDone((prev) => prev ?? { status: 'disconnected',
          reason: 'connection lost. The run may still be executing on the server; reopen to reconnect' });
      };
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Start failed');
    } finally {
      setLoading(false);
    }
  }

  function handleConfirm() {
    if (!runId) return;
    setPaused(null);
    send({ type: 'confirm', run_id: runId });
  }

  function handleHalt() {
    if (!runId) return;
    setPaused(null);
    send({ type: 'halt', run_id: runId });
  }

  const norm = (s: string) => s.trim().replace(/\s+/g, ' ').toLowerCase();
  const phraseOk = !!preview && norm(phrase) === norm(preview.auth_phrase);
  const running = !!runId && !done;
  const fmtDur = (s: number) => `${Math.floor(Math.max(0, s) / 60)}:${String(Math.max(0, s) % 60).padStart(2, '0')}`;
  const totalElapsed = runStartTs.current ? Math.floor((nowTs - runStartTs.current) / 1000) : 0;
  const sinceStep = lastEventTs.current ? Math.floor((nowTs - lastEventTs.current) / 1000) : 0;

  return (
    <div style={{ borderRadius: 6, border: '1px solid var(--bronze)', background: 'rgba(var(--bronze-rgb),0.06)', overflow: 'hidden' }}>
      <div style={{ padding: '10px 14px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', gap: 10 }}>
        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--bronze-bright)' }}>⚔ Autonomous Run</span>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>full-auto web-app playbook · scope and tier gated</span>
        {runId && (
          <span style={{
            marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 6,
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)',
            color: done ? 'var(--green)' : paused ? 'var(--orange)' : 'var(--bronze-bright)',
          }}>
            {running && !paused && <span className="scan-dot" aria-hidden="true" />}
            {done ? 'finished' : paused ? 'paused' : 'running'} · {fmtDur(totalElapsed)}
          </span>
        )}
      </div>

      <div style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 14 }}>
        {!engagement && (
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>Select an engagement to enable autonomous runs.</div>
        )}

        {engagement && gated && (
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--orange)' }}>{gate!.reason}</div>
        )}

        {engagement && !gated && !preview && !runId && (
          <Button variant="secondary" onClick={handlePreview} disabled={loading}
            style={{ alignSelf: 'flex-start', padding: '8px 14px', fontSize: 'var(--text-base)' }}>
            {loading ? 'Resolving…' : 'Prepare autonomous run'}
          </Button>
        )}

        {preview && !runId && (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: '120px 1fr', gap: '6px 12px', fontSize: 'var(--text-base)' }}>
              <Meta label="Target" value={preview.target || 'none in scope'} />
              <Meta label="In scope" value={preview.in_scope ? '✓ yes' : '✗ no'} color={preview.in_scope ? 'var(--green)' : 'var(--red)'} />
              <Meta label="Tier ceiling" value={preview.tier_ceiling === 1 ? 'Tier 1: passive only' : 'Tier 2: exploitation (confirm-gated)'} />
              <Meta label="Stages" value={preview.stages.join(' → ')} />
              <Meta label="Tools" value={preview.tools_to_run.join(', ') || 'none enabled'} />
              <Meta label="Budget" value={`${preview.step_cap} steps · ${Math.round(preview.time_cap_secs / 60)} min`} />
            </div>

            {!preview.in_scope && (
              <div style={{ fontSize: 'var(--text-base)', color: 'var(--red)' }}>{preview.scope_reason}</div>
            )}

            {preview.in_scope && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6, border: '1px solid color-mix(in srgb, var(--red) 30%, transparent)', background: 'color-mix(in srgb, var(--red) 7%, transparent)' }}>
                <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                  ⚔ Speak the oath to march on <code style={{ color: 'var(--text-primary)' }}>{preview.target}</code>. Type <code style={{ color: 'var(--bronze-bright)' }}>{preview.auth_phrase}</code> to authorize.
                </div>
                <Input value={phrase} onChange={(e) => setPhrase(e.target.value)} placeholder={preview.auth_phrase} />
                <Button variant="primary" onClick={handleStart} disabled={!phraseOk || loading}
                  style={{ alignSelf: 'flex-start', padding: '8px 16px', fontSize: 'var(--text-base)' }}>
                  {loading ? <><span className="spinner on-current" aria-hidden="true" style={{ marginRight: 6 }} />Starting…</> : '▶ Authorize'}
                </Button>
              </div>
            )}
          </>
        )}

        {error && <Alert tone="error">{error}</Alert>}

        {runId && (
          <>
            <div ref={logRef}
              onScroll={(ev) => { const el = ev.currentTarget; logPinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40; }}
              style={{ maxHeight: 320, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
              {events.length > MAX_LOG_EVENTS && (
                <div style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>
                  showing last {MAX_LOG_EVENTS} of {events.length} events
                </div>
              )}
              {events.slice(-MAX_LOG_EVENTS).map((e, i) => <EventRow key={i} e={e} />)}
            </div>

            {running && !paused && (() => {
              // Soft hint that the current step is unusually long. The executor still hard-kills
              // a command at its per-command timeout (~300s); this just flags "slow, not stuck".
              const slow = events.length > 0 && sinceStep >= 150;
              const accent = slow ? 'var(--orange)' : 'var(--text-secondary)';
              return (
                <div style={{
                  display: 'flex', alignItems: 'center', gap: 8, padding: '6px 10px', borderRadius: 6,
                  border: `1px solid ${slow ? 'rgba(245,158,11,0.4)' : 'var(--border)'}`,
                  background: slow ? 'rgba(245,158,11,0.06)' : 'var(--bg-surface)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
                }}>
                  <span className="spinner" aria-hidden="true" />
                  <span>{slow ? 'still working (long step)…' : 'working…'}</span>
                  <span style={{ marginLeft: 'auto', color: accent }}>
                    {events.length ? `${fmtDur(sinceStep)} since last step` : `awaiting first step · ${fmtDur(totalElapsed)}`}
                  </span>
                </div>
              );
            })()}

            {paused && paused.pause_kind === 'scope' && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 12px', borderRadius: 6, border: '1px solid color-mix(in srgb, var(--red) 45%, transparent)', background: 'color-mix(in srgb, var(--red) 8%, transparent)' }}>
                <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                  ⚠ New host not in scope:&nbsp;
                  <code style={{ color: 'var(--red)' }}>{(paused.blocked_hosts || []).join(', ') || 'unknown'}</code>
                  . Authorize and scan?
                  <span style={{ display: 'block', marginTop: 2, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{paused.command}</span>
                </span>
                <Button variant="primary" onClick={handleConfirm} style={{ marginLeft: 'auto', padding: '5px 12px', fontSize: 'var(--text-sm)' }}>Authorize &amp; run</Button>
                <Button variant="secondary" onClick={handleHalt} style={{ padding: '5px 12px', fontSize: 'var(--text-sm)' }}>Halt</Button>
              </div>
            )}

            {paused && paused.pause_kind !== 'scope' && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 12px', borderRadius: 6, border: '1px solid rgba(245,158,11,0.4)', background: 'rgba(245,158,11,0.08)' }}>
                <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                  Tier-2 step needs confirmation:&nbsp;<code style={{ color: 'var(--text-primary)' }}>{paused.command}</code>
                </span>
                <Button variant="primary" onClick={handleConfirm} style={{ marginLeft: 'auto', padding: '5px 12px', fontSize: 'var(--text-sm)' }}>Confirm and run</Button>
                <Button variant="secondary" onClick={handleHalt} style={{ padding: '5px 12px', fontSize: 'var(--text-sm)' }}>Halt</Button>
              </div>
            )}

            {running && !paused && (
              <Button variant="secondary" onClick={handleHalt} style={{ alignSelf: 'flex-start', padding: '6px 14px', fontSize: 'var(--text-sm)' }}>■ Halt run</Button>
            )}

            {done && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 12px', borderRadius: 6, border: '1px solid var(--border)', background: 'var(--bg-surface)' }}>
                <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                  Run {done.status}{done.reason ? ` (${done.reason})` : ''}.
                </span>
                {engagement && runId && (
                  <a href={autopilotReportUrl(runId, engagement.id)} target="_blank" rel="noreferrer"
                    className="btn-primary" style={{ marginLeft: 'auto', padding: '6px 14px', fontSize: 'var(--text-sm)', textDecoration: 'none' }}>
                    Open Autonomous Pentest Report ↗
                  </a>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function Meta({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <>
      <span style={{ color: 'var(--text-muted)' }}>{label}</span>
      <span style={{ color: color || 'var(--text-secondary)', wordBreak: 'break-word' }}>{value}</span>
    </>
  );
}

function EventRow({ e }: { e: WireEvent }) {
  if (e.type === 'auto_finding' && e.finding) {
    const sev = e.finding.severity?.toLowerCase() || 'info';
    return (
      <div style={{ color: 'var(--text-secondary)' }}>
        <span style={{ color: severityColor(sev), fontWeight: 600 }}>● {sev.toUpperCase()}</span>
        &nbsp;{e.finding.title} <span style={{ color: 'var(--text-muted)' }}>· {e.finding.target}</span>
      </div>
    );
  }
  if (e.type === 'auto_done') {
    const ok = e.status === 'done';
    const col = ok ? 'var(--green)' : e.status === 'halted' ? 'var(--text-muted)' : 'var(--red)';
    const mark = ok ? '✓' : e.status === 'halted' ? '■' : '✕';
    return <div style={{ color: col }}>{mark} run {e.status}{e.reason ? ` (${e.reason})` : ''}</div>;
  }

  const kind = e.kind || '';
  const stage = e.stage || '—';

  // Stage transitions are informational, not failures — render distinctly (never red).
  if (kind === 'stage_advanced' || kind === 'stage_skipped') {
    const note = kind === 'stage_skipped'
      ? 'skipped: no enabled tools'
      : e.reason === 'stage_cap'
        ? 'step budget reached, advancing'
        : 'stage complete, advancing';
    return (
      <div style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>
        <span style={{ color: 'var(--bronze-bright)', fontStyle: 'normal' }}>[{stage}]</span> → {note}
      </div>
    );
  }

  const tag = kind === 'executed' ? '$' : kind === 'paused' ? '⏸' : kind === 'rejected' ? '⊘' : '·';
  // Reason severity: red only for genuine stops/blocks; amber for skips/rejects; muted else.
  const envErr = e.reason === 'environment_error';
  const isError = kind === 'stopped' || e.status === 'error' || e.status === 'blocked';
  const reasonColor = isError ? 'var(--red)'
    : (kind === 'rejected' || envErr) ? 'var(--orange)'
    : 'var(--text-muted)';
  const reasonText = envErr ? 'environment error: skipped, not counted' : e.reason;
  return (
    // data-nogreek: the run log is DATA — real commands/output must never be ciphered
    // by the brand transform (a Greekified `-H` reads as `-Ħ` and breaks copy-paste).
    <div style={{ color: 'var(--text-muted)' }} data-nogreek>
      <span style={{ color: 'var(--bronze-bright)' }}>[{stage}]</span> {tag}{' '}
      {e.command || e.kind}
      {reasonText ? <span style={{ color: reasonColor }}> · {reasonText}</span> : null}
    </div>
  );
}
