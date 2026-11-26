import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import type { Engagement } from '../types';
import {
  reconRunStart, openReconReport, fetchReconSettings, getFunnel, bulkSelectFunnel,
  type ReconAutonomy, type FunnelNode,
} from '../api';
import { Button, Input } from './ui';
import TabIcon from './TabIcons';
import { chime } from '../chime';
import { parseWireFrame } from '../wireEvent';

// Surus is the recon engine: two autonomous modes from one console. PASSIVE runs OSINT + owner
// attribution and touches nothing; ACTIVE runs passive first, then drives the active funnel under
// the operator's autonomy dial + scope gate. Both are authorized by the typed oath.

// The domain/IP under test for an engagement — first in-scope host, IP, then CIDR.
function primaryTarget(engagement: Engagement | null): string {
  const sc = engagement?.scope;
  if (!sc) return '';
  return (sc.domains?.[0] || sc.ips?.[0] || sc.cidrs?.[0] || '').trim();
}

type Mode = 'passive' | 'active';

const AUTH_PHRASE = 'Hannibal ad portas';
const normOath = (s: string) => s.trim().replace(/\s+/g, ' ').toLowerCase();

// Rail bands. The funnel ends at SELECT — the old PORTS/DEEP cohort stages are retired (per-host
// Scan panel replaced them), so the active band stops there.
const PASSIVE_STAGES: { key: string; label: string }[] = [
  { key: 'passive', label: 'Seed' },
  { key: 'attribution', label: 'Attrib' },
];
const ACTIVE_STAGES: { key: string; label: string }[] = [
  { key: 'resolve', label: 'Resolve' },
  { key: 'liveness', label: 'Liveness' },
  { key: 'visual', label: 'Visual' },
  { key: 'fingerprint', label: 'Finger' },
  { key: 'select', label: 'Select' },
];

const AUTONOMY_OPTS: { key: ReconAutonomy; label: string; desc: string }[] = [
  { key: 'approve-each', label: 'Approve Each', desc: 'Pause before every probe. Maximum control.' },
  { key: 'approve-per-phase', label: 'Approve Per Phase', desc: 'Pause at each stage boundary.' },
  { key: 'auto-within-scope', label: 'Auto Within Scope', desc: 'Run straight through in scope.' },
];

type StageState = 'pending' | 'active' | 'done' | 'paused' | 'error';

// A wire frame from the recon driver/manager over /ws/recon. Flat dicts; run_id is attached by the
// server for multi-run sockets (we drive one, so it is ignored here).
interface WireEvent {
  type: string;          // recon_stage | recon_node | recon_paused | recon_done | recon_error | recon_busy | error
  event?: string;        // start | done   (recon_stage)
  stage?: string;        // passive | attribution | resolve | liveness | visual | fingerprint | select
  kind?: string;         // recon_node sub-kind (seed finding / attribution candidate)
  pause_kind?: string;   // stage | select  (recon_paused)
  status?: string;       // done | failed | halted  (recon_done)
  content?: string;      // error text
  seeded?: number;       // passive done count
  owned?: number; candidates?: number; asns?: number;   // attribution done summary
  value?: string; detail?: string; message?: string;
}

interface Props { engagement: Engagement | null }

export function SurusPanel({ engagement }: Props) {
  const [mode, setMode] = useState<Mode>('active');
  const [target, setTarget] = useState('');
  const [autonomy, setAutonomy] = useState<ReconAutonomy>('approve-per-phase');
  const [selectTopN, setSelectTopN] = useState(10);
  const [phrase, setPhrase] = useState('');

  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<WireEvent[]>([]);
  const [stages, setStages] = useState<Record<string, StageState>>({});
  const [counts, setCounts] = useState<Record<string, string>>({});
  const [paused, setPaused] = useState<WireEvent | null>(null);
  const [cands, setCands] = useState<FunnelNode[] | null>(null);
  const [picks, setPicks] = useState<Set<string>>(new Set());
  const [done, setDone] = useState<{ status: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);

  const wsRef = useRef<WebSocket | null>(null);
  const engIdRef = useRef(engagement?.id);
  const logRef = useRef<HTMLDivElement | null>(null);
  const logPinnedRef = useRef(true);
  const startedRef = useRef<number>(0);
  const dialTouchedRef = useRef(false);   // set once the operator edits the dial/cap, so a late settings fetch can't clobber them

  const running = runId !== null && done === null;
  const phraseOk = normOath(phrase) === normOath(AUTH_PHRASE);
  const canStart = !!engagement && !running && !!target.trim() && phraseOk;

  // Load the engagement's configured recon dial defaults when a fresh set-up opens.
  useEffect(() => {
    let live = true;
    fetchReconSettings().then(s => {
      if (!live || dialTouchedRef.current) return;   // operator already adjusted the dial/cap — don't clobber their choice
      setAutonomy(s.autonomy); setSelectTopN(s.select_top_n);
    }).catch(() => { /* keep the component defaults if settings fetch fails */ });
    return () => { live = false; };
  }, []);

  useEffect(() => () => { wsRef.current?.close(); wsRef.current = null; }, []);
  useEffect(() => { if (logPinnedRef.current) logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [events]);

  // Elapsed clock while a run is live.
  useEffect(() => {
    if (!running) return;
    const id = setInterval(() => setElapsed(Math.floor((Date.now() - startedRef.current) / 1000)), 1000);
    return () => clearInterval(id);
  }, [running]);

  // Reset when the engagement changes.
  useEffect(() => {
    engIdRef.current = engagement?.id;
    wsRef.current?.close(); wsRef.current = null;
    setTarget(primaryTarget(engagement));
    setPhrase(''); setRunId(null); setEvents([]); setStages({}); setCounts({});
    setPaused(null); setCands(null); setPicks(new Set()); setDone(null); setError(null); setElapsed(0);
  }, [engagement?.id]);

  const send = useCallback((msg: object) => { wsRef.current?.send(JSON.stringify(msg)); }, []);

  // Fetch the scored cohort for an operator SELECT pause: alive nodes, highest score first.
  const loadCandidates = useCallback(async (engId: string) => {
    try {
      const f = await getFunnel(engId);
      const alive = f.nodes.filter(n => n.alive).sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
      setCands(alive);
      setPicks(new Set(alive.filter(n => n.selected).map(n => n.value)));
    } catch {
      setCands([]);   // couldn't load — the operator can still Authorize (the server keeps prior picks) or Halt
    }
  }, []);

  const applyFrame = useCallback((d: WireEvent, engId: string) => {
    if (d.type === 'recon_stage') {
      if (d.stage && d.event === 'start') setStages(p => ({ ...p, [d.stage!]: 'active' }));
      if (d.stage && d.event === 'done') {
        setStages(p => ({ ...p, [d.stage!]: 'done' }));
        if (d.stage === 'passive' && typeof d.seeded === 'number') setCounts(p => ({ ...p, passive: `${d.seeded} hosts` }));
        if (d.stage === 'attribution' && typeof d.owned === 'number') setCounts(p => ({ ...p, attribution: `${d.owned} owned` }));
      }
    } else if (d.type === 'recon_error') {
      if (d.stage) setStages(p => ({ ...p, [d.stage!]: 'error' }));
    } else if (d.type === 'recon_paused') {
      setPaused(d);
      if (d.stage) setStages(p => ({ ...p, [d.stage!]: 'paused' }));
      if (d.pause_kind === 'select') loadCandidates(engId);
    } else if (d.type === 'recon_done') {
      setDone({ status: d.status || 'done' });
      setPaused(null); setCands(null);
      chime('surus');
    } else if (d.type === 'error') {
      setError(d.content || 'run error');
    }
    // recon_node / recon_busy / recon_halt_ack flow to the log only.
    if (d.type !== 'recon_halt_ack') setEvents(prev => [...prev, d]);
  }, [loadCandidates]);

  async function start() {
    if (!engagement || !canStart) return;
    const passiveOnly = mode === 'passive';
    setError(null); setEvents([]); setStages({}); setCounts({}); setPaused(null); setCands(null); setDone(null);
    wsRef.current?.close(); wsRef.current = null;
    const startedFor = engagement.id;
    try {
      const { run_id } = await reconRunStart(engagement.id, target.trim(),
        passiveOnly ? { passiveOnly: true, phrase } : { autonomy, selectTopN, phrase });
      if (engIdRef.current !== startedFor) return;   // engagement switched during the await — abandon
      setRunId(run_id); startedRef.current = Date.now(); setElapsed(0);
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${protocol}//${window.location.host}/ws/recon`);
      wsRef.current = ws;
      ws.onopen = () => ws.send(JSON.stringify({ type: 'start', run_id }));
      ws.onmessage = (ev) => {
        if (wsRef.current !== ws) return;            // ignore frames from a superseded socket
        const data = parseWireFrame<WireEvent>(ev.data);
        if (!data) return;                           // malformed frame — drop it, don't freeze the run
        applyFrame(data, startedFor);
      };
      // A dropped socket must reach a terminal state so the spinner stops. `prev ?? …` never
      // overwrites a status the server already reported via recon_done.
      ws.onerror = () => { if (wsRef.current === ws) { setError('WebSocket error'); setDone(prev => prev ?? { status: 'error' }); } };
      // An UNEXPECTED close (no recon_done first) does NOT stop the run — the engine keeps running
      // server-side, the funnel persists per stage. Report an honest 'disconnected' so the operator
      // knows to reopen to reconnect rather than believing it ended.
      ws.onclose = () => { if (wsRef.current === ws) setDone(prev => prev ?? { status: 'disconnected' }); };
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Recon start failed');
      setRunId(null);
    }
  }

  function approveStage() { if (runId) { setPaused(null); send({ type: 'advance', run_id: runId }); } }
  function halt() { if (runId) { setPaused(null); send({ type: 'halt', run_id: runId }); } }

  // Promote the operator's checked hosts and advance past the SELECT gate. The unchecked ones are
  // eliminated at the gate (SELECT is terminal), so this is gated on picks.size > 0 in the UI — to
  // stop WITHOUT dropping the cohort, the operator halts (the funnel persists for a later run).
  async function authorizeSelect() {
    if (!runId || !engagement) return;
    const all = (cands || []).map(n => n.value);
    const chosen = all.filter(v => picks.has(v));
    const rest = all.filter(v => !picks.has(v));
    try {
      if (chosen.length) await bulkSelectFunnel(engagement.id, chosen, true);
      if (rest.length) await bulkSelectFunnel(engagement.id, rest, false);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'select failed'); return;
    }
    setPaused(null); setCands(null);
    send({ type: 'advance', run_id: runId });
  }

  const togglePick = (v: string) => setPicks(p => { const n = new Set(p); if (n.has(v)) n.delete(v); else n.add(v); return n; });

  const aliveFromPassive = counts.passive || '';
  const fmtElapsed = useMemo(() => {
    const m = Math.floor(elapsed / 60), s = elapsed % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }, [elapsed]);

  if (!engagement) return <div className="empty-state">Select an engagement to run reconnaissance.</div>;

  // ── live view ──────────────────────────────────────────────────────────────
  if (running || done) {
    const terminal = done ? done.status : null;
    const pillOk = terminal === 'done';
    return (
      <div style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10 }}>
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', color: 'var(--bronze-bright)', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <TabIcon name="mars" size={13} /> {target}
          </span>
          <Pill tone={done ? (pillOk ? 'ok' : 'err') : 'paused'} live={!done}>
            {done ? `Run ${terminal}` : paused ? `Paused · ${paused.pause_kind === 'select' ? 'SELECT' : paused.stage || 'stage'}` : 'Running'}
          </Pill>
          <span style={{ flex: 1 }} />
          {running && <Button onClick={halt}>Halt</Button>}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 16px', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
          <span>mode <b style={{ color: 'var(--text-secondary)' }}>Autonomous {mode === 'passive' ? 'Passive' : 'Active'}</b></span>
          {mode === 'active' && <span>autonomy <b style={{ color: 'var(--text-secondary)' }}>{AUTONOMY_OPTS.find(o => o.key === autonomy)?.label ?? autonomy}</b></span>}
          <span>elapsed <b style={{ color: 'var(--text-secondary)' }}>{fmtElapsed}</b></span>
          {aliveFromPassive && <span>seed <b style={{ color: 'var(--text-secondary)' }}>{aliveFromPassive}</b></span>}
          {mode === 'active' && <span>SELECT cap <b style={{ color: 'var(--text-secondary)' }}>{selectTopN}</b></span>}
        </div>

        {/* stage rail — passive + active bands */}
        <div style={{ overflowX: 'auto' }}>
          <div style={{ display: 'flex', gap: 16, minWidth: 'max-content' }}>
            <StageBand label="Passive · no target traffic" stages={PASSIVE_STAGES} state={stages} counts={counts} />
            <StageBand label="Active · gated funnel" stages={ACTIVE_STAGES} state={stages} counts={counts}
              dimmed={mode === 'passive'} dimNote="passive mode" />
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: cands ? 'minmax(0,1.35fr) minmax(0,1fr)' : '1fr', gap: 16, alignItems: 'start' }}>
          {/* live log */}
          <div style={{ minWidth: 0 }}>
            <SecLabel>Live stream · /ws/recon</SecLabel>
            <div ref={logRef}
              onScroll={(ev) => { const el = ev.currentTarget; logPinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40; }}
              style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 10, maxHeight: 340, overflowY: 'auto', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}>
              {events.length === 0 && <div style={{ color: 'var(--text-muted)' }}>Marshalling recon against {target}…</div>}
              {events.map((e, i) => <LogLine key={i} e={e} />)}
            </div>
          </div>

          {/* inline SELECT pause */}
          {cands && (
            <div style={{ minWidth: 0 }}>
              <SecLabel>SELECT — promote targets</SecLabel>
              <div style={{ maxHeight: 300, overflowY: 'auto' }}>
                {cands.length === 0 && <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>No scored hosts to promote — Authorize to finish, or Halt.</div>}
                {cands.map((n, i) => {
                  const over = i >= selectTopN;
                  return (
                    <div key={n.value}>
                      {i === selectTopN && <Cutline>score cutoff · top {selectTopN}</Cutline>}
                      <label style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '7px 9px', borderRadius: 6, background: 'var(--bg-surface)', border: '1px solid var(--border)', marginBottom: 5, opacity: over ? 0.72 : 1, cursor: 'pointer' }}>
                        <input type="checkbox" checked={picks.has(n.value)} onChange={() => togglePick(n.value)} style={{ accentColor: 'var(--bronze)', width: 15, height: 15, flex: 'none' }} />
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{n.value}</span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--bronze-bright)', flex: 'none' }}>{(n.score ?? 0).toFixed(2)}</span>
                      </label>
                    </div>
                  );
                })}
              </div>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--text-muted)', margin: '4px 0 8px' }}>
                Promoting <b style={{ color: 'var(--bronze-bright)' }}>{picks.size}</b> of {cands.length}.
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {/* Disabled only when there ARE candidates but none are picked (authorizing zero would
                    eliminate the whole cohort at this terminal gate). An EMPTY cohort is not a
                    dead-end: Authorize advances to finish the run, matching the on-screen hint. */}
                <Button variant="primary" onClick={authorizeSelect} disabled={cands.length > 0 && picks.size === 0}>Authorize + continue</Button>
                <Button onClick={halt}>Halt</Button>
              </div>
            </div>
          )}
        </div>

        {/* stage-boundary (approve-*) pause — no candidate list, just gate the next stage */}
        {paused && paused.pause_kind !== 'select' && !done && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6,
            border: '1px solid color-mix(in srgb, var(--yellow) 45%, var(--border))', background: 'color-mix(in srgb, var(--yellow) 10%, transparent)' }}>
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
              Approve the next active stage:&nbsp;<code style={{ color: 'var(--text-primary)' }}>{paused.stage}</code>. It sends packets to the target under the scope gate.
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <Button variant="primary" onClick={approveStage}>Authorize + run</Button>
              <Button onClick={halt}>Halt</Button>
            </div>
          </div>
        )}

        {error && <div style={{ fontSize: 'var(--text-base)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{error}</div>}

        {/* done + report link */}
        {done && (
          <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--bronze-bright)' }}>
            <span>Recon {terminal}{terminal === 'disconnected' ? ' — reopen the engagement to reconnect' : ''}.</span>
            {pillOk && <a onClick={() => openReconReport(engagement.id)} style={{ color: 'var(--bronze-bright)', cursor: 'pointer' }}>Open Recon Report ↗</a>}
            <a onClick={() => { setRunId(null); setDone(null); setEvents([]); setStages({}); setCounts({}); setElapsed(0); setPaused(null); setCands(null); setPicks(new Set()); setError(null); }} style={{ color: 'var(--text-muted)', cursor: 'pointer' }}>New run</a>
          </div>
        )}
      </div>
    );
  }

  // ── set-up view ────────────────────────────────────────────────────────────
  return (
    <div style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', color: 'var(--text-primary)', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 6 }}><TabIcon name="mars" size={13} /> Surus · recon engine</div>
        <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', marginTop: 2, maxWidth: '64ch' }}>
          Two autonomous recon modes from one console — <strong style={{ color: 'var(--text-secondary)' }}>passive</strong> OSINT that touches nothing, and an <strong style={{ color: 'var(--text-secondary)' }}>active</strong> funnel that runs under your gate. Pick the mode, affirm the oath, then watch it run.
        </div>
      </div>

      {/* mode picker */}
      <div style={{ display: 'flex', gap: 8 }}>
        <ModeCard active={mode === 'passive'} onClick={() => setMode('passive')} title="Autonomous Passive"
          desc="crt.sh · theHarvester · SEC · ARIN · breach + owner attribution. Zero target traffic — safe to run unattended." />
        <ModeCard active={mode === 'active'} onClick={() => setMode('active')} title="Autonomous Active"
          desc="Runs passive first (or reuses a recent passive sweep), then drives the active funnel under your autonomy dial + scope gate." />
      </div>

      {/* target */}
      <Field label="Target" hint={mode === 'active'
        ? 'Seeds passive OSINT from this apex; active mode then drives what resolves in scope.'
        : 'Seeds passive OSINT from this apex. No packets are sent to the target.'}>
        <Input value={target} onChange={e => setTarget(e.target.value)}
          placeholder="in-scope apex (host or domain)" onKeyDown={e => { if (e.key === 'Enter' && canStart) start(); }}
          style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', padding: '8px 10px' }} />
      </Field>

      {/* autonomy + SELECT cap — active only (nothing to gate in passive, so they collapse) */}
      {mode === 'active' && (
        <>
          <Field label="Autonomy" hint="Passive OSINT runs at every level — it sends no target traffic.">
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
              {AUTONOMY_OPTS.map(o => (
                <button key={o.key} type="button" onClick={() => { dialTouchedRef.current = true; setAutonomy(o.key); }}
                  style={{ textAlign: 'left', padding: 11, borderRadius: 7, cursor: 'pointer', color: 'var(--text-primary)',
                    border: `1px solid ${autonomy === o.key ? 'var(--bronze)' : 'var(--border)'}`,
                    background: autonomy === o.key ? 'rgba(var(--bronze-rgb),0.12)' : 'var(--bg-surface)' }}>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: autonomy === o.key ? 'var(--bronze-bright)' : 'var(--text-secondary)' }}>{o.label}</div>
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 4, lineHeight: 1.4 }}>{o.desc}</div>
                </button>
              ))}
            </div>
          </Field>

          <Field label="SELECT auto-promotion cap" hint="Top-N hosts by funnel score promote automatically; the rest go to the operator.">
            <div style={{ display: 'inline-flex', alignItems: 'center', border: '1px solid var(--border)', borderRadius: 7, overflow: 'hidden', background: 'var(--bg-surface)', width: 'max-content' }}>
              <button type="button" onClick={() => { dialTouchedRef.current = true; setSelectTopN(v => Math.max(1, v - 1)); }} style={stepBtn}>−</button>
              <span style={{ fontFamily: 'var(--font-mono)', minWidth: 46, textAlign: 'center', fontSize: 'var(--text-md)' }}>{selectTopN}</span>
              <button type="button" onClick={() => { dialTouchedRef.current = true; setSelectTopN(v => Math.min(50, v + 1)); }} style={stepBtn}>+</button>
            </div>
          </Field>
        </>
      )}

      {/* scope-expansion note */}
      <div style={{ display: 'flex', gap: 9, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.5, padding: '10px 12px', background: 'var(--bg-surface)', border: '1px solid var(--border)', borderLeft: '2px solid var(--bronze)', borderRadius: '0 6px 6px 0' }}>
        <span><b style={{ color: 'var(--text-secondary)' }}>Scope expansion always pauses.</b> Attribution surfaces owned-domain and ASN candidates for review only — they are never pulled into scope automatically.</span>
      </div>

      {/* oath */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6,
        border: '1px solid color-mix(in srgb, var(--bronze) 32%, transparent)', background: 'color-mix(in srgb, var(--bronze) 7%, transparent)' }}>
        <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
          {target.trim()
            ? <>Type <code style={{ color: 'var(--bronze-bright)' }}>{AUTH_PHRASE}</code> to authorize this recon run on <code style={{ color: 'var(--text-primary)' }}>{target.trim()}</code>.</>
            : <>Set a target above, then type <code style={{ color: 'var(--bronze-bright)' }}>{AUTH_PHRASE}</code> to authorize.</>}
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <Input value={phrase} onChange={e => setPhrase(e.target.value)}
            placeholder={AUTH_PHRASE} onKeyDown={e => { if (e.key === 'Enter' && canStart) start(); }}
            style={{ flex: 1, minWidth: 220, fontFamily: 'var(--font-display, var(--font-mono))', fontSize: 'var(--text-md)', padding: '8px 10px' }} />
          <Button variant="primary" onClick={start} disabled={!canStart}>
            {mode === 'passive' ? 'Begin passive recon' : 'Begin active recon'}
          </Button>
        </div>
      </div>

      {error && <div style={{ fontSize: 'var(--text-base)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{error}</div>}
    </div>
  );
}

// ── small presentational helpers ──────────────────────────────────────────────
const stepBtn: CSSProperties = { background: 'var(--bg-surface-2, var(--bg-surface))', color: 'var(--text-primary)', border: 0, width: 36, height: 36, fontSize: 18, cursor: 'pointer' };

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
      <label style={{ fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 500 }}>{label}</label>
      {children}
      {hint && <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{hint}</span>}
    </div>
  );
}

function ModeCard({ active, onClick, title, desc }: { active: boolean; onClick: () => void; title: string; desc: string }) {
  return (
    <button type="button" onClick={onClick}
      style={{ flex: 1, textAlign: 'left', padding: 12, borderRadius: 8, cursor: 'pointer', color: 'var(--text-primary)',
        border: `1px solid ${active ? 'var(--bronze)' : 'var(--border)'}`,
        background: active ? 'rgba(var(--bronze-rgb),0.12)' : 'var(--bg-surface)' }}>
      <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', fontWeight: 600, color: active ? 'var(--bronze-bright)' : 'var(--text-secondary)' }}>{title}</div>
      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 4, lineHeight: 1.45 }}>{desc}</div>
    </button>
  );
}

function SecLabel({ children }: { children: ReactNode }) {
  return <p style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.12em', textTransform: 'uppercase', color: 'var(--text-muted)', margin: '0 0 10px' }}>{children}</p>;
}

function Cutline({ children }: { children: ReactNode }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '8px 0', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.1em', textTransform: 'uppercase' }}>
      <span style={{ height: 1, background: 'var(--border)', flex: 1 }} />{children}<span style={{ height: 1, background: 'var(--border)', flex: 1 }} />
    </div>
  );
}

function Pill({ tone, live, children }: { tone: 'ok' | 'err' | 'paused'; live?: boolean; children: ReactNode }) {
  const color = tone === 'ok' ? 'var(--green)' : tone === 'err' ? 'var(--red)' : 'var(--yellow)';
  return (
    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.08em', textTransform: 'uppercase', padding: '4px 9px', borderRadius: 999, display: 'inline-flex', alignItems: 'center', gap: 6, color, background: `color-mix(in srgb, ${color} 14%, transparent)`, boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 38%, transparent)` }}>
      <span aria-hidden style={{ width: 7, height: 7, borderRadius: 999, background: 'currentColor', animation: live ? 'recon-pulse 1.4s ease-in-out infinite' : undefined }} />{children}
      {live && <style>{'@keyframes recon-pulse{0%,100%{opacity:1}50%{opacity:.3}}'}</style>}
    </span>
  );
}

function StageBand({ label, stages, state, counts, dimmed, dimNote }: {
  label: string; stages: { key: string; label: string }[]; state: Record<string, StageState>;
  counts: Record<string, string>; dimmed?: boolean; dimNote?: string;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.14em', textTransform: 'uppercase', color: 'var(--bronze)', paddingLeft: 2 }}>{label}</span>
      <div style={{ display: 'flex', gap: 6 }}>
        {stages.map(s => {
          const st: StageState = dimmed ? 'pending' : (state[s.key] || 'pending');
          const bar = st === 'done' ? 'var(--green)' : st === 'paused' ? 'var(--yellow)' : st === 'error' ? 'var(--red)' : st === 'active' ? 'var(--bronze)' : 'var(--text-muted)';
          return (
            <div key={s.key} style={{ minWidth: 82, border: `1px solid ${st === 'paused' ? 'color-mix(in srgb, var(--yellow) 55%, var(--border))' : 'var(--border)'}`, borderRadius: 7, padding: '9px 10px 10px', background: 'var(--bg-surface)', position: 'relative', opacity: dimmed ? 0.4 : st === 'pending' ? 0.55 : 1 }}>
              <div style={{ position: 'absolute', left: 10, right: 10, top: 0, height: 2, borderRadius: 2, background: bar }} />
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.08em', textTransform: 'uppercase', color: st === 'pending' ? 'var(--text-muted)' : 'var(--text-primary)' }}>{s.label}</div>
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 3 }}>{dimmed ? (dimNote || '—') : (counts[s.key] || (st === 'done' ? 'done' : st === 'active' ? '…' : st === 'paused' ? 'awaiting' : '—'))}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function LogLine({ e }: { e: WireEvent }) {
  let tag = e.type.replace('recon_', ''); let color = 'var(--text-secondary)';
  if (e.type === 'recon_stage') { tag = 'stage'; color = 'var(--bronze)'; }
  else if (e.type === 'recon_node') { tag = 'node'; color = 'var(--text-primary)'; }
  else if (e.type === 'recon_done') { tag = 'done'; color = 'var(--green)'; }
  else if (e.type === 'recon_paused') { tag = 'pause'; color = 'var(--yellow)'; }
  else if (e.type === 'recon_error' || e.type === 'error') { tag = 'error'; color = 'var(--red)'; }
  else if (e.type === 'recon_busy') { tag = 'busy'; color = 'var(--yellow)'; }
  const body = e.type === 'recon_stage'
    ? `${e.stage} · ${e.event}${typeof e.seeded === 'number' ? ` — seeded ${e.seeded}` : ''}${typeof e.owned === 'number' ? ` — ${e.owned} owned` : ''}`
    : e.type === 'recon_paused' ? `${e.stage || e.pause_kind} · awaiting operator`
    : e.type === 'recon_done' ? `run ${e.status}`
    : (e.value || e.detail || e.content || e.message || e.kind || e.stage || '');
  return (
    <div style={{ display: 'flex', gap: 10, padding: '2px 0', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
      <span style={{ color, flex: 'none' }}>{tag}</span>
      <span style={{ color: 'var(--text-muted)', minWidth: 0 }}>{body}</span>
    </div>
  );
}
