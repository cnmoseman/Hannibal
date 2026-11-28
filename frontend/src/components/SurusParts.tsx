import type { CSSProperties, ReactNode } from 'react';
import type { ReconAutonomy, ReconCaps, ReconPreview } from '../api';
import { Button } from './ui';

// Constants, wire types and small presentational pieces for the Surus recon console
// (SurusPanel.tsx owns the state and the run lifecycle).

// Rail bands. The funnel ends at SELECT — the old PORTS/DEEP cohort stages are retired (per-host
// Scan panel replaced them), so the active band stops there.
export const PASSIVE_STAGES: { key: string; label: string }[] = [
  { key: 'passive', label: 'Seed' },
  { key: 'attribution', label: 'Attrib' },
];
export const ACTIVE_STAGES: { key: string; label: string }[] = [
  { key: 'resolve', label: 'Resolve' },
  { key: 'liveness', label: 'Liveness' },
  { key: 'visual', label: 'Visual' },
  { key: 'fingerprint', label: 'Finger' },
  { key: 'select', label: 'Select' },
];

export const AUTONOMY_OPTS: { key: ReconAutonomy; label: string; desc: string }[] = [
  { key: 'approve-each', label: 'Approve Each', desc: 'Pause before each host\'s probe at every active stage. Maximum control.' },
  { key: 'approve-per-phase', label: 'Approve Per Phase', desc: 'Pause at each stage boundary.' },
  { key: 'auto-within-scope', label: 'Auto Within Scope', desc: 'Run straight through in scope.' },
];

export type StageState = 'pending' | 'active' | 'done' | 'paused' | 'error';

// Labels for the cap named by a `recon_done{status:'capped', cap}` frame.
export const CAP_LABEL: Record<string, string> = { time: 'time cap', hosts: 'host cap', requests: 'request cap', failures: 'failure cap', api_calls: 'passive API budget' };
export const fmtSecs = (n: number) => (n % 3600 === 0 ? `${n / 3600}h` : n % 60 === 0 ? `${n / 60}m` : `${n}s`);

// A wire frame from the recon driver/manager over /ws/recon. Flat dicts; run_id is attached by the
// server for multi-run sockets (we drive one, so it is ignored here).
export interface WireEvent {
  type: string;          // recon_stage | recon_node | recon_paused | recon_done | recon_error | recon_busy | error
  event?: string;        // start | done   (recon_stage)
  stage?: string;        // passive | attribution | resolve | liveness | visual | fingerprint | select
  kind?: string;         // recon_node sub-kind (seed finding / attribution candidate)
  pause_kind?: string;   // stage | probe | select  (recon_paused; probe = one host, approve-each)
  node?: string;         // the host a probe pause / per-host stage event refers to
  remaining?: number;    // hosts still waiting at this stage (probe pause)
  status?: string;       // done | failed | halted | capped  (recon_done)
  cap?: string;          // time | hosts | requests | failures | api_calls  (recon_done when capped)
  content?: string;      // error text
  seeded?: number;       // passive done count
  owned?: number; candidates?: number; asns?: number;   // attribution done summary
  value?: string; detail?: string; message?: string;
}

// ── small presentational helpers ──────────────────────────────────────────────
export const stepBtn: CSSProperties = { background: 'var(--bg-surface-2, var(--bg-surface))', color: 'var(--text-primary)', border: 0, width: 36, height: 36, fontSize: 18, cursor: 'pointer' };

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
      <label style={{ fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 500 }}>{label}</label>
      {children}
      {hint && <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{hint}</span>}
    </div>
  );
}

export function ModeCard({ active, onClick, title, desc }: { active: boolean; onClick: () => void; title: string; desc: string }) {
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

export function SecLabel({ children }: { children: ReactNode }) {
  return <p style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.12em', textTransform: 'uppercase', color: 'var(--text-muted)', margin: '0 0 10px' }}>{children}</p>;
}

export function Cutline({ children }: { children: ReactNode }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '8px 0', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.1em', textTransform: 'uppercase' }}>
      <span style={{ height: 1, background: 'var(--border)', flex: 1 }} />{children}<span style={{ height: 1, background: 'var(--border)', flex: 1 }} />
    </div>
  );
}

export function Pill({ tone, live, children }: { tone: 'ok' | 'err' | 'paused'; live?: boolean; children: ReactNode }) {
  const color = tone === 'ok' ? 'var(--green)' : tone === 'err' ? 'var(--red)' : 'var(--yellow)';
  return (
    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '.08em', textTransform: 'uppercase', padding: '4px 9px', borderRadius: 999, display: 'inline-flex', alignItems: 'center', gap: 6, color, background: `color-mix(in srgb, ${color} 14%, transparent)`, boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 38%, transparent)` }}>
      <span aria-hidden style={{ width: 7, height: 7, borderRadius: 999, background: 'currentColor', animation: live ? 'recon-pulse 1.4s ease-in-out infinite' : undefined }} />{children}
      {live && <style>{'@keyframes recon-pulse{0%,100%{opacity:1}50%{opacity:.3}}'}</style>}
    </span>
  );
}

export function StageBand({ label, stages, state, counts, dimmed, dimNote }: {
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

export function LogLine({ e }: { e: WireEvent }) {
  let tag = e.type.replace('recon_', ''); let color = 'var(--text-secondary)';
  if (e.type === 'recon_stage') { tag = 'stage'; color = 'var(--bronze)'; }
  else if (e.type === 'recon_node' && (e.kind === 'warning' || e.kind === 'error')) { tag = e.kind === 'error' ? 'error' : 'warn'; color = e.kind === 'error' ? 'var(--red)' : 'var(--yellow)'; }
  else if (e.type === 'recon_node') { tag = 'node'; color = 'var(--text-primary)'; }
  else if (e.type === 'recon_done') { tag = 'done'; color = 'var(--green)'; }
  else if (e.type === 'recon_paused') { tag = 'pause'; color = 'var(--yellow)'; }
  else if (e.type === 'recon_error' || e.type === 'error') { tag = 'error'; color = 'var(--red)'; }
  else if (e.type === 'recon_busy') { tag = 'busy'; color = 'var(--yellow)'; }
  const body = e.type === 'recon_stage'
    ? `${e.stage}${e.node ? ` · ${e.node}` : ''} · ${e.event}${typeof e.seeded === 'number' ? ` — seeded ${e.seeded}` : ''}${typeof e.owned === 'number' ? ` — ${e.owned} owned` : ''}`
    : e.type === 'recon_paused' ? `${e.stage || e.pause_kind}${e.pause_kind === 'probe' && e.node ? ` · ${e.node}` : ''} · awaiting operator`
    : e.type === 'recon_done' ? `run ${e.status}${e.status === 'capped' ? ` — ${CAP_LABEL[e.cap ?? ''] ?? 'run cap'}${e.detail ? `: ${e.detail}` : ''}` : ''}`
    : (e.value || e.detail || e.content || e.message || e.kind || e.stage || '');
  return (
    <div style={{ display: 'flex', gap: 10, padding: '2px 0', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
      <span style={{ color, flex: 'none' }}>{tag}</span>
      <span style={{ color: 'var(--text-muted)', minWidth: 0 }}>{body}</span>
    </div>
  );
}

// The run caps in the live view's status strip. The host/request/failure caps only bound the
// active funnel; the time cap and the passive API budget apply to every run.
export function CapStrip({ caps, active }: { caps: ReconCaps; active: boolean }) {
  return (
    <>
      <span>time cap <b style={{ color: 'var(--text-secondary)' }}>{fmtSecs(caps.time_cap_secs)}</b></span>
      {active && <span>host cap <b style={{ color: 'var(--text-secondary)' }}>{caps.max_hosts}</b></span>}
      {active && <span>request cap <b style={{ color: 'var(--text-secondary)' }}>{caps.max_requests}</b></span>}
      {active && <span>failure cap <b style={{ color: 'var(--text-secondary)' }}>{caps.max_consecutive_failures}</b></span>}
      <span>API budget <b style={{ color: 'var(--text-secondary)' }}>{caps.max_api_calls}</b></span>
    </>
  );
}

// The scope + footprint preview an ACTIVE run must load before the oath unlocks. `preview` is null
// until one has been loaded for the current target.
export function PreviewCard({ preview, busy, canLoad, autonomyLabel, onLoad }: {
  preview: ReconPreview | null; busy: boolean; canLoad: boolean; autonomyLabel: string; onLoad: () => void;
}) {
  const previewOk = preview !== null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '12px 14px', borderRadius: 6, border: '1px solid var(--border)', background: 'var(--bg-surface)' }}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <SecLabel>Scope + footprint preview</SecLabel>
        <span style={{ flex: 1 }} />
        <Button onClick={onLoad} disabled={!canLoad || busy}>{busy ? 'Loading…' : previewOk ? 'Refresh preview' : 'Preview scope + footprint'}</Button>
      </div>
      {!previewOk && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>Review what an active run will touch before authorizing it. The preview sends no traffic and starts nothing.</div>}
      {previewOk && preview && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 5, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          <div>target <b style={{ color: 'var(--text-primary)' }}>{preview.target}</b> — {preview.in_scope
            ? <span style={{ color: 'var(--green)' }}>in scope</span>
            : <span style={{ color: 'var(--red)' }}>out of scope — the run will be refused</span>}</div>
          <div>hosts {preview.seeded_hosts === null
            ? 'seeded from passive OSINT when the run starts (count not known yet)'
            : <><b style={{ color: 'var(--text-primary)' }}>{preview.seeded_hosts}</b> already in the funnel</>}
            {preview.over_host_cap && <span style={{ color: 'var(--red)' }}> — over the host cap; the run will stop before any active stage</span>}</div>
          <div>autonomy <b style={{ color: 'var(--text-primary)' }}>{autonomyLabel}</b></div>
          <div>stealth profile <b style={{ color: 'var(--text-primary)' }}>{preview.stealth_profile}</b> · {preview.stealth.global_rpm} req/min · {preview.stealth.max_concurrency} concurrent</div>
          <div>caps time <b style={{ color: 'var(--text-primary)' }}>{fmtSecs(preview.caps.time_cap_secs)}</b> · hosts <b style={{ color: 'var(--text-primary)' }}>{preview.caps.max_hosts}</b> · requests <b style={{ color: 'var(--text-primary)' }}>{preview.caps.max_requests}</b> · consecutive failures <b style={{ color: 'var(--text-primary)' }}>{preview.caps.max_consecutive_failures}</b> · passive API calls <b style={{ color: 'var(--text-primary)' }}>{preview.caps.max_api_calls}</b></div>
          <div style={{ marginTop: 3 }}>Stages that send traffic to the target:</div>
          {preview.stages.filter(st => st.sends_traffic).map(st => (
            <div key={st.stage} style={{ paddingLeft: 10 }}><b style={{ color: 'var(--text-primary)' }}>{st.stage}</b> — {st.note}</div>
          ))}
        </div>
      )}
    </div>
  );
}
