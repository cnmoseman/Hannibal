import { useState, useEffect, useMemo } from 'react';
import type { Engagement } from '../types';
import { generateMethodology, getMethodology, submitMethodology, approveMethodology, type MethodologyStatus, type MethodologyRecord } from '../api';
import { AutoConfigFields, emptyAuto, autoFromConfig, type AutoCfg, type AutoKind } from './AutoConfigFields';
import { AutopilotRunner } from './AutopilotRunner';
import { autoKindFor } from './EngagementPanel';
import { Alert, Button } from './ui';

/**
 * ĦΔΠΠΙΒΔŁ — autonomous engagement console.
 *
 * Configure an engagement and generate the methodology-driven plan. If an
 * engagement is selected on the left, this auto-populates from it (type, name,
 * objectives, scope, credentials, wordlists). Engagement bounds are set here
 * only. The agent execution loop is a separate build.
 */

const TYPES: { key: AutoKind; label: string; desc: string }[] = [
  { key: 'webapp',   label: 'Web App Test', desc: 'Authenticated/unauthenticated web application security test' },
  { key: 'pentest',  label: 'Pen Test',     desc: 'Network penetration test across hosts, services & AD' },
  { key: 'vulnscan', label: 'Vuln Scan',    desc: 'Automated vulnerability discovery & reporting' },
];

const INTENSITY = [
  { value: 'passive',    label: 'Passive — recon only, no active probing' },
  { value: 'safe',       label: 'Safe — non-intrusive checks only' },
  { value: 'normal',     label: 'Normal — standard active testing' },
  { value: 'aggressive', label: 'Aggressive — intrusive / exploitation attempts' },
];

const LABEL_CSS: React.CSSProperties = {
  fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)',
  marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.08em',
};

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div style={LABEL_CSS}>{title}</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>{children}</div>
    </div>
  );
}

export function HannibalPanel({ engagement }: { engagement: Engagement | null }) {
  const [type, setType] = useState<AutoKind>('webapp');
  const [name, setName] = useState('');
  const [objectives, setObjectives] = useState('');
  const [inScope, setInScope] = useState('');
  const [outScope, setOutScope] = useState('');
  const [auto, setAuto] = useState<AutoCfg>(emptyAuto());

  // bounds (Hannibal-only)
  const [intensity, setIntensity] = useState('safe');
  const [maxMinutes, setMaxMinutes] = useState('60');
  const [stopOnCritical, setStopOnCritical] = useState(false);

  // gating + methodology review
  const [authorized, setAuthorized] = useState(false);
  const [methodology, setMethodology] = useState('');
  const [methStatus, setMethStatus] = useState<MethodologyStatus | null>(null);
  const [methReview, setMethReview] = useState<{ approved?: boolean; issues?: string[] }>({});
  const [methStale, setMethStale] = useState(false);
  const [busy, setBusy] = useState<'' | 'generate' | 'submit' | 'approve'>('');
  const [methError, setMethError] = useState<string | null>(null);
  const [populated, setPopulated] = useState<string | null>(null);

  function applyRec(rec: MethodologyRecord) {
    setMethodology(rec.content);
    setMethStatus(rec.status === 'none' ? null : rec.status);  // 'none' → show the generate intro
    setMethReview(rec.review || {});
    setMethStale(rec.stale);
  }

  // Auto-populate from the selected engagement (left panel).
  useEffect(() => {
    if (!engagement) return;
    const sc = engagement.scope || {};
    setType(autoKindFor(sc.engagement_type || 'pentest'));
    setName(engagement.name || '');
    setObjectives(sc.engagement_brief || '');
    setInScope([...(sc.domains || []), ...(sc.ips || []), ...(sc.cidrs || [])].join('\n'));
    setAuto(autoFromConfig(sc.auto_config));
    setPopulated(engagement.name || '');
    // Restore any saved methodology for this engagement.
    setMethodology(''); setMethStatus(null); setMethReview({}); setMethStale(false); setMethError(null);
    getMethodology(engagement.id).then(applyRec).catch(() => {});
  }, [engagement?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const scopeLines = useMemo(() => inScope.split('\n').map(s => s.trim()).filter(Boolean), [inScope]);

  const targetLabel =
    type === 'webapp' ? 'Target URL(s) — one per line'
    : type === 'pentest' ? 'Targets — IPs / CIDRs / domains, one per line'
    : 'Targets — IPs / CIDRs / URLs, one per line';

  const canGenerate = !!engagement && name.trim() !== '' && scopeLines.length > 0 && authorized;
  const approved = methStatus === 'approved' && !methStale;
  const editable = methStatus === null || methStatus === 'draft' || methStatus === 'changes_requested' || methStale;

  function buildConfig() {
    return {
      type, name: name.trim(), objectives: objectives.trim(),
      in_scope: scopeLines,
      out_of_scope: outScope.split('\n').map(s => s.trim()).filter(Boolean),
      login_url: auto.login_url.trim(),
      ad_domain: auto.ad_domain.trim(),
      ports: auto.ports.trim(),
      authenticated: auto.authenticated,
      credentials: auto.credentials.filter(c => c.username.trim() || c.password.trim()),
      username_wordlist: auto.username_wordlist.trim() || null,
      password_wordlist: auto.password_wordlist.trim() || null,
      bounds: { intensity, max_minutes: Number(maxMinutes) || 0, stop_on_critical: stopOnCritical },
    };
  }

  async function runMeth(kind: 'generate' | 'submit' | 'approve', fn: () => Promise<MethodologyRecord>) {
    if (busy) return;
    setBusy(kind); setMethError(null);
    try { applyRec(await fn()); }
    catch (e) { setMethError(e instanceof Error ? e.message : 'Request failed'); }
    finally { setBusy(''); }
  }

  const handleGenerate = () => engagement &&
    runMeth('generate', () => generateMethodology({ ...buildConfig(), engagement_id: engagement.id }));
  const handleSubmit = () => engagement &&
    runMeth('submit', () => submitMethodology(engagement.id, buildConfig(), methodology));
  const handleApprove = () => engagement &&
    runMeth('approve', () => approveMethodology(engagement.id));

  return (
    <div style={{ height: '100%', overflowY: 'auto', background: 'var(--bg-black)' }}>
      <div style={{ maxWidth: 720, margin: '0 auto', padding: '24px 24px 60px', display: 'flex', flexDirection: 'column', gap: 22 }}>

        <div>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 16, color: 'var(--purple-bright)', letterSpacing: '0.06em' }}>
            ⚔ ĦΔΠΠΙΒΔŁ — Autonomous Engagement
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', marginTop: 6, lineHeight: 1.5 }}>
            Configure an engagement and generate its methodology-driven plan. Select an engagement on the
            left to auto-populate this form. Set bounds, confirm authorization, then generate.
          </div>
          {populated && (
            <div style={{ marginTop: 8, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--green)' }}>
              ✓ Loaded from engagement “{populated}” — edit anything below before generating.
            </div>
          )}
        </div>

        {/* L3 autonomous run — gated on an approved methodology (below) */}
        <AutopilotRunner engagement={engagement} gate={{
          ok: approved,
          reason: methStale ? 'Scope changed since approval — re-review & approve the methodology below to run.'
            : 'Approve the engagement methodology below before the autonomous run can start.',
        }} />

        {/* Type selector */}
        <Section title="Engagement Type">
          <div style={{ display: 'flex', gap: 8 }}>
            {TYPES.map(t => (
              <button key={t.key} onClick={() => setType(t.key)}
                style={{
                  flex: 1, padding: '12px 8px', borderRadius: 6, cursor: 'pointer',
                  border: `1px solid ${type === t.key ? 'var(--purple)' : 'var(--border)'}`,
                  background: type === t.key ? 'rgba(var(--purple-rgb),0.15)' : 'var(--bg-surface)',
                  textAlign: 'center', transition: 'border-color 0.15s var(--ease), background-color 0.15s var(--ease), color 0.15s var(--ease)',
                }}
              >
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', fontWeight: 600, marginBottom: 4, color: type === t.key ? 'var(--text-primary)' : 'var(--text-secondary)' }}>{t.label}</div>
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.4 }}>{t.desc}</div>
              </button>
            ))}
          </div>
        </Section>

        <div className="form-group" style={{ margin: 0 }}>
          <label>Engagement Name *</label>
          <input value={name} onChange={e => setName(e.target.value)} placeholder="Q3 External Web App Test" />
        </div>

        <div className="form-group" style={{ margin: 0 }}>
          <label>Objectives / Rules of Engagement</label>
          <textarea value={objectives} onChange={e => setObjectives(e.target.value)} rows={3}
            placeholder="Goals, constraints, what's most important to find, OPSEC notes…" />
        </div>

        <Section title="Scope">
          <div className="form-group" style={{ margin: 0 }}>
            <label>{targetLabel} *</label>
            <textarea value={inScope} onChange={e => setInScope(e.target.value)} rows={3}
              placeholder={type === 'webapp' ? 'https://app.target.com' : '10.10.10.0/24\ntarget.local'} />
          </div>
          <div className="form-group" style={{ margin: 0 }}>
            <label>Out of scope — one per line</label>
            <textarea value={outScope} onChange={e => setOutScope(e.target.value)} rows={2} placeholder="admin.target.com&#10;10.10.10.1" />
          </div>
        </Section>

        {/* Shared auto-config (interchangeable with the new-engagement modal) */}
        <Section title="Credentials, Wordlists & Details">
          <AutoConfigFields value={auto} onChange={setAuto} kind={type} />
        </Section>

        {/* Bounds (Hannibal-only) */}
        <Section title="Engagement Bounds">
          <div className="form-group" style={{ margin: 0 }}>
            <label>Intensity</label>
            <select value={intensity} onChange={e => setIntensity(e.target.value)}>
              {INTENSITY.map(i => <option key={i.value} value={i.value}>{i.label}</option>)}
            </select>
          </div>
          <div className="form-group" style={{ margin: 0 }}>
            <label>Max duration (minutes)</label>
            <input value={maxMinutes} onChange={e => setMaxMinutes(e.target.value.replace(/[^0-9]/g, ''))} placeholder="60" />
          </div>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', color: 'var(--text-secondary)' }}>
            <input type="checkbox" checked={stopOnCritical} onChange={e => setStopOnCritical(e.target.checked)} style={{ width: 'auto' }} />
            Stop on first critical finding
          </label>
        </Section>

        {/* Authorization gate */}
        <div style={{
          padding: '12px 14px', borderRadius: 6,
          border: '1px solid rgba(239,68,68,0.3)', background: 'rgba(239,68,68,0.07)',
        }}>
          <label style={{ display: 'flex', alignItems: 'flex-start', gap: 8, cursor: 'pointer', color: 'var(--text-secondary)' }}>
            <input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} style={{ width: 'auto', marginTop: 2 }} />
            <span>I confirm I have explicit written authorization to test the targets listed above. Unauthorized testing is illegal.</span>
          </label>
        </div>

        {/* Methodology review gate — mandatory before the autonomous run unlocks */}
        <Section title="Methodology — required before run">
          {!methStatus && (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', lineHeight: 1.5 }}>
              The AI drafts a methodology from your config. You review and edit it, an AI check validates it for
              completeness + scope safety, then you approve — only then does the autonomous run unlock, and the
              approved methodology is embedded in the final report.
            </div>
          )}

          {methStatus && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <StatusPill status={methStale ? 'stale' : methStatus} />
              {methStale && <span style={{ fontSize: 'var(--text-sm)', color: 'var(--orange)' }}>scope changed since approval — re-review required</span>}
            </div>
          )}

          {(methStatus || busy === 'generate') && (
            <textarea value={methodology} onChange={e => setMethodology(e.target.value)}
              readOnly={!editable} rows={16} placeholder="Generated methodology will appear here…"
              style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.6, width: '100%',
                       opacity: editable ? 1 : 0.85 }} />
          )}

          {methStatus === 'changes_requested' && (methReview.issues?.length ?? 0) > 0 && (
            <Alert tone="error" title="AI review found issues — fix and re-submit:">
              <ul style={{ margin: 0, paddingLeft: 18, lineHeight: 1.6 }}>
                {methReview.issues!.map((iss, i) => <li key={i}>{iss}</li>)}
              </ul>
            </Alert>
          )}

          {methStatus === 'ai_approved' && (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>
              ✓ AI review passed — approve to unlock the autonomous run.
            </div>
          )}
          {approved && (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>
              ✓ Approved — autonomous run unlocked. Editing the methodology or changing scope requires re-approval.
            </div>
          )}

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Button variant="secondary" onClick={handleGenerate} disabled={!canGenerate || !!busy}
              style={{ padding: '10px 14px', fontSize: 'var(--text-base)' }}>
              {busy === 'generate' ? 'Generating…' : methStatus ? '↻ Regenerate' : '✦ Generate Methodology'}
            </Button>
            {methStatus && editable && (
              <Button variant="secondary" onClick={handleSubmit} disabled={!methodology.trim() || !!busy}
                style={{ padding: '10px 14px', fontSize: 'var(--text-base)' }}>
                {busy === 'submit' ? 'Reviewing…' : '⚖ Submit for AI Review'}
              </Button>
            )}
            {methStatus === 'ai_approved' && (
              <Button variant="primary" onClick={handleApprove} disabled={!!busy}
                style={{ padding: '10px 14px', fontSize: 'var(--text-base)' }}>
                {busy === 'approve' ? 'Approving…' : '✓ Approve & Unlock Run'}
              </Button>
            )}
          </div>

          {!canGenerate && !methStatus && (
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
              Set a name, at least one in-scope target, and confirm authorization above to generate.
            </div>
          )}

          {methError && <Alert tone="error">{methError}</Alert>}
        </Section>
      </div>
    </div>
  );
}

function StatusPill({ status }: { status: string }) {
  const map: Record<string, { label: string; color: string }> = {
    draft: { label: 'Draft', color: 'var(--text-muted)' },
    changes_requested: { label: 'Changes requested', color: 'var(--red)' },
    ai_approved: { label: 'AI-approved · awaiting sign-off', color: 'var(--purple-bright)' },
    approved: { label: 'Approved ✓', color: 'var(--green)' },
    stale: { label: 'Stale — re-review', color: 'var(--orange)' },
  };
  const s = map[status] || map.draft;
  return (
    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', textTransform: 'uppercase',
      letterSpacing: '0.06em', color: s.color, border: `1px solid ${s.color}`,
      borderRadius: 4, padding: '2px 8px' }}>{s.label}</span>
  );
}
