import { useState, useEffect, useCallback } from 'react';
import type { Engagement } from '../types';
import {
  tsGetConfig, tsSaveConfig, tsTestConnection, tsPushSync, tsGetSyncStatus,
  type CpConfig, type CpSyncStatus,
} from '../api';
import { toast } from '../toast';
import { Button, StatTile, Alert, Card, Toggle } from './ui';

// Team Server CLIENT tab. This Hannibal is a client of a remote Command Post: it
// configures the connection (mTLS), then pushes THIS engagement's findings + command
// log up. It never enrolls/revokes operators or hosts a hub — that's the Command
// Post's job (a separate service). Mirrors the shared ui.tsx vocabulary + the app's
// a11y patterns (labeled inputs, h2/h3 headings). Data cells carry data-nogreek.
const MONO = 'var(--font-mono)';

const EMPTY_CFG: CpConfig = {
  enabled: false, base_url: '', operator_id: '',
  client_cert: '', client_key: '', ca_cert: '', verify_tls: true,
};

export function TeamServerPanel({ engagement }: { engagement: Engagement | null }) {
  const [cfg, setCfg] = useState<CpConfig>(EMPTY_CFG);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [reach, setReach] = useState<{ ok: boolean; text: string } | null>(null);
  const [syncStatus, setSyncStatus] = useState<CpSyncStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    tsGetConfig()
      .then(setCfg)
      .catch(e => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  const loadStatus = useCallback(() => {
    if (!engagement) { setSyncStatus(null); return; }
    tsGetSyncStatus(engagement.id).then(setSyncStatus).catch(() => { /* no prior sync */ });
  }, [engagement?.id]);
  useEffect(() => { loadStatus(); }, [loadStatus]);

  const set = (k: keyof CpConfig, v: string | boolean) => setCfg(c => ({ ...c, [k]: v }));

  const save = async () => {
    setSaving(true); setError(null);
    try {
      setCfg(await tsSaveConfig(cfg));
      toast.success('Command Post connection saved');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setSaving(false); }
  };

  const test = async () => {
    setTesting(true); setError(null); setReach(null);
    try {
      const r = await tsTestConnection();
      if (r.reachable) {
        const h = r.healthz || {};
        const parts = ['findings', 'events', 'audit_len']
          .filter(k => k in h).map(k => `${k}: ${h[k]}`);
        setReach({ ok: true, text: parts.length ? `Reachable — ${parts.join(' · ')}` : 'Reachable' });
      } else {
        setReach({ ok: false, text: r.error || 'Unreachable' });
      }
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setTesting(false); }
  };

  const push = async () => {
    if (!engagement) return;
    setPushing(true); setError(null);
    try {
      const res = await tsPushSync(engagement.id);
      if (res.ok) toast.success(res.message); else setError(res.message);
      loadStatus();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPushing(false); }
  };

  return (
    <div style={{ padding: 'var(--space-6)', display: 'flex', flexDirection: 'column', gap: 'var(--space-5)' }}>
      {error && (
        <Alert tone="error">
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <span style={{ flex: 1 }}>{error}</span>
            <Button variant="ghost" size="sm" onClick={() => setError(null)}>Dismiss</Button>
          </div>
        </Alert>
      )}

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
        <h2 style={{ margin: 0, fontWeight: 400, fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--purple-bright)', letterSpacing: '0.02em' }}>
          Command Post
        </h2>
        {reach && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)',
            fontFamily: MONO, fontSize: 'var(--text-sm)', color: reach.ok ? 'var(--green)' : 'var(--red)' }}>
            <span aria-hidden="true" style={{ width: 6, height: 6, borderRadius: '50%', background: reach.ok ? 'var(--green)' : 'var(--red)' }} />
            {reach.ok ? 'reachable' : 'unreachable'}
          </span>
        )}
      </div>

      <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-relaxed)', maxWidth: '64ch' }}>
        This Hannibal is a <strong style={{ color: 'var(--text-primary)' }}>client</strong>. Point it at your
        team's Command Post, then push this engagement's findings and command log up to it. Enrolling operators
        and the shared dashboard live on the Command Post itself — a separate service.
      </div>

      {/* Connection */}
      <div>
        <SectionLabel>Command Post connection</SectionLabel>
        <Card padding="var(--space-4)">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 'var(--space-3)' }}>
            <LabeledInput label="Base URL" value={cfg.base_url} onChange={v => set('base_url', v)} placeholder="https://command-post.team:8443" />
            <LabeledInput label="Operator ID" value={cfg.operator_id} onChange={v => set('operator_id', v)} placeholder="matches your client cert" />
            <LabeledInput label="Client cert (PEM path)" value={cfg.client_cert} onChange={v => set('client_cert', v)} placeholder="/home/you/.hannibal/certs/you.crt" />
            <LabeledInput label="Client key (PEM path)" value={cfg.client_key} onChange={v => set('client_key', v)} placeholder="/home/you/.hannibal/certs/you.key" />
            <LabeledInput label="Team CA (PEM path)" value={cfg.ca_cert} onChange={v => set('ca_cert', v)} placeholder="/home/you/.hannibal/certs/team-ca.crt" />
          </div>
          <div style={{ display: 'flex', gap: 'var(--space-5)', flexWrap: 'wrap', marginTop: 'var(--space-3)' }}>
            <Toggle checked={cfg.verify_tls} onChange={v => set('verify_tls', v)} label="Verify TLS"
              description="Verify the Command Post's server certificate (keep on outside a trusted lab)." />
            <Toggle checked={cfg.enabled} onChange={v => set('enabled', v)} label="Enabled"
              description="Mark this connection active." />
          </div>
          <div style={{ display: 'flex', gap: 'var(--space-2)', marginTop: 'var(--space-4)' }}>
            <Button variant="primary" size="sm" onClick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</Button>
            <Button variant="secondary" size="sm" onClick={test} disabled={testing}>{testing ? 'Testing…' : 'Test connection'}</Button>
          </div>
          {reach && (
            <div style={{ marginTop: 'var(--space-3)' }}>
              <Alert tone={reach.ok ? 'success' : 'error'}><span data-nogreek>{reach.text}</span></Alert>
            </div>
          )}
        </Card>
      </div>

      {/* Sync */}
      <div>
        <SectionLabel>
          Sync
          {engagement && <span style={{ color: 'var(--text-secondary)', textTransform: 'none', letterSpacing: 0 }} data-nogreek> · {engagement.name}</span>}
        </SectionLabel>
        {!engagement ? (
          <div className="empty-state" style={{ fontSize: 'var(--text-base)' }}>
            Select an engagement to push its findings.
          </div>
        ) : (
          <Card padding="var(--space-4)">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap', marginBottom: syncStatus ? 'var(--space-3)' : 0 }}>
              <Button variant="primary" size="sm" onClick={push} disabled={pushing}>
                {pushing ? 'Pushing…' : 'Push findings to Command Post'}
              </Button>
              {syncStatus?.last_push_at && (
                <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }} data-nogreek>
                  last push {syncStatus.last_push_at.slice(0, 16).replace('T', ' ')}
                </span>
              )}
            </div>
            {syncStatus && (
              <>
                <div style={{ display: 'flex', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
                  <StatTile value={syncStatus.read} label="Read" />
                  <StatTile value={syncStatus.pushed} label="Pushed" />
                  <StatTile value={syncStatus.delta?.new ?? 0} label="New" color="var(--green)" />
                  <StatTile value={syncStatus.delta?.updated ?? 0} label="Updated" color="var(--orange)" />
                  <StatTile value={syncStatus.replayed} label="Already current" />
                </div>
                {syncStatus.message && (
                  <div style={{ marginTop: 'var(--space-3)' }}>
                    <Alert tone={syncStatus.ok ? 'success' : 'error'}><span data-nogreek>{syncStatus.message}</span></Alert>
                  </div>
                )}
              </>
            )}
          </Card>
        )}
      </div>
    </div>
  );
}

// Labeled text input — the <label> wraps the <input> so they're programmatically
// associated (no placeholder-as-label). Label chrome ciphers; the typed value doesn't.
function LabeledInput({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string;
}) {
  return (
    <label style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)',
      fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
      textTransform: 'uppercase', letterSpacing: '0.06em' }}>
      {label}
      <input
        type="text" value={value} placeholder={placeholder}
        onChange={e => onChange(e.target.value)} data-nogreek
        style={{ fontSize: 'var(--text-base)', padding: '6px 8px', fontFamily: MONO,
          textTransform: 'none', letterSpacing: 0, color: 'var(--text-primary)' }}
      />
    </label>
  );
}

// Subordinate section header — a real <h3> (under the panel's <h2>) so screen readers
// can navigate by heading; margin/weight reset keeps it visually a muted mono label.
function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <h3 style={{ margin: '0 0 var(--space-2)', fontWeight: 400, fontFamily: MONO, fontSize: 'var(--text-sm)',
      color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
      {children}
    </h3>
  );
}
