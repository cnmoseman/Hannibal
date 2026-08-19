import { useState, useEffect, useCallback, useRef } from 'react';
import type { Engagement } from '../types';
import {
  tsGetConfig, tsSaveConfig, tsTestConnection, tsPushSync, tsGetSyncStatus,
  tsJoinCommandPost, tsGetAssignments, tsSetAssignmentStatus, tsGetDeconfliction,
  fetchOperatorSettings,
  type CpConfig, type CpSyncStatus, type CpAssignment, type CpDeconflictTarget,
} from '../api';
import { toast } from '../toast';
import { copyText } from '../clipboard';
import { Button, StatTile, Alert, Card, Toggle, Modal } from './ui';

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
  const [join, setJoin] = useState({ base_url: '', operator_id: '', token: '', ca_cert: '', verify_tls: true });
  const [joining, setJoining] = useState(false);
  const [editing, setEditing] = useState(false);   // is the connection-setup modal open
  const [operatorName, setOperatorName] = useState('');   // the human's name from Settings — the ONE operator id
  const [assignments, setAssignments] = useState<CpAssignment[]>([]);
  const [deconfliction, setDeconfliction] = useState<CpDeconflictTarget[]>([]);
  const [deconflictErr, setDeconflictErr] = useState<string | null>(null);

  useEffect(() => {
    tsGetConfig()
      .then(c => { setCfg(c); setEditing(!(c.base_url && c.client_cert)); })  // open setup only when unconfigured
      .catch(e => setError(e instanceof Error ? e.message : String(e)));
    fetchOperatorSettings().then(o => setOperatorName(o.name || '')).catch(() => { /* name optional */ });
  }, []);

  const loadStatus = useCallback(() => {
    if (!engagement) { setSyncStatus(null); return; }
    tsGetSyncStatus(engagement.id).then(setSyncStatus).catch(() => { /* no prior sync */ });
  }, [engagement?.id]);
  useEffect(() => { loadStatus(); }, [loadStatus]);

  const loadAssignments = useCallback(() => {
    if (!cfg.enabled || !cfg.base_url) { setAssignments([]); return; }
    tsGetAssignments().then(setAssignments).catch(() => setAssignments([]));
  }, [cfg.enabled, cfg.base_url]);
  useEffect(() => { loadAssignments(); }, [loadAssignments]);

  // The team deconfliction map is per-engagement (the CP requires the engagement id),
  // so it loads only when an engagement is selected — unlike My Assignments, which the
  // CP scopes to our own cert across all engagements.
  // Drop out-of-order responses: switching engagements fires overlapping fetches, and a
  // slow response for the previous engagement must not overwrite the current one's map.
  const deconReq = useRef(0);
  const loadDeconfliction = useCallback(() => {
    if (!cfg.enabled || !cfg.base_url || !engagement) { setDeconfliction([]); setDeconflictErr(null); return; }
    const seq = ++deconReq.current;
    tsGetDeconfliction(engagement.id)
      .then(t => { if (seq === deconReq.current) { setDeconfliction(t); setDeconflictErr(null); } })
      // Surface the CP's message (e.g. "not enrolled in this engagement") rather than
      // silently showing an empty map, which is indistinguishable from a real failure.
      .catch(e => { if (seq === deconReq.current) { setDeconfliction([]); setDeconflictErr(e instanceof Error ? e.message : String(e)); } });
  }, [cfg.enabled, cfg.base_url, engagement?.id]);
  useEffect(() => { loadDeconfliction(); }, [loadDeconfliction]);

  const setAssignStatus = async (id: number, status: string) => {
    try {
      const updated = await tsSetAssignmentStatus(id, status);
      setAssignments(a => a.map(x => (x.id === id ? updated : x)));
      loadDeconfliction();  // the team map carries this operator's status too — keep it in sync
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  const set = (k: keyof CpConfig, v: string | boolean) => setCfg(c => ({ ...c, [k]: v }));
  const setJ = (k: keyof typeof join, v: string | boolean) => setJoin(j => ({ ...j, [k]: v }));

  const doJoin = async () => {
    setJoining(true); setError(null);
    try {
      const result = await tsJoinCommandPost({ ...join, operator_id: operatorName || join.operator_id });
      setCfg(result);                          // enrolled: fill the connection form
      setJoin(j => ({ ...j, token: '' }));     // one-time token is now spent
      toast.success('Joined the Command Post — connection configured');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setJoining(false); }
  };

  const save = async () => {
    setSaving(true); setError(null);
    try {
      setCfg(await tsSaveConfig({ ...cfg, operator_id: operatorName || cfg.operator_id }));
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

  const configured = Boolean(cfg.base_url && cfg.client_cert);
  const statusTone = reach ? (reach.ok ? 'var(--green)' : 'var(--red)') : 'var(--text-muted)';
  const statusText = reach ? (reach.ok ? 'reachable' : 'unreachable') : (configured ? 'configured · test to confirm' : 'not connected');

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

      {/* ── Status console (Layout C): live state + Push, front and center ── */}
      <Card padding="var(--space-4)">
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
          <h2 style={{ margin: 0, fontWeight: 400, fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--purple-bright)', letterSpacing: '0.02em' }}>
            Command Post
          </h2>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)', fontFamily: MONO, fontSize: 'var(--text-sm)', color: statusTone }}>
            <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: '50%', background: statusTone }} />
            {statusText}
          </span>
          <span style={{ flex: 1 }} />
          <Button variant="ghost" size="sm" onClick={() => setEditing(e => !e)}>
            {editing ? 'Hide setup' : (configured ? 'Edit connection' : 'Set up connection')}
          </Button>
        </div>

        {configured && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-4)', marginTop: 'var(--space-4)' }}>
            <StatusItem label="Operator" value={cfg.operator_id || '—'} />
            <StatusItem label="Engagement" value={engagement ? engagement.name : 'none selected'} sub={engagement && engagement.id !== engagement.name ? engagement.id : undefined} />
            <StatusItem label="Command Post" value={cfg.base_url || '—'} />
            {cfg.ca_fingerprint && <StatusItem label="Team CA · verify out-of-band" value={cfg.ca_fingerprint} small />}
          </div>
        )}

        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', flexWrap: 'wrap', marginTop: 'var(--space-4)' }}>
          <Button variant="primary" size="sm" onClick={push} disabled={pushing || !engagement || !configured}>
            {pushing ? 'Pushing…' : 'Push findings'}
          </Button>
          <Button variant="secondary" size="sm" onClick={test} disabled={testing || !configured}>{testing ? 'Testing…' : 'Test connection'}</Button>
          {engagement && <Button variant="ghost" size="sm" onClick={() => copyText(engagement.id, 'Engagement id copied')}>Copy engagement id</Button>}
          {syncStatus?.last_push_at && (
            <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }} data-nogreek>
              last push {syncStatus.last_push_at.slice(0, 16).replace('T', ' ')}
            </span>
          )}
        </div>
        {!engagement && (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', marginTop: 'var(--space-2)' }}>
            Select an engagement to push its findings.
          </div>
        )}
        {reach && (
          <div style={{ marginTop: 'var(--space-3)' }}>
            <Alert tone={reach.ok ? 'success' : 'error'}><span data-nogreek>{reach.text}</span></Alert>
          </div>
        )}
        {syncStatus && (
          <div style={{ marginTop: 'var(--space-3)' }}>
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
          </div>
        )}
      </Card>

      {editing && (
        <Modal onClose={() => setEditing(false)} ariaLabel="Command Post connection setup" maxWidth={640} scroll>
          <h3 style={{ margin: '0 0 var(--space-4)', fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)', letterSpacing: '0.02em' }}>Command Post connection</h3>

      <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-relaxed)', maxWidth: '64ch' }}>
        This Hannibal is a <strong style={{ color: 'var(--text-primary)' }}>client</strong>. Point it at your
        team's Command Post, then push this engagement's findings and command log up to it. Enrolling operators
        and the shared dashboard live on the Command Post itself — a separate service.
        {' '}<strong style={{ color: 'var(--text-primary)' }}>To connect you need one operator certificate, obtained one of two ways — do just one:</strong>{' '}
        paste a <strong style={{ color: 'var(--text-primary)' }}>cert bundle</strong> your lead gave you into the connection below,
        or <strong style={{ color: 'var(--text-primary)' }}>enrol with a one-time token</strong> (which fills that connection for you).
      </div>

      {/* Connection — the real config that actually syncs; BOTH paths land here, so it
          comes first. Fill it from a cert bundle, or let token enrolment (below) fill it. */}
      <div>
        <SectionLabel>1 · Command Post connection</SectionLabel>
        <Card padding="var(--space-4)">
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-relaxed)', maxWidth: '64ch', marginBottom: 'var(--space-3)' }}>
            Your team's Command Post URL and your operator certificate — this is what actually connects and syncs.
            If your lead gave you a <strong style={{ color: 'var(--text-primary)' }}>cert bundle</strong>{' '}
            (<code data-nogreek>.crt</code> / <code data-nogreek>.key</code> / <code data-nogreek>ca.crt</code> files),
            point these at those files and hit Save. Only have a <strong style={{ color: 'var(--text-primary)' }}>token</strong>?
            Skip to <em>token enrolment</em> below — it fills this in for you. <strong style={{ color: 'var(--text-primary)' }}>You need one path, not both.</strong>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 'var(--space-3)' }}>
            <LabeledInput label="Base URL" value={cfg.base_url} onChange={v => set('base_url', v)} placeholder="https://command-post.team:8443" />
            <div>
              <div style={{ fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)', marginBottom: 'var(--space-1)' }}>Operator ID</div>
              <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)', padding: '9px 11px', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', background: 'var(--bg-elevated)' }} data-nogreek>{operatorName || 'set your name in Settings'}</div>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginTop: 'var(--space-1)' }}>Your identity — set it in Settings &rsaquo; Operator, not here.</div>
            </div>
            <LabeledInput label="Client cert (PEM path)" value={cfg.client_cert} onChange={v => set('client_cert', v)} placeholder="/home/you/.hannibal/certs/you.crt" />
            <LabeledInput label="Client key (PEM path)" value={cfg.client_key} onChange={v => set('client_key', v)} placeholder="/home/you/.hannibal/certs/you.key" />
            <LabeledInput label="Team CA (PEM path)" value={cfg.ca_cert} onChange={v => set('ca_cert', v)} placeholder="/home/you/.hannibal/certs/team-ca.crt" />
          </div>
          {cfg.ca_fingerprint && (
            <div style={{ marginTop: 'var(--space-3)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
                <span style={{ fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)' }}>Team CA fingerprint</span>
                <code style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', wordBreak: 'break-all' }} data-nogreek>{cfg.ca_fingerprint}</code>
                <Button variant="ghost" size="sm" onClick={() => copyText(cfg.ca_fingerprint || '', 'CA fingerprint copied')}>Copy</Button>
              </div>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginTop: 'var(--space-1)', lineHeight: 1.5 }}>
                Confirm this matches the fingerprint your lead shares out-of-band — it proves you enrolled against the real Command Post, not an impostor.
              </div>
            </div>
          )}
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

      {/* Token enrolment — OPTIONAL alternative to the cert bundle above; on success it
          fills the connection form for you (setCfg). The private key never leaves this box. */}
      <div>
        <SectionLabel>Or · enrol with a one-time token</SectionLabel>
        <Card padding="var(--space-4)">
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-relaxed)', maxWidth: '64ch', marginBottom: 'var(--space-3)' }}>
            <strong style={{ color: 'var(--text-primary)' }}>Only if you don't have a cert bundle.</strong> If your lead gave you a
            one-time <strong style={{ color: 'var(--text-primary)' }}>token</strong> instead, enrol here: a key + certificate request are
            generated <strong style={{ color: 'var(--text-primary)' }}>on this machine</strong> (your private key never leaves), redeemed at
            the Command Post, and the returned certificate fills the connection above — no cert files to copy.
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 'var(--space-3)' }}>
            <LabeledInput label="Command Post URL" value={join.base_url} onChange={v => setJ('base_url', v)} placeholder="https://command-post.team:8443" />
            <div>
              <div style={{ fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)', marginBottom: 'var(--space-1)' }}>Your operator ID</div>
              <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)', padding: '9px 11px', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', background: 'var(--bg-elevated)' }} data-nogreek>{operatorName || 'set your name in Settings'}</div>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginTop: 'var(--space-1)' }}>From Settings &rsaquo; Operator. Tell your lead this exact name.</div>
            </div>
            <LabeledInput label="Join token" value={join.token} onChange={v => setJ('token', v)} placeholder="one-time token from your lead" />
          </div>
          <div style={{ marginTop: 'var(--space-3)' }}>
            <LabeledTextarea label="Team CA (PEM, from your lead)" value={join.ca_cert} onChange={v => setJ('ca_cert', v)}
              placeholder="-----BEGIN CERTIFICATE-----&#10;paste the team CA to verify the Command Post's identity&#10;-----END CERTIFICATE-----" />
          </div>
          <div style={{ display: 'flex', gap: 'var(--space-5)', flexWrap: 'wrap', marginTop: 'var(--space-3)' }}>
            <Toggle checked={join.verify_tls} onChange={v => setJ('verify_tls', v)} label="Verify TLS"
              description="Verify the Command Post using the team CA above. Only turn off in a trusted lab." />
          </div>
          <div style={{ display: 'flex', gap: 'var(--space-2)', marginTop: 'var(--space-4)' }}>
            <Button variant="primary" size="sm" onClick={doJoin}
              disabled={joining || !join.base_url || !join.operator_id || !join.token}>
              {joining ? 'Enrolling…' : 'Enrol with token'}
            </Button>
          </div>
        </Card>
      </div>
        </Modal>
      )}

      {/* My Assignments — pulled from the Command Post (lead-directed work) */}
      <div>
        <SectionLabel>My Assignments</SectionLabel>
        <Card padding="var(--space-4)">
          {assignments.length === 0 ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              No assignments from the Command Post{cfg.enabled ? '' : ' — configure the connection first'}.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
              {assignments.map(a => (
                <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap',
                  padding: 'var(--space-2) var(--space-3)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)' }}>
                  <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase', color: 'var(--text-muted)' }}>{a.target_type}</span>
                  <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)' }}>{a.target_value}</span>
                  {a.note && <span data-nogreek style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>{a.note}</span>}
                  <span style={{ flex: 1 }} />
                  <StatusBadge status={a.status} />
                  {a.status !== 'in_progress' && a.status !== 'done' && (
                    <Button variant="secondary" size="sm" onClick={() => setAssignStatus(a.id, 'in_progress')}>Start</Button>
                  )}
                  {a.status !== 'done' && (
                    <Button variant="primary" size="sm" onClick={() => setAssignStatus(a.id, 'done')}>Done</Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Team Coverage — the deconfliction map: who's on what across ALL operators in
          this engagement, collisions flagged, so nobody double-works a target. */}
      <div>
        <SectionLabel>Team Coverage</SectionLabel>
        <Card padding="var(--space-4)">
          {!engagement ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              Select an engagement to see who&rsquo;s on what.
            </div>
          ) : deconflictErr ? (
            <div data-nogreek style={{ fontSize: 'var(--text-sm)', color: 'var(--red)' }}>{deconflictErr}</div>
          ) : deconfliction.length === 0 ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              No team assignments for this engagement yet{cfg.enabled && cfg.base_url ? '' : ' — configure the connection first'}.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
              {deconfliction.map((t, i) => (
                <div key={`${t.value}-${i}`} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap',
                  padding: 'var(--space-2) var(--space-3)', borderRadius: 'var(--radius-sm)',
                  border: `1px solid ${t.collision ? 'var(--orange)' : 'var(--border)'}`,
                  background: t.collision ? 'color-mix(in srgb, var(--orange) 8%, transparent)' : 'transparent' }}>
                  {t.types.length > 0 && (
                    <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase', color: 'var(--text-muted)' }}>{t.types.join(', ')}</span>
                  )}
                  <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)' }}>{t.value}</span>
                  <span style={{ flex: 1 }} />
                  <div style={{ display: 'flex', gap: 'var(--space-1)', flexWrap: 'wrap' }}>
                    {t.operators.map(o => <OperatorChip key={o.operator} operator={o.operator} status={o.status} />)}
                  </div>
                  {t.collision && (
                    <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', fontWeight: 700, letterSpacing: '0.06em',
                      color: 'var(--orange)', border: '1px solid var(--orange)', borderRadius: 'var(--radius-sm)', padding: '1px 6px' }}>
                      COLLISION · {t.operators.length}
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

// One labeled status readout in the console grid. Values are data (never ciphered).
function StatusItem({ label, value, sub, small }: { label: string; value: string; sub?: string; small?: boolean }) {
  return (
    <div>
      <div style={{ fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-muted)', marginBottom: 'var(--space-1)' }}>{label}</div>
      <div style={{ fontFamily: MONO, fontSize: small ? 'var(--text-xs)' : 'var(--text-base)', color: 'var(--text-primary)', wordBreak: 'break-all', lineHeight: 1.4 }} data-nogreek>{value}</div>
      {sub && <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', wordBreak: 'break-all', marginTop: '2px' }} data-nogreek>{sub}</div>}
    </div>
  );
}

// done=green, in_progress=orange, else muted — one source of truth shared by the
// assignment badge and the deconfliction operator chips so the two never diverge.
function statusColor(status: string): string {
  return status === 'done' ? 'var(--green)' : status === 'in_progress' ? 'var(--orange)' : 'var(--text-muted)';
}

// One operator's chip in the deconfliction map, colored by their status on the target.
// The id is data (never ciphered).
function OperatorChip({ operator, status }: { operator: string; status: string }) {
  const color = statusColor(status);
  return (
    <span data-nogreek title={status} style={{ fontFamily: MONO, fontSize: 'var(--text-xs)',
      color, border: `1px solid ${color}`, borderRadius: '99px', padding: '1px 8px' }}>
      {operator}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const color = statusColor(status);
  return (
    <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase',
      letterSpacing: '0.06em', color, border: `1px solid ${color}`, borderRadius: '99px', padding: '1px 8px' }}>
      {status.replace('_', ' ')}
    </span>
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

// Multi-line variant of LabeledInput for PEM blobs (the team CA). Same label
// association + data-nogreek on the value so the pasted cert isn't ciphered.
function LabeledTextarea({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string;
}) {
  return (
    <label style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)',
      fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
      textTransform: 'uppercase', letterSpacing: '0.06em' }}>
      {label}
      <textarea
        value={value} placeholder={placeholder} rows={4}
        onChange={e => onChange(e.target.value)} data-nogreek spellCheck={false}
        style={{ fontSize: 'var(--text-sm)', padding: '6px 8px', fontFamily: MONO,
          textTransform: 'none', letterSpacing: 0, color: 'var(--text-primary)', resize: 'vertical' }}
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
