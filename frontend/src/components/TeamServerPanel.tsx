import { useState, useEffect, useCallback, useRef } from 'react';
import type { Engagement } from '../types';
import {
  tsGetConfig, tsTestConnection, tsPushSync, tsGetSyncStatus,
  tsJoinCommandPost, tsGetAssignments, tsSetAssignmentStatus, tsGetDeconfliction,
  tsUpdateConfig, tsRotateCa, fetchOperatorSettings,
  tsPullTeamFindings, tsGetTeamFindings, tsGetPullStatus,
  type CpConfig, type CpSyncStatus, type CpAssignment, type CpDeconflictTarget,
  type CpTeamFinding, type CpPullStatus,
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
  const [testing, setTesting] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [reach, setReach] = useState<{ ok: boolean; text: string } | null>(null);
  const [syncStatus, setSyncStatus] = useState<CpSyncStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [join, setJoin] = useState({ base_url: '', operator_id: '', token: '', ca_cert: '', verify_tls: true });
  const [joining, setJoining] = useState(false);
  const [editing, setEditing] = useState(false);   // is the connection-setup modal open
  const [busy, setBusy] = useState(false);          // a post-enrol config write is in flight
  const [newCa, setNewCa] = useState('');           // pasted replacement team CA (rotate)
  const [operatorName, setOperatorName] = useState('');   // the human's name from Settings — the ONE operator id
  const [assignments, setAssignments] = useState<CpAssignment[]>([]);
  const [deconfliction, setDeconfliction] = useState<CpDeconflictTarget[]>([]);
  const [deconflictErr, setDeconflictErr] = useState<string | null>(null);
  const [teamFindings, setTeamFindings] = useState<CpTeamFinding[]>([]);
  const [teamFindingsErr, setTeamFindingsErr] = useState<string | null>(null);
  const [showWithdrawn, setShowWithdrawn] = useState(false);
  const [pullingFindings, setPullingFindings] = useState(false);
  const [pullStatus, setPullStatus] = useState<CpPullStatus | null>(null);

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

  // Team Findings mirror: a READ-ONLY local view of teammates' findings, refreshed from the
  // Command Post only when the operator clicks Pull (the local mirror doesn't change on its
  // own, so it is read on mount/engagement-change/withdrawn-toggle, never polled). Same
  // stale-response guard as the deconfliction map.
  // Fetch the FULL mirror (including withdrawn) once and filter client-side, so the
  // Show-withdrawn toggle stays reachable even when EVERY teammate finding is withdrawn
  // (otherwise the toggle, gated on the visible list, would vanish and strand the rows).
  const teamFindReq = useRef(0);
  const loadTeamFindings = useCallback(() => {
    if (!engagement) { setTeamFindings([]); setTeamFindingsErr(null); return; }
    const seq = ++teamFindReq.current;
    tsGetTeamFindings(engagement.id, true)
      .then(f => { if (seq === teamFindReq.current) { setTeamFindings(f); setTeamFindingsErr(null); } })
      .catch(e => { if (seq === teamFindReq.current) { setTeamFindings([]); setTeamFindingsErr(e instanceof Error ? e.message : String(e)); } });
  }, [engagement?.id]);
  useEffect(() => { loadTeamFindings(); }, [loadTeamFindings]);

  const loadPullStatus = useCallback(() => {
    if (!engagement) { setPullStatus(null); return; }
    tsGetPullStatus(engagement.id).then(setPullStatus).catch(() => { /* never pulled */ });
  }, [engagement?.id]);
  useEffect(() => { loadPullStatus(); }, [loadPullStatus]);

  const pullTeamFindings = async () => {
    if (!engagement) return;
    setPullingFindings(true); setError(null);
    try {
      const res = await tsPullTeamFindings(engagement.id);
      if (res.ok) toast.success(res.message); else setError(res.message);
      loadTeamFindings();
      loadPullStatus();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPullingFindings(false); }
  };

  // Poll while connected so lead-directed work AND the background auto-sync's results appear
  // without a manual reload: assignments + the deconfliction map, plus the push status and the
  // team-findings mirror the server's auto-sync loop refreshes on its own timer.
  useEffect(() => {
    if (!cfg.enabled || !cfg.base_url) return;
    const id = setInterval(() => {
      loadAssignments(); loadDeconfliction(); loadStatus(); loadTeamFindings(); loadPullStatus();
    }, 30000);
    return () => clearInterval(id);
  }, [cfg.enabled, cfg.base_url, loadAssignments, loadDeconfliction, loadStatus,
      loadTeamFindings, loadPullStatus]);

  const setAssignStatus = async (id: number, status: string) => {
    try {
      const updated = await tsSetAssignmentStatus(id, status);
      setAssignments(a => a.map(x => (x.id === id ? updated : x)));
      loadDeconfliction();  // the team map carries this operator's status too — keep it in sync
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  const setJ = (k: keyof typeof join, v: string | boolean) => setJoin(j => ({ ...j, [k]: v }));

  const doJoin = async () => {
    setJoining(true); setError(null);
    try {
      const result = await tsJoinCommandPost({ ...join, operator_id: operatorName || join.operator_id });
      setCfg(result);                          // enrolled: connection is now configured
      setJoin(j => ({ ...j, token: '' }));     // one-time token is now spent
      setEditing(false);                       // token enrol is the sole success path — close the spent form
      toast.success('Joined the Command Post — connection configured');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setJoining(false); }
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

  // Pause/resume the connection without touching certs or needing a new token. Disconnect
  // stops sync (enabled=false) but keeps the enrollment, so Reconnect just flips it back.
  const setEnabled = async (on: boolean) => {
    setBusy(true); setError(null); setReach(null);
    try {
      setCfg(await tsUpdateConfig({ enabled: on }));
      toast.success(on ? 'Reconnected to the Command Post' : 'Disconnected — sync paused');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  // Auto-sync toggle: on = the server background loop pushes + pulls on a timer (no manual
  // button); off = fall back to the manual Push / Pull buttons.
  const setAutoSyncOn = async (on: boolean) => {
    setBusy(true); setError(null);
    try {
      setCfg(await tsUpdateConfig({ auto_sync: on }));
      toast.success(on ? 'Auto-sync on — pushing + pulling on a timer' : 'Auto-sync off — use the manual buttons');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  const setVerify = async (on: boolean) => {
    setBusy(true); setError(null); setReach(null);   // verification change invalidates any prior reach result
    try {
      setCfg(await tsUpdateConfig({ verify_tls: on }));
      toast.success(`TLS verification ${on ? 'on' : 'off'}`);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  const rotateCa = async () => {
    setBusy(true); setError(null);
    try {
      setCfg(await tsRotateCa(newCa));
      setNewCa('');
      toast.success('Team CA replaced — verification on');
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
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

  const configured = Boolean(cfg.base_url && cfg.client_cert);   // enrolled: certs on disk
  const active = configured && cfg.enabled;                       // enrolled AND syncing
  const statusTone = reach ? (reach.ok ? 'var(--green)' : 'var(--red)')
    : !configured ? 'var(--text-muted)'
    : !cfg.enabled ? 'var(--orange)'
    : 'var(--text-muted)';
  const statusText = reach ? (reach.ok ? 'reachable' : 'unreachable')
    : !configured ? 'not connected'
    : !cfg.enabled ? 'disconnected · sync paused'
    : 'configured · test to confirm';

  // The mirror is fetched in full (incl. withdrawn); split it here so the Show-withdrawn
  // toggle stays reachable even when every teammate finding is withdrawn.
  const teamHasWithdrawn = teamFindings.some(f => f.withdrawn);
  const visibleTeamFindings = showWithdrawn ? teamFindings : teamFindings.filter(f => !f.withdrawn);

  // Auto-sync is effectively running only when connected (active) AND the server reports it is
  // actually on (config toggle AND not the env kill-switch — auto_sync_active is server-truth).
  // When it is, the manual Push/Pull buttons hide in favour of a status line; when the env
  // kill-switch is set the server reports auto_sync_active=false, so the manual buttons return
  // and the "auto-syncing" indicator never lies. syncInterval mirrors the backend 30s floor.
  const autoSync = active && cfg.auto_sync_active !== false && cfg.auto_sync !== false;
  const syncInterval = Math.max(30, cfg.auto_sync_interval_seconds || 60);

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
          {autoSync ? (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)', fontFamily: MONO,
              fontSize: 'var(--text-sm)', color: 'var(--green)' }}>
              <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--green)' }} />
              auto-syncing every {syncInterval}s
            </span>
          ) : (
            // Manual fallback (auto-sync off): the explicit Push button.
            <Button variant="primary" size="sm" onClick={push} disabled={pushing || !engagement || !active}>
              {pushing ? 'Pushing…' : 'Push findings'}
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={test} disabled={testing || !configured}>{testing ? 'Testing…' : 'Test connection'}</Button>
          {configured && cfg.enabled && (
            <Button variant="ghost" size="sm" onClick={() => setEnabled(false)} disabled={busy}>{busy ? 'Working…' : 'Disconnect'}</Button>
          )}
          {configured && !cfg.enabled && (
            <Button variant="primary" size="sm" onClick={() => setEnabled(true)} disabled={busy}>{busy ? 'Working…' : 'Reconnect'}</Button>
          )}
          {configured && cfg.enabled && (
            <Toggle checked={cfg.auto_sync !== false} onChange={setAutoSyncOn} disabled={busy}
              label="Auto-sync" description="Push + pull automatically on a timer" />
          )}
          {engagement && <Button variant="ghost" size="sm" onClick={() => copyText(engagement.id, 'Engagement id copied')}>Copy engagement id</Button>}
          {syncStatus?.last_push_at && (
            <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }} data-nogreek>
              last push {syncStatus.last_push_at.slice(0, 16).replace('T', ' ')}
            </span>
          )}
        </div>
        {!engagement && (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', marginTop: 'var(--space-2)' }}>
            {autoSync ? 'Select an engagement to sync.' : 'Select an engagement to push its findings.'}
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
        <Modal onClose={() => setEditing(false)} ariaLabel="Command Post connection setup" maxWidth={600} scroll>
          <h3 style={{ margin: '0 0 var(--space-1)', fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)', letterSpacing: '0.02em' }}>Connect to the Command Post</h3>
          <p style={{ margin: '0 0 var(--space-4)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
            Enrol with the one-time token your lead gave you. Your key is generated here and never leaves this machine.
          </p>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 'var(--space-3)' }}>
            <LabeledInput label="Command Post URL" value={join.base_url} onChange={v => setJ('base_url', v)} placeholder="https://command-post.team:8443" />
            <ReadonlyInput label="Your operator ID" value={operatorName || '— set in Settings —'} hint="Tell your lead this exact name" />
            <LabeledInput label="Join token" value={join.token} onChange={v => setJ('token', v)} placeholder="one-time token from your lead" />
          </div>
          <div style={{ marginTop: 'var(--space-3)' }}>
            <LabeledTextarea label="Team CA (PEM, optional)" value={join.ca_cert} onChange={v => setJ('ca_cert', v)}
              placeholder="paste the team CA to verify, or leave blank to pin it on first connect" />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-5)', flexWrap: 'wrap', marginTop: 'var(--space-3)' }}>
            <Toggle checked={join.verify_tls} onChange={v => setJ('verify_tls', v)} label="Verify TLS" description="Verify the CP using the team CA above." />
            <Button variant="primary" size="sm" onClick={doJoin} disabled={joining || !join.base_url || !operatorName || !join.token}>
              {joining ? 'Enrolling…' : 'Enrol with token'}
            </Button>
          </div>

          {/* Post-enrol management — no fresh token needed. Only shown once enrolled. */}
          {configured && (
            <>
              <div style={{ height: 1, background: 'var(--border)', margin: 'var(--space-5) 0' }} />
              <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Manage this connection</div>
              <p style={{ margin: 'var(--space-1) 0 var(--space-3)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                Adjust an existing enrolment without a new token. Use Disconnect on the status console to pause syncing.
              </p>
              <Toggle checked={cfg.verify_tls} onChange={setVerify} disabled={busy} label="Verify TLS"
                description="Check the Command Post's server cert against the pinned team CA (keep on outside a lab)." />
              {!cfg.verify_tls && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--orange)', marginTop: 4, fontFamily: MONO, lineHeight: 1.5 }}>
                  ⚠ Your operator token is sent to the Command Post over this channel — disabling verification risks MITM credential theft.
                </div>
              )}
              <div style={{ marginTop: 'var(--space-3)' }}>
                <LabeledTextarea label="Replace team CA (PEM)" value={newCa} onChange={setNewCa}
                  placeholder="paste a new team CA if your lead rotated it — replaces the pinned one and turns verification on" />
              </div>
              <div style={{ marginTop: 'var(--space-3)' }}>
                <Button variant="secondary" size="sm" onClick={rotateCa} disabled={busy || !newCa.trim()}>
                  {busy ? 'Working…' : 'Replace CA'}
                </Button>
              </div>
            </>
          )}
        </Modal>
      )}

      {/* My Assignments — pulled from the Command Post (lead-directed work) */}
      <div>
        <SectionLabel>My Assignments</SectionLabel>
        <Card padding="var(--space-4)">
          {assignments.length === 0 ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              No assignments from the Command Post{cfg.enabled ? '' : (configured ? ' — reconnect to see them' : ' — configure the connection first')}.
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
              No team assignments for this engagement yet{cfg.enabled && cfg.base_url ? '' : (configured ? ' — reconnect to see them' : ' — configure the connection first')}.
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

      {/* Team Findings — a READ-ONLY mirror of what teammates found on this engagement,
          pulled from the Command Post. Visibility-only: these never enter this operator's
          own findings or reports. reported_by chips attribute each finding to its author(s). */}
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap', marginBottom: 'var(--space-2)' }}>
          <SectionLabel>Team Findings</SectionLabel>
          <span style={{ flex: 1 }} />
          {engagement && teamHasWithdrawn && (
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)', fontFamily: MONO,
              fontSize: 'var(--text-xs)', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', cursor: 'pointer' }}>
              <input type="checkbox" checked={showWithdrawn} onChange={e => setShowWithdrawn(e.target.checked)} />
              Show withdrawn
            </label>
          )}
          {!autoSync && (
            <Button variant="secondary" size="sm" onClick={pullTeamFindings} disabled={pullingFindings || !engagement || !active}>
              {pullingFindings ? 'Pulling…' : 'Pull team findings'}
            </Button>
          )}
        </div>
        <Card padding="var(--space-4)">
          {!engagement ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              Select an engagement to see what teammates found.
            </div>
          ) : teamFindingsErr ? (
            <div data-nogreek style={{ fontSize: 'var(--text-sm)', color: 'var(--red)' }}>{teamFindingsErr}</div>
          ) : visibleTeamFindings.length === 0 ? (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              {teamHasWithdrawn
                ? 'All teammate findings for this engagement are withdrawn — toggle “Show withdrawn” to view them.'
                : pullStatus?.last_pull_at
                  ? 'No teammate findings for this engagement yet.'
                  : autoSync ? `Auto-syncing every ${syncInterval}s — teammates’ findings will appear here.`
                    : active ? 'Click “Pull team findings” to fetch what teammates found.'
                      : configured ? 'Reconnect, then pull team findings.'
                        : 'Configure the connection first.'}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
              {visibleTeamFindings.map(f => (
                <div key={f.fingerprint} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap',
                  padding: 'var(--space-2) var(--space-3)', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)',
                  opacity: f.withdrawn ? 0.55 : 1 }}>
                  <SeverityDot severity={f.severity} />
                  <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)',
                    textDecoration: f.withdrawn ? 'line-through' : 'none' }}>{f.title || '(untitled)'}</span>
                  {f.asset && <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>{f.asset}</span>}
                  {f.withdrawn && (
                    <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', textTransform: 'uppercase',
                      letterSpacing: '0.06em', color: 'var(--text-muted)' }}>
                      withdrawn{f.withdrawn_reason ? ` · ${f.withdrawn_reason}` : ''}
                    </span>
                  )}
                  {f.promoted && (
                    <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', textTransform: 'uppercase',
                      letterSpacing: '0.06em', color: 'var(--green)', border: '1px solid var(--green)', borderRadius: 'var(--radius-sm)', padding: '1px 6px' }}>promoted</span>
                  )}
                  <span style={{ flex: 1 }} />
                  <div style={{ display: 'flex', gap: 'var(--space-1)', flexWrap: 'wrap' }}>
                    {f.reported_by.map(op => <OperatorChip key={op} operator={op} status="reported" />)}
                  </div>
                </div>
              ))}
            </div>
          )}
          {pullStatus?.last_pull_at && (
            <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--space-3)' }} data-nogreek>
              last pulled {pullStatus.last_pull_at.slice(0, 16).replace('T', ' ')} · {visibleTeamFindings.length} shown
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

// Severity → color, tiered on the theme palette (critical/high are the loud ones).
function severityColor(sev: string): string {
  const s = (sev || '').toLowerCase();
  return s === 'critical' ? 'var(--red)'
    : s === 'high' ? 'var(--orange)'
    : s === 'medium' ? 'var(--purple-bright)'
    : s === 'low' ? 'var(--text-secondary)'
    : 'var(--text-muted)';
}

// A team finding's severity as a small colored dot + label. The label is a fixed vocabulary
// (not operator data), so it isn't marked data-nogreek.
function SeverityDot({ severity }: { severity: string }) {
  const c = severityColor(severity);
  return (
    <span title={severity} style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)',
      fontFamily: MONO, fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.06em', color: c }}>
      <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: '50%', background: c }} />
      {severity || 'info'}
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

// Read-only variant of LabeledInput — same size/shape, greyed + disabled. For the operator
// id, which is the human's name from Settings and can't be changed here.
function ReadonlyInput({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <label style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)',
      fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
      textTransform: 'uppercase', letterSpacing: '0.06em' }}>
      {label}
      <input type="text" value={value} readOnly disabled tabIndex={-1} data-nogreek aria-label={label}
        style={{ fontSize: 'var(--text-base)', padding: '6px 8px', fontFamily: MONO,
          textTransform: 'none', letterSpacing: 0, color: 'var(--text-muted)',
          background: 'var(--bg-elevated)', cursor: 'not-allowed', opacity: 0.7 }} />
      {hint && <span style={{ textTransform: 'none', letterSpacing: 0, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>{hint}</span>}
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
