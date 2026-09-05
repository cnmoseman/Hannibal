import { useState, type CSSProperties } from 'react';
import type { PostureData } from '../api';
import { Badge, Disclosure } from './ui';

type ToolbarProps = {
  onCopy?: () => void;
  onDownload?: () => void;
  onReport?: () => void;
  onLink?: () => void;
  linked?: boolean;
  hasEngagement?: boolean;
};

const SECTION: CSSProperties = { background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 6, padding: 12 };
const LABEL: CSSProperties = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple)', marginBottom: 8, letterSpacing: '0.08em' };
const CARD: CSSProperties = { background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 4, padding: '8px 10px' };
const MONO: CSSProperties = { fontFamily: 'var(--font-mono)' };

const ATTACKER_TIPS: Record<string, string> = {
  'no-mfa': 'No policy enforces MFA across all users and all apps without conditions — password-only auth possible for some accounts',
  'has-mfa': 'A policy enforces MFA for all users on all apps with no extra conditions — password spray alone won\'t work',
  'msol-open': 'Attackers can use MSOnline/AzureAD PowerShell to enumerate and modify the tenant remotely',
  'msol-blocked': 'MSOnline PowerShell cmdlets are blocked — enumeration requires Graph API or other tools',
  'no-secdef': 'Security Defaults off — baseline protections (admin MFA, legacy auth block) are not enforced',
  'has-secdef': 'Security Defaults enabled — admins require MFA and legacy auth is blocked by default',
};

function copyText(text: string) { navigator.clipboard.writeText(text).catch(() => {}); }

function Copyable({ text, children }: { text: string; children: React.ReactNode }) {
  const [ok, setOk] = useState(false);
  return (
    <span onClick={e => { e.stopPropagation(); copyText(text); setOk(true); setTimeout(() => setOk(false), 1200); }}
      style={{ cursor: 'pointer' }} title={`Copy: ${text}`}>
      {children}
      {ok && <span style={{ color: 'var(--green)', fontSize: 'var(--text-2xs)', marginLeft: 4 }}>Copied</span>}
    </span>
  );
}

function Subsection({ title, count, children, style, defaultOpen = true, maxHeight }: {
  title: string; count?: number; children: React.ReactNode; style?: CSSProperties; defaultOpen?: boolean; maxHeight?: number;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div style={{ ...CARD, ...style }}>
      <Disclosure
        open={open}
        onToggle={() => setOpen(o => !o)}
        summaryStyle={{ ...MONO, fontSize: 'var(--text-2xs)', color: 'var(--purple)', letterSpacing: '0.06em', marginBottom: open ? 4 : 0,
          display: 'flex', alignItems: 'center', gap: 6, userSelect: 'none' }}
        regionStyle={maxHeight ? { maxHeight, overflowY: 'auto', overflowX: 'hidden' } : undefined}
        summary={<>
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', width: 8 }}>{open ? '▾' : '▸'}</span>
          {title}
          {count != null && <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontWeight: 400 }}>({count})</span>}
        </>}
      >
        {children}
      </Disclosure>
    </div>
  );
}

function Bar({ pct, warn }: { pct: number; warn?: boolean }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
      <div style={{ width: 64, height: 5, background: 'var(--border)', borderRadius: 3, overflow: 'hidden', flexShrink: 0 }}>
        <div style={{ width: `${Math.min(pct, 100)}%`, height: '100%', borderRadius: 3,
          background: warn ? 'var(--yellow)' : 'var(--green)', transition: 'width 0.3s ease' }} />
      </div>
      <span style={{ ...MONO, fontSize: 'var(--text-xs)', color: warn ? 'var(--yellow)' : 'var(--text-muted)' }}>{pct}%</span>
    </div>
  );
}

function matchesSearch(search: string, ...fields: (string | undefined | null)[]): boolean {
  if (!search) return true;
  const q = search.toLowerCase();
  return fields.some(f => f?.toLowerCase().includes(q));
}

function postureToText(p: PostureData): string {
  const lines: string[] = ['=== ENVIRONMENT POSTURE (RoadRecon) ===', ''];
  const ca = p.ca_policies;
  if (ca) {
    lines.push(`Universal MFA: ${ca.has_universal_mfa ? 'YES' : 'NO'}`);
    lines.push(`Enforced MFA policies: ${ca.enforced_mfa?.length ?? 0}  |  Reporting-only: ${ca.reporting_mfa?.length ?? 0}`);
    for (const pol of (ca.enforced_mfa ?? [])) {
      const exc = pol.exclusions ? ` (${pol.exclusions} exclusions)` : '';
      lines.push(`  [ENFORCED] ${pol.name} — scope: ${pol.scope}${exc}`);
      if (pol.excluded_sample?.length) lines.push(`    excluded: ${pol.excluded_sample.join(', ')}`);
    }
    for (const pol of (ca.reporting_mfa ?? []))
      lines.push(`  [REPORTING] ${pol.name} — scope: ${pol.scope}`);
    if (ca.top_excluded?.length) {
      lines.push('', 'Top CA-excluded users:');
      for (const u of ca.top_excluded) {
        lines.push(`  ${u.upn} — excluded from ${u.count} policies`);
        if (u.policies?.length) for (const pn of u.policies) lines.push(`    · ${pn}`);
      }
    }
  }
  const oauth = p.oauth_grants ?? [];
  if (oauth.length) {
    lines.push('', `Dangerous AllPrincipals OAuth grants (${oauth.length}):`);
    for (const g of oauth) lines.push(`  ${g.app} → ${g.resource}: ${g.scopes.join(', ')}`);
  }
  const d = p.devices;
  if (d) {
    const pm = Math.round(100 * d.managed / d.total), pc = Math.round(100 * d.compliant / d.total);
    lines.push('', `Devices: ${d.total} active, ${pm}% managed, ${pc}% compliant`);
    for (const [k, v] of Object.entries(d.trust_types)) lines.push(`  ${k}: ${v}`);
  }
  const tenant = p.tenant ?? {};
  if (Object.keys(tenant).length) {
    lines.push('', 'Tenant settings:');
    if (tenant.tenant_name) lines.push(`  Tenant: ${tenant.tenant_name}`);
    lines.push(`  blockMsolPowerShell: ${tenant.block_msol_powershell ? 'TRUE' : 'FALSE'}`);
    if (tenant.allow_email_join === true) lines.push('  email-join: allowed');
    if (tenant.dir_sync_enabled === true) lines.push('  DirSync: enabled');
    if (tenant.sspr_enabled === true) lines.push('  SSPR: enabled');
    if (tenant.users_can_create_apps === true) lines.push('  users can create apps');
    if (tenant.users_can_create_groups === true) lines.push('  users can create groups');
    if (tenant.allow_invites_from) lines.push(`  invites from: ${tenant.allow_invites_from}`);
  }
  const pim = p.pim_eligible ?? [];
  if (pim.length) {
    lines.push('', `PIM-eligible roles (${pim.length}):`);
    for (const r of pim) lines.push(`  ${r.principal} → ${r.role}`);
  }
  const groups = p.privileged_groups ?? [];
  if (groups.length) {
    lines.push('', `Role-assignable groups (${groups.length}):`);
    for (const g of groups) {
      lines.push(`  ${g.name} (${g.members} members)`);
      for (const m of (g.member_list ?? [])) lines.push(`    [${m.type}] ${m.name}`);
    }
  }
  return lines.join('\n');
}

function tbtn(active: boolean, color?: string): CSSProperties {
  return {
    background: active ? (color || 'var(--purple)') : 'var(--bg-black)',
    color: active ? 'var(--on-accent)' : 'var(--text-muted)',
    border: `1px solid ${active ? 'transparent' : 'var(--border)'}`,
    borderRadius: 4, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
    letterSpacing: '0.04em', cursor: 'pointer', padding: '5px 10px', whiteSpace: 'nowrap',
  };
}

export function PostureSection({ posture, toolbar }: { posture: PostureData; toolbar?: ToolbarProps }) {
  const [mainOpen, setMainOpen] = useState(true);
  const [search, setSearch] = useState('');
  const [tbCopied, setTbCopied] = useState(false);
  const [expandedPolicies, setExpandedPolicies] = useState<Set<string>>(new Set());
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());
  const [expandedExcluded, setExpandedExcluded] = useState<Set<string>>(new Set());

  const ca = posture.ca_policies;
  const oauth = posture.oauth_grants ?? [];
  const devices = posture.devices;
  const tenant = posture.tenant ?? {};
  const pim = posture.pim_eligible ?? [];
  const privGroups = posture.privileged_groups ?? [];
  const hasMfa = ca?.has_universal_mfa;
  const blockMsol = !!tenant.block_msol_powershell;
  const secDefaults = tenant.security_defaults;

  // Expansion is keyed by stable identity (policy/user/group name), NOT array index —
  // the lists are search-filtered, so an index would point at a different row after filtering.
  const toggle = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, key: string) =>
    setter(prev => { const next = new Set(prev); next.has(key) ? next.delete(key) : next.add(key); return next; });

  const filteredOAuth = oauth.filter(g => matchesSearch(search, g.app, g.resource, ...g.scopes));
  const filteredPim = pim.filter(p => matchesSearch(search, p.principal, p.role));
  const filteredGroups = privGroups.filter(g => matchesSearch(search, g.name));
  const filteredExcluded = (ca?.top_excluded ?? []).filter(u => matchesSearch(search, u.upn));

  const allEnforced = (ca?.enforced_mfa ?? []).filter(p => matchesSearch(search, p.name, p.scope, ...p.excluded_sample));
  const allReporting = (ca?.reporting_mfa ?? []).filter(p => matchesSearch(search, p.name, p.scope, ...p.excluded_sample));

  const indicator = (ok: boolean, label: string, tip: string) => (
    <span style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'inline-flex', alignItems: 'center', gap: 5 }} title={tip}>
      <span style={{ width: 7, height: 7, borderRadius: '50%', background: ok ? 'var(--green)' : 'var(--red)', flexShrink: 0 }} />
      <span style={{ color: ok ? 'var(--text-muted)' : 'var(--text-primary)' }}>{label}</span>
    </span>
  );

  const managedPct = devices ? Math.round(100 * devices.managed / devices.total) : 0;
  const compliantPct = devices ? Math.round(100 * devices.compliant / devices.total) : 0;

  return (
    <div data-nogreek style={{ ...SECTION, borderColor: 'color-mix(in srgb, var(--purple) 30%, var(--border))' }}>
      <Disclosure
        open={mainOpen}
        onToggle={() => setMainOpen(o => !o)}
        summaryStyle={{ ...LABEL, display: 'flex', alignItems: 'center', gap: 8, marginBottom: mainOpen ? 8 : 0 }}
        regionStyle={{ display: 'flex', flexDirection: 'column', gap: 10 }}
        summary={<>
          <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{mainOpen ? '▾' : '▸'}</span>
          ENVIRONMENT POSTURE · ROADRECON
          <span style={{ marginLeft: 'auto', fontSize: 'var(--text-xs)', color: 'var(--text-muted)', letterSpacing: 0, textTransform: 'none' }}>
            {ca ? `${(ca.enforced_mfa?.length ?? 0) + (ca.reporting_mfa?.length ?? 0)} CA policies` : ''}
            {devices ? ` · ${devices.total.toLocaleString()} devices` : ''}
            {oauth.length ? ` · ${oauth.length} risky grants` : ''}
          </span>
        </>}
      >
          {/* Toolbar + Search */}
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <input value={search} onChange={e => setSearch(e.target.value)}
              placeholder="Filter posture data…" spellCheck={false}
              style={{ ...MONO, fontSize: 'var(--text-sm)', padding: '5px 8px', background: 'var(--bg-black)', color: 'var(--text-primary)',
                border: '1px solid var(--border)', borderRadius: 4, outline: 'none', flex: 1, boxSizing: 'border-box' }} />
            {toolbar && <>
              <button onClick={() => { navigator.clipboard?.writeText(postureToText(posture)).then(() => { setTbCopied(true); setTimeout(() => setTbCopied(false), 1500); }).catch(() => {}); }}
                style={tbtn(false)}>{tbCopied ? '✓ COPIED' : 'COPY'}</button>
              <button onClick={() => {
                const blob = new Blob([postureToText(posture)], { type: 'text/plain' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a'); a.href = url; a.download = 'posture.txt'; a.click();
                URL.revokeObjectURL(url);
              }} style={tbtn(false)}>⭳ .TXT</button>
              {toolbar.onReport && <button onClick={toolbar.onReport} style={tbtn(true)}>⎙ REPORT</button>}
              {toolbar.hasEngagement && toolbar.onLink && (
                <button onClick={toolbar.onLink}
                  title="Send posture + targets to the chat agent"
                  style={tbtn(!!toolbar.linked, toolbar.linked ? 'var(--green)' : undefined)}>
                  {toolbar.linked ? '✓ LINKED' : '⇢ LINK TO CHAT'}
                </button>
              )}
            </>}
          </div>

          {/* Quick indicators */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            {ca && indicator(!!hasMfa,
              hasMfa ? 'Universal MFA enforced' : 'No universal MFA',
              hasMfa ? ATTACKER_TIPS['has-mfa'] : ATTACKER_TIPS['no-mfa'])}
            {indicator(blockMsol,
              blockMsol ? 'MSOL PowerShell blocked' : 'MSOL PowerShell allowed',
              blockMsol ? ATTACKER_TIPS['msol-blocked'] : ATTACKER_TIPS['msol-open'])}
            {indicator(secDefaults != null,
              secDefaults != null ? 'Security Defaults on' : 'Security Defaults off',
              secDefaults != null ? ATTACKER_TIPS['has-secdef'] : ATTACKER_TIPS['no-secdef'])}
            {devices && indicator(managedPct > 80, `${managedPct}% devices managed`,
              managedPct > 80 ? 'Most devices are MDM-managed — lateral movement to unmanaged devices is limited' :
                'Many devices are unmanaged — potential for unmonitored lateral movement')}
            {devices && indicator(compliantPct > 60, `${compliantPct}% compliant`,
              compliantPct > 60 ? 'Majority of devices pass compliance checks' :
                'Low compliance — many devices may lack encryption, updated OS, or security baselines')}
          </div>

          {/* CA Policies */}
          {ca && (allEnforced.length > 0 || allReporting.length > 0) && (
            <Subsection title="CONDITIONAL ACCESS · MFA POLICIES" count={allEnforced.length + allReporting.length}>
              {allReporting.length > 0 && (
                <div style={{ marginBottom: 6 }}>
                  <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--yellow)', marginBottom: 3 }}>REPORTING ONLY (not enforced)</div>
                  {allReporting.map((p, i) => {
                    const expanded = expandedPolicies.has(p.name);
                    return (
                      <div key={i}>
                        <div onClick={() => toggle(setExpandedPolicies, p.name)}
                          style={{ ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-primary)', padding: '3px 0', display: 'flex', gap: 8,
                            cursor: 'pointer', borderRadius: 3, alignItems: 'center' }}
                          title="Click to expand details">
                          <span style={{ color: 'var(--yellow)', minWidth: 10 }}>!</span>
                          <Copyable text={p.name}><span>{p.name}</span></Copyable>
                          {p.exclusions > 0 && <span style={{ color: 'var(--yellow)', fontSize: 'var(--text-xs)', flexShrink: 0 }}>{p.exclusions} excl</span>}
                          <span style={{ color: 'var(--text-muted)', marginLeft: 'auto', flexShrink: 0, fontSize: 'var(--text-xs)' }}>{p.scope}</span>
                          <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', width: 8 }}>{expanded ? '▾' : '▸'}</span>
                        </div>
                        {expanded && (
                          <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: '2px 0 4px 18px',
                            marginLeft: 4, marginBottom: 4 }}>
                            <div>State: <span style={{ color: 'var(--yellow)' }}>{p.state}</span> · Scope: {p.scope}</div>
                            {p.exclusions > 0 && <div>Exclusions: {p.exclusions} principals</div>}
                            {p.excluded_sample?.length > 0 && (
                              <div>Excluded: {p.excluded_sample.map((u, j) => (
                                <Copyable key={j} text={u}><span style={{ color: 'var(--text-primary)' }}>{u}</span></Copyable>
                              )).reduce((acc: React.ReactNode[], el, j) => j === 0 ? [el] : [...acc, ', ', el], [])}</div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
              <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--green)', marginBottom: 3 }}>ENFORCED ({allEnforced.length})</div>
              {allEnforced.map((p, i) => {
                const expanded = expandedPolicies.has(p.name);
                return (
                  <div key={i}>
                    <div onClick={() => toggle(setExpandedPolicies, p.name)}
                      style={{ ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', padding: '2px 0', display: 'flex', gap: 8,
                        cursor: 'pointer', alignItems: 'center' }}
                      title="Click to expand details">
                      <span style={{ color: 'var(--green)', minWidth: 10 }}>✓</span>
                      <Copyable text={p.name}>
                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.name}</span>
                      </Copyable>
                      {p.exclusions > 0 && <span style={{ color: 'var(--yellow)', fontSize: 'var(--text-xs)', flexShrink: 0 }}>{p.exclusions} excl</span>}
                      <span style={{ color: 'var(--text-muted)', marginLeft: 'auto', flexShrink: 0, fontSize: 'var(--text-xs)' }}>{p.scope}</span>
                      <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', width: 8 }}>{expanded ? '▾' : '▸'}</span>
                    </div>
                    {expanded && (
                      <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: '2px 0 4px 18px',
                        marginLeft: 4, marginBottom: 4 }}>
                        <div>State: <span style={{ color: 'var(--green)' }}>Enabled</span> · Scope: {p.scope}</div>
                        {p.exclusions > 0 && <div>Exclusions: {p.exclusions} principals</div>}
                        {p.excluded_sample?.length > 0 && (
                          <div>Excluded: {p.excluded_sample.map((u, j) => (
                            <Copyable key={j} text={u}><span style={{ color: 'var(--text-primary)' }}>{u}</span></Copyable>
                          )).reduce((acc: React.ReactNode[], el, j) => j === 0 ? [el] : [...acc, ', ', el], [])}</div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </Subsection>
          )}

          {/* Excluded Users */}
          {filteredExcluded.length > 0 && (
            <Subsection title="TOP CA-EXCLUDED USERS" count={filteredExcluded.length} maxHeight={320}>
              {filteredExcluded.map((u, i) => {
                const expanded = expandedExcluded.has(u.upn);
                const hasPolicies = (u.policies?.length ?? 0) > 0;
                return (
                  <div key={i}>
                    <div onClick={() => hasPolicies && toggle(setExpandedExcluded, u.upn)}
                      style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'flex', gap: 8, padding: '2px 0', alignItems: 'center',
                        cursor: hasPolicies ? 'pointer' : 'default' }}
                      title={hasPolicies ? 'Click to see which policies' : ''}>
                      <span style={{ color: 'var(--red)', minWidth: 10 }}>✕</span>
                      <Copyable text={u.upn}><span style={{ color: 'var(--text-primary)' }}>{u.upn}</span></Copyable>
                      <span style={{ color: 'var(--text-muted)', marginLeft: 'auto', fontSize: 'var(--text-xs)', flexShrink: 0 }}>
                        excluded from {u.count} {u.count === 1 ? 'policy' : 'policies'}
                      </span>
                      {hasPolicies && <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', width: 8 }}>{expanded ? '▾' : '▸'}</span>}
                    </div>
                    {expanded && hasPolicies && (
                      <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: '2px 0 6px 18px',
                        marginLeft: 4, marginBottom: 4 }}>
                        {u.policies!.map((pn, j) => (
                          <div key={j} style={{ padding: '1px 0' }}>
                            · <Copyable text={pn}><span style={{ color: 'var(--text-primary)' }}>{pn}</span></Copyable>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </Subsection>
          )}

          {/* OAuth Grants */}
          {filteredOAuth.length > 0 && (
            <Subsection title="DANGEROUS ALLPRINCIPALS OAUTH GRANTS" count={filteredOAuth.length} maxHeight={360}>
              {filteredOAuth.map((g, i) => (
                <div key={i} style={{ ...MONO, fontSize: 'var(--text-sm)', padding: '3px 0', borderBottom: '1px solid color-mix(in srgb, var(--border) 40%, transparent)' }}>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'baseline' }}>
                    <Copyable text={g.app}><span style={{ color: 'var(--text-primary)' }}>{g.app}</span></Copyable>
                    <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}>→ {g.resource}</span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 3 }}>
                    {g.scopes.map((s, j) => (
                      <Copyable key={j} text={s}>
                        <Badge color="var(--yellow)">{s}</Badge>
                      </Copyable>
                    ))}
                  </div>
                </div>
              ))}
            </Subsection>
          )}

          {/* Devices */}
          {devices && (!search || matchesSearch(search, 'device', 'managed', 'compliant', ...Object.keys(devices.trust_types))) && (
            <Subsection title="DEVICE POSTURE" count={devices.total}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, marginBottom: 6 }}>
                <div style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', letterSpacing: '0.04em' }}>Total Active</span>
                  <span style={{ color: 'var(--text-primary)', fontSize: 'var(--text-md)' }}>{devices.total.toLocaleString()}</span>
                </div>
                <div style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', letterSpacing: '0.04em' }}>Managed</span>
                  <span style={{ color: managedPct < 60 ? 'var(--yellow)' : 'var(--text-primary)' }}>
                    {devices.managed.toLocaleString()}
                  </span>
                  <Bar pct={managedPct} warn={managedPct < 60} />
                </div>
                <div style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', letterSpacing: '0.04em' }}>Compliant</span>
                  <span style={{ color: compliantPct < 50 ? 'var(--yellow)' : 'var(--text-primary)' }}>
                    {devices.compliant.toLocaleString()}
                  </span>
                  <Bar pct={compliantPct} warn={compliantPct < 50} />
                </div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {Object.entries(devices.trust_types).map(([k, v]) => (
                  <Badge key={k} color="var(--text-muted)"
                    title={k === 'Workplace' ? 'BYOD — personal devices, not domain-joined' :
                      k === 'AzureAd' ? 'Azure AD joined — cloud-managed' :
                      k === 'ServerAd' ? 'On-prem AD joined — domain-managed' : ''}>
                    {k}: {v.toLocaleString()}
                  </Badge>
                ))}
              </div>
            </Subsection>
          )}

          {/* PIM + Privileged Groups row */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            {filteredPim.length > 0 && (
              <Subsection title="PIM-ELIGIBLE ROLES" count={filteredPim.length} style={{ flex: '1 1 200px' }} maxHeight={240}>
                {filteredPim.map((p, i) => (
                  <div key={i} style={{ ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', padding: '2px 0', display: 'flex', gap: 6 }}>
                    <Copyable text={p.principal}><span style={{ color: 'var(--text-primary)' }}>{p.principal}</span></Copyable>
                    <span style={{ color: 'var(--text-muted)' }}>→</span>
                    <span>{p.role}</span>
                  </div>
                ))}
              </Subsection>
            )}
            {filteredGroups.length > 0 && (
              <Subsection title="ROLE-ASSIGNABLE GROUPS" count={filteredGroups.length} style={{ flex: '1 1 200px' }} maxHeight={320}>
                {filteredGroups.map((g, i) => {
                  const expanded = expandedGroups.has(g.name);
                  const ml = g.member_list ?? [];
                  return (
                    <div key={i}>
                      <div onClick={() => ml.length > 0 && toggle(setExpandedGroups, g.name)}
                        style={{ ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', padding: '3px 0', display: 'flex', gap: 6,
                          cursor: ml.length > 0 ? 'pointer' : 'default', alignItems: 'center' }}
                        title={ml.length > 0 ? 'Click to show members' : ''}>
                        {ml.length > 0 && <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', width: 8 }}>{expanded ? '▾' : '▸'}</span>}
                        <Copyable text={g.name}><span style={{ color: 'var(--text-primary)' }}>{g.name}</span></Copyable>
                        <span style={{ marginLeft: 'auto', flexShrink: 0 }}>({g.members} members)</span>
                      </div>
                      {expanded && ml.length > 0 && (
                        <div style={{ padding: '2px 0 6px 18px', marginLeft: 4, marginBottom: 2 }}>
                          {ml.map((m, j) => (
                            <div key={j} style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: '1px 0', display: 'flex', gap: 6, alignItems: 'center' }}>
                              <Badge color={m.type === 'user' ? 'var(--blue)' : m.type === 'sp' ? 'var(--yellow)' : 'var(--purple)'}
                                style={{ fontSize: 'var(--text-2xs)', padding: '1px 4px' }}>
                                {m.type === 'sp' ? 'SP' : m.type === 'group' ? 'GRP' : 'USR'}
                              </Badge>
                              <Copyable text={m.name}><span style={{ color: 'var(--text-primary)' }}>{m.name}</span></Copyable>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </Subsection>
            )}
          </div>

          {/* Tenant settings */}
          {Object.keys(tenant).length > 0 && (!search || matchesSearch(search, 'tenant', 'email', 'sspr', 'sync', 'invite', 'apps', 'groups')) && (() => {
            const tn = String(tenant.tenant_name ?? '');
            const inv = String(tenant.allow_invites_from ?? '');
            return (
              <Subsection title="TENANT SETTINGS">
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  {tn && <Copyable text={tn}><Badge color="var(--text-muted)">{tn}</Badge></Copyable>}
                  {tenant.allow_email_join === true && (
                    <Badge color="var(--yellow)" title="Anyone with a verified email on this domain can self-join the tenant">
                      email-join: allowed
                    </Badge>
                  )}
                  {inv && <Badge color="var(--text-muted)" title="Who can send B2B guest invitations">invites: {inv}</Badge>}
                  {tenant.sspr_enabled === true && (
                    <Badge color="var(--text-muted)" title="Self-service password reset is available to users">SSPR: enabled</Badge>
                  )}
                  {tenant.dir_sync_enabled === true && (
                    <Badge color="var(--blue)" title="On-prem AD syncs to Entra — compromise on-prem to pivot to cloud">DirSync: enabled</Badge>
                  )}
                  {tenant.users_can_create_apps === true && (
                    <Badge color="var(--yellow)" title="Any user can register app registrations — potential for rogue OAuth apps">
                      users can create apps
                    </Badge>
                  )}
                  {tenant.users_can_create_groups === true && (
                    <Badge color="var(--yellow)" title="Any user can create security groups">users can create groups</Badge>
                  )}
                </div>
              </Subsection>
            );
          })()}

      </Disclosure>
    </div>
  );
}
