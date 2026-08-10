import { useState, useEffect, useCallback } from 'react';
import type { Engagement } from '../types';
import {
  tsGetStatus, tsEnable, tsDisable,
  tsListOperators, tsEnrollOperator, tsRevokeOperator,
  tsListFindings, tsGetMetrics,
  type TsOperator, type TsFinding, type TsMetrics,
} from '../api';
import { toast } from '../toast';
import { Button, StatTile, Alert, Badge, Card } from './ui';

// Team Server (Command Post) — the in-app hub other operators push findings to. This panel
// mirrors the FindingsTriage / ReportPanel idioms (mono section headers, StatTile rollup,
// shared Button/Alert/Badge, --space/--text/--radius tokens) so it reads as one product with
// the rest of the tabs. Runtime greekify ciphers the ALL-CAPS chrome; data cells (operator
// names, finding titles, keys) carry data-nogreek so real values are never transformed.
const MONO = 'var(--font-mono)';
const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)',
  low: 'var(--text-muted)', info: 'var(--text-muted)',
};

// Shared findings-table cell styles (defined once so a spacing tweak can't drift across cells).
const CELL = 'var(--space-1) var(--space-2)';
const TH: React.CSSProperties = {
  padding: CELL, fontWeight: 500, fontSize: 'var(--text-xs)',
  textTransform: 'uppercase', letterSpacing: '0.06em',
};

export function TeamServerPanel({ engagement }: { engagement: Engagement | null }) {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [operators, setOperators] = useState<TsOperator[]>([]);
  const [findings, setFindings] = useState<TsFinding[]>([]);
  const [metrics, setMetrics] = useState<TsMetrics | null>(null);
  const [enrollName, setEnrollName] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await tsGetStatus();
      setEnabled(s.enabled);
      if (s.enabled) {
        const [ops, finds, m] = await Promise.all([
          tsListOperators(),
          tsListFindings(engagement?.id),
          tsGetMetrics(engagement?.id),
        ]);
        setOperators(ops);
        setFindings(finds);
        setMetrics(m);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [engagement?.id]);

  useEffect(() => { refresh(); }, [refresh]);

  const toggle = async () => {
    try {
      if (enabled) { await tsDisable(); } else { await tsEnable(); }
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  const enroll = async () => {
    if (!enrollName.trim()) return;
    setEnrolling(true);
    setError(null);
    try {
      const result = await tsEnrollOperator(enrollName.trim());
      setNewKey(result.api_key);
      setEnrollName('');
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally { setEnrolling(false); }
  };

  const revoke = async (id: string, name: string) => {
    if (!confirm(`Revoke operator "${name}"? They will no longer be able to push findings.`)) return;
    try {
      await tsRevokeOperator(id);
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  const copyKey = () => {
    if (!newKey) return;
    // navigator.clipboard is undefined over plain http (a realistic LAN deploy), so guard it —
    // otherwise the call throws before the rejection handler can offer the manual-copy fallback.
    if (!navigator.clipboard) {
      toast.error('Copy needs a secure (https) context — select the key and copy manually');
      return;
    }
    navigator.clipboard.writeText(newKey).then(
      () => toast.success('Operator key copied'),
      () => toast.error('Could not copy — select and copy manually'),
    );
  };

  if (enabled === null) {
    return <div className="empty-state" style={{ height: '100%' }}>Loading Team Server…</div>;
  }

  return (
    <div style={{ padding: 'var(--space-6)', display: 'flex', flexDirection: 'column', gap: 'var(--space-5)' }}>
        {error && (
          <Alert tone="error">
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-2)' }}>
              <span style={{ flex: 1 }}>{error}</span>
              <button onClick={() => setError(null)}
                style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer',
                  fontFamily: MONO, fontSize: 'var(--text-xs)', opacity: 0.75 }}>Dismiss</button>
            </div>
          </Alert>
        )}

        {/* Header — mono panel title + server toggle, matching ReportPanel's section head */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
          <div style={{ fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--purple-bright)', letterSpacing: '0.02em' }}>
            Command Post
          </div>
          <Button variant={enabled ? 'secondary' : 'primary'} size="sm" onClick={toggle}>
            {enabled ? 'Disable server' : 'Enable server'}
          </Button>
          {enabled && (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)',
              fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--green)' }}>
              <span aria-hidden="true" style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--green)' }} />
              active
            </span>
          )}
        </div>

        {!enabled && (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)',
            lineHeight: 'var(--leading-relaxed)', maxWidth: '62ch' }}>
            Enable the Team Server to let other operators push their findings here. Each operator
            gets a unique API key; findings are merged and deduplicated by fingerprint across all
            operators, so the whole team shares one aggregated picture.
          </div>
        )}

        {enabled && (
          <>
            {/* Metrics rollup — StatTile row, same as the findings posture rollup */}
            {metrics && (
              <div style={{ display: 'flex', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
                <StatTile value={metrics.total_findings} label="Findings" />
                <StatTile value={metrics.operator_count} label="Operators" />
                <StatTile value={metrics.command_count} label="Commands" />
                {Object.entries(metrics.severity)
                  .sort((a, b) => (SEV_ORDER[a[0]] ?? 9) - (SEV_ORDER[b[0]] ?? 9))
                  .map(([sev, count]) => (
                    <StatTile key={sev} value={count} label={sev} color={SEV_COLOR[sev]} />
                  ))}
                <StatTile value={metrics.exploitable.yes} label="Exploitable" color="var(--red)" />
              </div>
            )}

            {/* Operators */}
            <div>
              <SectionLabel>Operators</SectionLabel>
              <Card padding="var(--space-3)">
                {operators.length === 0 && (
                  <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', marginBottom: 'var(--space-2-5)' }}>
                    No operators enrolled yet.
                  </div>
                )}
                {operators.map(op => (
                  <div key={op.id} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2-5)',
                    padding: 'var(--space-1-5) 0', borderBottom: '1px solid var(--border)' }}>
                    <span data-nogreek style={{ flex: 1, fontSize: 'var(--text-base)', fontFamily: MONO,
                      color: 'var(--text-primary)' }}>{op.name}</span>
                    <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
                      fontVariantNumeric: 'tabular-nums' }}>{op.enrolled_at?.slice(0, 10)}</span>
                    <Button variant="ghost" size="sm" onClick={() => revoke(op.id, op.name)}
                      style={{ color: 'var(--red)' }}>Revoke</Button>
                  </div>
                ))}
                <div style={{ display: 'flex', gap: 'var(--space-1-5)', marginTop: 'var(--space-2-5)' }}>
                  <input
                    type="text" placeholder="Operator name" value={enrollName}
                    onChange={e => setEnrollName(e.target.value)}
                    onKeyDown={e => { if (e.key === 'Enter') enroll(); }}
                    style={{ flex: 1, fontSize: 'var(--text-base)', padding: '6px 8px', fontFamily: MONO }}
                  />
                  <Button variant="primary" size="sm" onClick={enroll} disabled={enrolling || !enrollName.trim()}>
                    Enroll
                  </Button>
                </div>
              </Card>
            </div>

            {/* New key — shown once after enrollment */}
            {newKey && (
              <Alert tone="success" title="Operator key — copy it now, it's shown only once">
                <div style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center', marginTop: 'var(--space-1)' }}>
                  <code data-nogreek style={{ flex: 1, fontFamily: MONO, fontSize: 'var(--text-sm)',
                    color: 'var(--text-primary)', background: 'var(--bg-black)', padding: 'var(--space-1-5) var(--space-2)',
                    borderRadius: 'var(--radius-xs)', wordBreak: 'break-all', userSelect: 'all' }}>{newKey}</code>
                  <Button variant="secondary" size="sm" onClick={copyKey}>Copy</Button>
                  <Button variant="ghost" size="sm" onClick={() => setNewKey(null)}>Dismiss</Button>
                </div>
              </Alert>
            )}

            {/* Aggregated findings */}
            <div>
              <SectionLabel>
                Aggregated findings
                {engagement && <span style={{ color: 'var(--text-secondary)', textTransform: 'none', letterSpacing: 0 }} data-nogreek> · {engagement.name}</span>}
              </SectionLabel>
              {findings.length === 0 ? (
                <div className="empty-state" style={{ fontSize: 'var(--text-base)' }}>
                  {engagement ? 'No findings pushed for this engagement yet.' : 'No findings across any engagement yet.'}
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontFamily: MONO, fontSize: 'var(--text-base)' }}>
                    <thead>
                      <tr style={{ borderBottom: '1px solid var(--border)', color: 'var(--text-muted)', textAlign: 'left' }}>
                        <th style={TH}>Sev</th>
                        <th style={TH}>Title</th>
                        <th style={TH}>Asset</th>
                        <th style={TH}>Operators</th>
                        <th style={TH}>Seen</th>
                      </tr>
                    </thead>
                    <tbody data-nogreek>
                      {findings.slice(0, 100).map(f => {
                        const sev = (f.severity || 'info').toLowerCase();
                        return (
                          <tr key={`${f.engagement_id}-${f.fingerprint}`} style={{ borderBottom: '1px solid var(--border)' }}>
                            <td style={{ padding: CELL }}>
                              <Badge color={SEV_COLOR[sev] || 'var(--text-muted)'}>{sev}</Badge>
                            </td>
                            <td style={{ padding: CELL, color: 'var(--text-primary)',
                              maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {f.title}
                            </td>
                            <td style={{ padding: CELL, color: 'var(--text-secondary)',
                              maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {f.asset || '—'}
                            </td>
                            <td style={{ padding: CELL, color: 'var(--text-secondary)' }}>
                              {(f.reported_by || []).join(', ')}
                            </td>
                            <td style={{ padding: CELL, color: 'var(--text-muted)',
                              fontSize: 'var(--text-xs)', fontVariantNumeric: 'tabular-nums' }}>
                              {(f.last_seen || '').slice(0, 10)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                  {findings.length > 100 && (
                    <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginTop: 'var(--space-1-5)' }}>
                      Showing 100 of {findings.length} findings.
                    </div>
                  )}
                </div>
              )}
            </div>
          </>
        )}
    </div>
  );
}

// Subordinate section header — mono, uppercase, muted, matching ReportPanel's "Sections" label.
function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
      textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 'var(--space-2)' }}>
      {children}
    </div>
  );
}
