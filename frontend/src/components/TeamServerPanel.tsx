import { useState, useEffect, useCallback } from 'react';
import type { Engagement } from '../types';
import {
  tsGetStatus, tsEnable, tsDisable,
  tsListOperators, tsEnrollOperator, tsRevokeOperator,
  tsListFindings, tsGetMetrics,
  type TsOperator, type TsFinding, type TsMetrics,
} from '../api';

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: '#e67e22', medium: 'var(--yellow)',
  low: 'var(--text-muted)', info: 'var(--text-muted)',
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

  if (enabled === null) {
    return <div style={{ padding: 20, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 11 }}>Loading...</div>;
  }

  return (
    <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 16 }}>
      {error && (
        <div style={{ padding: '8px 12px', background: 'rgba(220,38,38,0.1)', border: '1px solid var(--red)', borderRadius: 'var(--radius)', fontSize: 12, color: 'var(--red)' }}>
          {error}
          <button onClick={() => setError(null)} style={{ marginLeft: 8, background: 'none', border: 'none', color: 'var(--red)', cursor: 'pointer', fontSize: 11 }}>[dismiss]</button>
        </div>
      )}

      {/* Header + toggle */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <div style={{ fontFamily: "'Cinzel', Georgia, serif", fontSize: 16, fontWeight: 600, color: 'var(--text-primary)', letterSpacing: '0.04em' }}>
          COMMΔΠD POST
        </div>
        <button className="btn-primary" onClick={toggle} style={{ fontSize: 11, padding: '4px 12px' }}>
          {enabled ? 'Disable' : 'Enable'} Server
        </button>
        {enabled && (
          <span style={{ fontSize: 11, color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>
            * active
          </span>
        )}
      </div>

      {!enabled && (
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, lineHeight: 1.7, maxWidth: 520 }}>
          Enable the Team Server to let other operators push their findings here.
          Each operator gets a unique API key. Findings are merged and deduplicated
          by fingerprint across all operators.
        </div>
      )}

      {enabled && (
        <>
          {/* Metrics bar */}
          {metrics && (
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <Stat label="Findings" value={metrics.total_findings} />
              <Stat label="Operators" value={metrics.operator_count} />
              <Stat label="Commands" value={metrics.command_count} />
              {Object.entries(metrics.severity).sort((a, b) => (SEV_ORDER[a[0]] ?? 9) - (SEV_ORDER[b[0]] ?? 9)).map(([sev, count]) => (
                <Stat key={sev} label={sev} value={count} color={SEV_COLOR[sev]} />
              ))}
              <Stat label="Exploitable" value={metrics.exploitable.yes} color="var(--red)" />
            </div>
          )}

          {/* Operators */}
          <Section title="OPERΔTORS">
            {operators.length === 0 && (
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>No operators enrolled yet.</div>
            )}
            {operators.map(op => (
              <div key={op.id} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
                <span style={{ flex: 1, fontSize: 12, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>{op.name}</span>
                <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>{op.enrolled_at?.slice(0, 10)}</span>
                <button onClick={() => revoke(op.id, op.name)} style={{ background: 'none', border: 'none', color: 'var(--red)', cursor: 'pointer', fontSize: 10, fontFamily: 'var(--font-mono)' }}>revoke</button>
              </div>
            ))}
            <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
              <input
                type="text" placeholder="Operator name" value={enrollName}
                onChange={e => setEnrollName(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') enroll(); }}
                style={{ flex: 1, fontSize: 12, padding: '4px 8px', background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius)', color: 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}
              />
              <button className="btn-primary" onClick={enroll} disabled={enrolling || !enrollName.trim()} style={{ fontSize: 11, padding: '4px 10px' }}>
                Enroll
              </button>
            </div>
          </Section>

          {/* New key display (shown once after enrollment) */}
          {newKey && (
            <div style={{ padding: '10px 14px', background: 'var(--bg-surface)', border: '1px solid var(--green)', borderRadius: 'var(--radius)' }}>
              <div style={{ fontSize: 11, color: 'var(--green)', fontFamily: 'var(--font-mono)', marginBottom: 6, letterSpacing: '0.08em' }}>
                OPERATOR KEY (copy now -- shown once)
              </div>
              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <code style={{ flex: 1, fontSize: 11, color: 'var(--text-primary)', background: 'var(--bg-black)', padding: '6px 8px', borderRadius: 'var(--radius)', wordBreak: 'break-all', userSelect: 'all' }}>
                  {newKey}
                </code>
                <button onClick={() => { navigator.clipboard.writeText(newKey); }} style={{ background: 'none', border: '1px solid var(--border)', color: 'var(--text-secondary)', cursor: 'pointer', fontSize: 10, padding: '3px 8px', borderRadius: 'var(--radius)', fontFamily: 'var(--font-mono)' }}>
                  copy
                </button>
              </div>
              <button onClick={() => setNewKey(null)} style={{ marginTop: 8, background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 10, fontFamily: 'var(--font-mono)' }}>
                [dismiss]
              </button>
            </div>
          )}

          {/* Aggregated findings */}
          <Section title="ΔGGREGΔTED FΙΠDΙΠGS">
            {findings.length === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                {engagement ? 'No findings pushed for this engagement yet.' : 'No findings across any engagement.'}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12, fontFamily: 'var(--font-mono)' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid var(--border)', color: 'var(--text-muted)', textAlign: 'left' }}>
                      <th style={{ padding: '4px 8px', fontWeight: 500 }}>Sev</th>
                      <th style={{ padding: '4px 8px', fontWeight: 500 }}>Title</th>
                      <th style={{ padding: '4px 8px', fontWeight: 500 }}>Asset</th>
                      <th style={{ padding: '4px 8px', fontWeight: 500 }}>Operators</th>
                      <th style={{ padding: '4px 8px', fontWeight: 500 }}>Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.slice(0, 100).map(f => (
                      <tr key={`${f.engagement_id}-${f.fingerprint}`} style={{ borderBottom: '1px solid var(--border)' }}>
                        <td style={{ padding: '4px 8px', color: SEV_COLOR[(f.severity || 'info').toLowerCase()] || 'var(--text-muted)', textTransform: 'uppercase', fontSize: 10 }}>
                          {(f.severity || 'info').slice(0, 4)}
                        </td>
                        <td style={{ padding: '4px 8px', color: 'var(--text-primary)', maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {f.title}
                        </td>
                        <td style={{ padding: '4px 8px', color: 'var(--text-secondary)', maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {f.asset || '--'}
                        </td>
                        <td style={{ padding: '4px 8px', color: 'var(--text-secondary)' }}>
                          {(f.reported_by || []).join(', ')}
                        </td>
                        <td style={{ padding: '4px 8px', color: 'var(--text-muted)', fontSize: 10 }}>
                          {(f.last_seen || '').slice(0, 10)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {findings.length > 100 && (
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6 }}>
                    Showing 100 of {findings.length} findings.
                  </div>
                )}
              </div>
            )}
          </Section>
        </>
      )}
    </div>
  );
}

function Stat({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div style={{ padding: '6px 12px', background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius)', textAlign: 'center', minWidth: 60 }}>
      <div style={{ fontSize: 16, fontWeight: 600, color: color || 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}>{value}</div>
      <div style={{ fontSize: 9, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginTop: 2 }}>{label}</div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div style={{ fontSize: 10, color: 'var(--text-muted)', letterSpacing: '0.12em', marginBottom: 6, fontFamily: 'var(--font-mono)' }}>{title}</div>
      {children}
    </div>
  );
}
