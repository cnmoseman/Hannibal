import { useState, useMemo, type CSSProperties } from 'react';
import { Badge, Button, IconButton } from './ui';
import type { ParseResult, ParseTarget, ParsePort, FindingItem } from '../api';

// Review + edit surface for AI-extracted candidates. Every row is PRE-SELECTED to move into the
// engagement (out-of-scope rows pre-UNselected, with a pill). The operator un-selects rows or
// edits any field, then COMMIT posts only the selected rows through the normal import path.

const MONO: CSSProperties = { fontFamily: 'var(--font-mono)' };
const SECTION: CSSProperties = { background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 6, padding: 12 };
const LABEL: CSSProperties = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple)', marginBottom: 8, letterSpacing: '0.08em' };
const CARD: CSSProperties = { background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 4, padding: '8px 10px' };
const INPUT: CSSProperties = {
  background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text-primary)',
  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', padding: '3px 6px', minWidth: 0,
};
const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--yellow)', medium: 'var(--blue)', low: 'var(--text-muted)', info: 'var(--text-muted)',
};
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const TYPES = ['host', 'web-endpoint', 'cloud-resource'];
// Operator-editable node.data fields surfaced as inputs (the funnel "override" vocab + notes).
const EDIT_DATA_FIELDS = ['scheme', 'title', 'server', 'http_status', 'technologies', 'notes'] as const;

interface Row extends ParseTarget { _sel: boolean; _inScope: boolean; _open: boolean; _rid: number; }

let _ridSeq = 0;

function toRow(t: ParseTarget, inScope: boolean): Row {
  return {
    ...t,
    tags: [...(t.tags || [])],
    reasons: (t.reasons || []).map(r => ({ ...r })),
    ports: (t.ports || []).map(p => ({ ...p })),
    findings: (t.findings || []).map(f => ({ ...f, cve_ids: f.cve_ids ? [...f.cve_ids] : f.cve_ids })),
    data: { ...(t.data || {}) },
    _sel: inScope, _inScope: inScope, _open: false, _rid: _ridSeq++,
  };
}

// Strip the review-only bookkeeping keys back off before the row goes to the import API.
function toTarget(r: Row): ParseTarget {
  const { _sel, _inScope, _open, _rid, ...t } = r;
  void _sel; void _inScope; void _open; void _rid;
  return t;
}

const asStr = (v: unknown): string =>
  v == null ? '' : Array.isArray(v) ? v.join(', ') : String(v);

// The value the backend actually adds to scope for a row: a bare host for a web-endpoint (scheme /
// path / port stripped, lowercased — mirrors the backend _clean_host), else the name as-is. Used
// both in the consent banner and as the exact allowlist sent to the server, so disclosure == action.
const scopeAsset = (r: ParseTarget): string =>
  r.type === 'web-endpoint'
    ? (r.name || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').split('/')[0].replace(/:\d+$/, '')
    : (r.name || '').trim();

export function AiParserReview({ result, onCommit, onCancel, busy, truncations, inScopeByKey }: {
  result: ParseResult;
  onCommit: (edited: ParseResult, expandScopeAssets: string[]) => void;
  onCancel: () => void;
  busy: boolean;
  truncations: string[];
  inScopeByKey: Record<string, boolean>;
}) {
  const key = (t: ParseTarget) => `${t.name}::${t.type}`;
  const [rows, setRows] = useState<Row[]>(() =>
    result.targets.map(t => toRow(t, inScopeByKey[key(t)] ?? true)));

  const selectedCount = useMemo(() => rows.filter(r => r._sel).length, [rows]);
  // Out-of-scope rows the operator has ACCEPTED (checked) — committing will add these to scope.
  const acceptedOOS = useMemo(() => rows.filter(r => r._sel && !r._inScope), [rows]);

  const patch = (i: number, fn: (r: Row) => Row) =>
    setRows(rs => rs.map((r, j) => (j === i ? fn(r) : r)));
  const setData = (i: number, field: string, value: string) =>
    patch(i, r => ({ ...r, data: { ...(r.data || {}), [field]: field === 'technologies'
      ? value.split(',').map(s => s.trim()).filter(Boolean)
      : field === 'http_status' ? (value ? Number(value) : '') : value } }));
  const setPort = (i: number, pi: number, field: keyof ParsePort, value: string) =>
    patch(i, r => ({ ...r, ports: (r.ports || []).map((p, k) =>
      k === pi ? { ...p, [field]: field === 'port' ? Number(value) || 0 : value } : p) }));
  const setFinding = (i: number, fi: number, field: keyof FindingItem, value: string) =>
    patch(i, r => ({ ...r, findings: (r.findings || []).map((f, k) =>
      k === fi ? { ...f, [field]: field === 'cvss' ? (value ? Number(value) : null)
        : field === 'cve_ids' ? value.split(',').map(s => s.trim()).filter(Boolean) : value } : f) }));

  const commit = () => {
    const chosen = rows.filter(r => r._sel).map(toTarget);
    onCommit({
      ...result, targets: chosen, target_count: chosen.length,
      severity_counts: chosen.reduce((acc, t) => { acc[t.severity] = (acc[t.severity] || 0) + 1; return acc; }, {} as Record<string, number>),
    }, acceptedOOS.map(scopeAsset).filter(Boolean));   // exact assets the operator accepted → add to scope
  };

  return (
    <div data-nogreek style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div style={{ ...SECTION, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ ...MONO, fontSize: 19, color: 'var(--text-primary)' }}>{rows.length}</span>
          <span style={{ ...MONO, fontSize: 'var(--text-sm)', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>AI CANDIDATES</span>
          <Badge color="var(--purple-bright)">AI Parser</Badge>
          <span style={{ marginLeft: 'auto', ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
            {selectedCount} selected to move over
          </span>
        </div>
        <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          Everything the AI found is pre-selected. Uncheck anything you don't want, or edit a field
          before it moves into the engagement's Active funnel and Findings. Nothing is written until
          you commit; scope and secrets are re-checked on the server.
        </div>
        {truncations.length > 0 && (
          <div style={{ background: 'color-mix(in srgb, var(--yellow) 12%, transparent)', border: '1px solid var(--yellow)',
            borderRadius: 4, padding: '6px 10px', fontSize: 'var(--text-sm)', ...MONO, color: 'var(--yellow)' }}>
            ⚠ {truncations.length} file{truncations.length === 1 ? '' : 's'} truncated or skipped — some data may be missing:
            <div style={{ color: 'var(--text-secondary)', marginTop: 3 }}>{truncations.join(' · ')}</div>
          </div>
        )}
        {result.warnings.length > 0 && (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--yellow)', ...MONO, display: 'flex', flexDirection: 'column', gap: 2 }}>
            {result.warnings.map((w, i) => <div key={i}>⚠ {w}</div>)}
          </div>
        )}
        {acceptedOOS.length > 0 && (
          <div style={{ background: 'color-mix(in srgb, var(--red) 12%, transparent)', border: '1px solid var(--red)',
            borderRadius: 4, padding: '6px 10px', fontSize: 'var(--text-sm)', ...MONO, color: 'var(--red)' }}>
            ⚠ {acceptedOOS.length} accepted asset{acceptedOOS.length === 1 ? ' is' : 's are'} OUT OF SCOPE.
            Committing will ADD {acceptedOOS.length === 1 ? 'it' : 'them'} to this engagement's scope:
            <div style={{ color: 'var(--text-secondary)', marginTop: 3 }}>{acceptedOOS.map(scopeAsset).join(', ')}</div>
          </div>
        )}
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button size="sm" onClick={() => setRows(rs => rs.map(r => ({ ...r, _sel: true })))}>SELECT ALL</Button>
          <Button size="sm" onClick={() => setRows(rs => rs.map(r => ({ ...r, _sel: false })))}>CLEAR ALL</Button>
          <span style={{ marginLeft: 'auto', display: 'inline-flex', gap: 6 }}>
            <Button variant="secondary" size="sm" onClick={onCancel} disabled={busy}>DISCARD</Button>
            <Button variant="primary" size="sm" onClick={commit} disabled={busy || selectedCount === 0}
              title={acceptedOOS.length > 0
                ? `Move ${selectedCount} candidates in, and add ${acceptedOOS.length} out-of-scope asset(s) to the engagement scope`
                : 'Move the selected candidates into the Active funnel and Findings'}>
              {busy ? 'MOVING…' : acceptedOOS.length > 0
                ? `⇢ MOVE ${selectedCount} (+${acceptedOOS.length} TO SCOPE)`
                : `⇢ MOVE ${selectedCount} TO ENGAGEMENT`}
            </Button>
          </span>
        </div>
      </div>

      {rows.length === 0 && (
        <div style={{ color: 'var(--text-muted)', fontSize: 'var(--text-base)', textAlign: 'center', padding: 16 }}>
          The AI found no recon data in the uploaded file(s).
        </div>
      )}

      {rows.map((r, i) => {
        const extraData = Object.entries(r.data || {}).filter(([k]) => !EDIT_DATA_FIELDS.includes(k as never));
        return (
          <div key={r._rid} style={{ ...CARD, opacity: r._sel ? 1 : 0.55 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input type="checkbox" checked={r._sel} aria-label={`Move ${r.name}`}
                onChange={e => patch(i, x => ({ ...x, _sel: e.target.checked }))} />
              <span style={{ width: 8, height: 8, borderRadius: '50%', background: SEV_COLOR[r.severity], flexShrink: 0 }} />
              <input value={r.name} onChange={e => patch(i, x => ({ ...x, name: e.target.value, id: e.target.value }))}
                aria-label="host / asset" style={{ ...INPUT, flex: 1, textDecoration: r._sel ? 'none' : 'line-through' }} />
              <Badge color="var(--text-muted)">{r.type}</Badge>
              {(r.ports?.length ?? 0) > 0 && <Badge color="var(--text-muted)">{r.ports!.length}p</Badge>}
              {(r.findings?.length ?? 0) > 0 && <Badge color="var(--yellow)">{r.findings!.length}f</Badge>}
              {!r._inScope && <Badge color="var(--red)" title={r._sel
                ? 'Outside the engagement scope — accepted: committing will ADD it to scope'
                : 'Outside the engagement scope — check to accept it and add it to scope on commit'}>
                {r._sel ? 'out of scope → will add' : 'out of scope'}</Badge>}
              <IconButton title={r._open ? 'Collapse' : 'Edit'} onClick={() => patch(i, x => ({ ...x, _open: !x._open }))}>
                {r._open ? '▾' : '✎'}
              </IconButton>
            </div>

            {r._open && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8, paddingTop: 8, borderTop: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <label style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>type
                    <select value={r.type} onChange={e => patch(i, x => ({ ...x, type: e.target.value }))} style={{ ...INPUT, marginLeft: 6 }}>
                      {TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                    </select>
                  </label>
                  <label style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>severity
                    <select value={r.severity} onChange={e => patch(i, x => ({ ...x, severity: e.target.value }))} style={{ ...INPUT, marginLeft: 6 }}>
                      {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </label>
                  <label style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', flex: 1, display: 'flex', alignItems: 'center', gap: 6 }}>tags
                    <input value={(r.tags || []).join(', ')} onChange={e => patch(i, x => ({ ...x, tags: e.target.value.split(',').map(s => s.trim()).filter(Boolean) }))}
                      style={{ ...INPUT, flex: 1 }} />
                  </label>
                </div>

                {r.type !== 'cloud-resource' && (
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: 6 }}>
                    {EDIT_DATA_FIELDS.map(f => (
                      <label key={f} style={{ ...MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', display: 'flex', flexDirection: 'column', gap: 2 }}>
                        {f}
                        <input value={asStr(r.data?.[f])} placeholder="—"
                          onChange={e => setData(i, f, e.target.value)} style={INPUT} />
                      </label>
                    ))}
                  </div>
                )}

                {/* Ports */}
                {r.type !== 'cloud-resource' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--purple)', letterSpacing: '0.06em' }}>PORTS</span>
                      <IconButton title="Add port" onClick={() => patch(i, x => ({ ...x, ports: [...(x.ports || []), { port: 0, proto: 'tcp', service: '', product: '', version: '' }] }))}>＋</IconButton>
                    </div>
                    {(r.ports || []).map((p, pi) => (
                      <div key={pi} style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                        <input value={p.port || ''} onChange={e => setPort(i, pi, 'port', e.target.value)} aria-label="port" style={{ ...INPUT, width: 60 }} />
                        <select value={p.proto} onChange={e => setPort(i, pi, 'proto', e.target.value)} style={{ ...INPUT, width: 66 }}>
                          <option value="tcp">tcp</option><option value="udp">udp</option>
                        </select>
                        <input value={p.service} placeholder="service" onChange={e => setPort(i, pi, 'service', e.target.value)} style={{ ...INPUT, flex: 1 }} />
                        <input value={p.product} placeholder="product" onChange={e => setPort(i, pi, 'product', e.target.value)} style={{ ...INPUT, flex: 1 }} />
                        <input value={p.version} placeholder="version" onChange={e => setPort(i, pi, 'version', e.target.value)} style={{ ...INPUT, width: 80 }} />
                        <IconButton title="Remove port" onClick={() => patch(i, x => ({ ...x, ports: (x.ports || []).filter((_, k) => k !== pi) }))}>✕</IconButton>
                      </div>
                    ))}
                  </div>
                )}

                {/* Findings */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--purple)', letterSpacing: '0.06em' }}>FINDINGS</span>
                    <IconButton title="Add finding" onClick={() => patch(i, x => ({ ...x, findings: [...(x.findings || []), { asset: x.name, title: '', severity: 'medium', category: 'finding', cvss: null, cve_ids: [], endpoint: '', description: '' }] }))}>＋</IconButton>
                  </div>
                  {(r.findings || []).map((f, fi) => (
                    <div key={fi} style={{ border: '1px solid var(--border)', borderRadius: 4, padding: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
                      <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                        <input value={f.title} placeholder="title" onChange={e => setFinding(i, fi, 'title', e.target.value)} style={{ ...INPUT, flex: 1 }} />
                        <select value={f.severity} onChange={e => setFinding(i, fi, 'severity', e.target.value)} style={{ ...INPUT, width: 90 }}>
                          {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
                        </select>
                        <IconButton title="Remove finding" onClick={() => patch(i, x => ({ ...x, findings: (x.findings || []).filter((_, k) => k !== fi) }))}>✕</IconButton>
                      </div>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        <input value={f.cvss ?? ''} placeholder="cvss" onChange={e => setFinding(i, fi, 'cvss', e.target.value)} style={{ ...INPUT, width: 70 }} />
                        <input value={(f.cve_ids || []).join(', ')} placeholder="CVE-…, CVE-…" onChange={e => setFinding(i, fi, 'cve_ids', e.target.value)} style={{ ...INPUT, flex: 1 }} />
                        <input value={f.category ?? ''} placeholder="category" onChange={e => setFinding(i, fi, 'category', e.target.value)} style={{ ...INPUT, width: 120 }} />
                      </div>
                      <input value={f.description ?? ''} placeholder="description" onChange={e => setFinding(i, fi, 'description', e.target.value)} style={INPUT} />
                    </div>
                  ))}
                </div>

                {/* Reasons (read-only context) + extra data fields */}
                {(r.reasons?.length ?? 0) > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                    <span style={{ ...MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>OBSERVATIONS</span>
                    {r.reasons.map((rr, k) => (
                      <div key={k} style={{ display: 'flex', gap: 6, fontSize: 'var(--text-sm)' }}>
                        <span style={{ color: SEV_COLOR[rr.severity], ...MONO, fontSize: 'var(--text-2xs)', minWidth: 54 }}>{rr.severity}</span>
                        <span style={{ color: 'var(--text-secondary)' }}>{rr.text}</span>
                      </div>
                    ))}
                  </div>
                )}
                {extraData.length > 0 && (
                  <details>
                    <summary style={{ ...MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', cursor: 'pointer' }}>more data</summary>
                    <div style={{ fontSize: 'var(--text-sm)', ...MONO, color: 'var(--text-secondary)', marginTop: 4 }}>
                      {extraData.map(([k, v]) => <div key={k}>{k}: {asStr(v)}</div>)}
                    </div>
                  </details>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
