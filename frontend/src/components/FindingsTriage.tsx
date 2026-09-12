import { useState, useEffect, useCallback } from 'react';
import type { Engagement } from '../types';
import {
  collectFindings, listFindings, promoteFindings, flagFinding, setExploitable, addManualFinding,
  exportFindings, pushToDefectDojo, getDefectDojoSettings,
  type Finding, type FindingsRollup, type DefectDojoSettings,
} from '../api';
import { toast } from '../toast';
import { Button, StatTile } from './ui';

// Findings triage — the operator surface for the findings-bridge. Collect (derive + reconcile
// findings from the active funnel + OSINT), then explicitly PROMOTE which ones enter the
// Findings + Technical reports. Only promoted findings render in those reports.
const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)',
  low: 'var(--text-muted)', info: 'var(--text-muted)',
};
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
// Findings collapse into exactly 4 severity buckets (matching the posture rollup). Info-level
// findings fold into Low so there are never more than four collapsible groups.
const SEV_BUCKETS = ['critical', 'high', 'medium', 'low'] as const;
const bucketOf = (sev?: string): string => {
  const s = (sev || 'info').toLowerCase();
  return s === 'critical' || s === 'high' || s === 'medium' ? s : 'low';
};
const MONO = 'var(--font-mono)';

export function FindingsTriage({ engagement }: { engagement: Engagement | null }) {
  const engId = engagement?.id ?? '';
  const [findings, setFindings] = useState<Finding[]>([]);
  const [rollup, setRollup] = useState<FindingsRollup | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ text: string; error?: boolean }>({ text: '' });
  const [adding, setAdding] = useState(false);
  const [mf, setMf] = useState({ title: '', severity: 'medium', asset: '', description: '' });
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set());
  const toggleExpand = (id: number) =>
    setExpanded(prev => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  // Which severity groups are expanded. Default: all collapsed (click a header to expand).
  const [openSev, setOpenSev] = useState<Set<string>>(() => new Set());
  const toggleSev = (sev: string) =>
    setOpenSev(prev => { const n = new Set(prev); if (n.has(sev)) n.delete(sev); else n.add(sev); return n; });
  // Machine exports + DefectDojo push. The Push button only shows when the integration is enabled.
  const [dd, setDd] = useState<DefectDojoSettings | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  useEffect(() => { getDefectDojoSettings().then(setDd).catch(() => setDd(null)); }, []);

  const load = useCallback(async () => {
    if (!engId) { setFindings([]); setRollup(null); return; }
    try { const r = await listFindings(engId); setFindings(r.findings); setRollup(r.rollup); }
    catch { /* leave prior state */ }
  }, [engId]);
  useEffect(() => { load(); }, [load]);

  async function collect() {
    if (!engId || busy) return;
    // Don't clear the notice here — clearing it collapses the line above the findings list,
    // making the section jump up during the request and back down when the result lands. Let
    // the new result replace the old text in place instead.
    setBusy(true);
    try {
      const d = await collectFindings(engId);
      setNotice({ text: `Collected: ${d.new} new · ${d.updated} updated · ${d.reactivated} reopened · ${d.total} active` });
      await load();
    } catch (e) { setNotice({ text: `Collect failed: ${e instanceof Error ? e.message : String(e)}`, error: true }); }
    finally { setBusy(false); }
  }

  async function togglePromote(f: Finding) {
    const next = !f.promoted;
    setFindings(fs => fs.map(x => x.id === f.id ? { ...x, promoted: next } : x));
    try { await promoteFindings(engId, [f.id], next); }
    catch { setFindings(fs => fs.map(x => x.id === f.id ? { ...x, promoted: !next } : x)); }
  }

  async function promoteAll(promoted: boolean) {
    const ids = findings.map(f => f.id);
    if (!ids.length) return;
    setFindings(fs => fs.map(x => ({ ...x, promoted })));
    try { await promoteFindings(engId, ids, promoted); } catch { await load(); }
  }

  // Exploitability is tri-state: click a button to set it, click the active one again to clear
  // (back to unassessed). Optimistic with rollback on failure.
  async function setExploit(f: Finding, value: boolean) {
    const next = f.exploitable === value ? null : value;
    setFindings(fs => fs.map(x => x.id === f.id ? { ...x, exploitable: next } : x));
    try { await setExploitable(engId, f.id, next); }
    catch { setFindings(fs => fs.map(x => x.id === f.id ? { ...x, exploitable: f.exploitable } : x)); }
  }

  async function flag(f: Finding, name: string) {
    // Optimistically hide it, but offer an undo instead of a silent, irreversible drop.
    setFindings(fs => fs.filter(x => x.id !== f.id));
    try { await flagFinding(engId, f.id, name, true); }
    catch { await load(); return; }
    const label = name === 'false_positive' ? 'false positive' : 'risk accepted';
    toast.error(`Marked ${label}: ${f.title}`, {
      ttl: 6000,
      action: {
        label: 'Undo',
        onClick: async () => {
          try { await flagFinding(engId, f.id, name, false); } catch { /* ignore */ }
          await load();
          toast.success('Finding restored', { ttl: 2000 });
        },
      },
    });
  }

  async function saveManual() {
    if (!mf.title.trim()) return;
    setBusy(true);
    try {
      await addManualFinding(engId, { ...mf, promoted: true });
      setMf({ title: '', severity: 'medium', asset: '', description: '' });
      setAdding(false);
      await load();
    } catch (e) { setNotice({ text: `Add failed: ${e instanceof Error ? e.message : String(e)}`, error: true }); }
    finally { setBusy(false); }
  }

  async function doExport(fmt: 'sarif' | 'json' | 'csv') {
    setExportOpen(false);
    try {
      const blob = await exportFindings(engId, fmt);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `hannibal_findings_${engId}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast.error(`Export failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  async function pushDefectDojo() {
    if (busy) return;
    setBusy(true);
    try {
      const r = await pushToDefectDojo(engId, { promotedOnly: true });
      toast.success(`Pushed ${r.pushed} finding${r.pushed === 1 ? '' : 's'} to DefectDojo`);
    } catch (e) {
      toast.error(`DefectDojo push failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally { setBusy(false); }
  }

  if (!engId) return <div className="empty-state">Select an engagement to triage findings.</div>;

  const promotedCount = findings.filter(f => f.promoted).length;
  const grouped = SEV_BUCKETS
    .map(sev => [sev, findings.filter(f => bucketOf(f.severity) === sev)] as const)
    .filter(([, list]) => list.length);

  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', padding: 'var(--space-4)', marginBottom: 'var(--space-4)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap', marginBottom: 'var(--space-2-5)' }}>
        <div style={{ fontFamily: MONO, fontSize: 'var(--text-md)', fontWeight: 600, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
          FINDINGS <span style={{ color: 'var(--text-muted)', fontWeight: 400 }}>· Promote to reports</span>
        </div>
        <Button variant="primary" size="sm" disabled={busy} onClick={collect} style={{ minWidth: 140, marginLeft: 'auto' }}>
          {busy ? 'Collecting…' : '⟳ Collect findings'}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => setAdding(a => !a)}>
          {adding ? 'Cancel' : '+ Add finding'}
        </Button>
        {findings.length > 0 && (
          <>
            <Button variant="secondary" size="sm" onClick={() => promoteAll(true)}>Promote all</Button>
            <Button variant="secondary" size="sm" onClick={() => promoteAll(false)}>Clear</Button>
            <div style={{ position: 'relative' }}>
              <Button variant="secondary" size="sm" aria-haspopup="menu" aria-expanded={exportOpen}
                aria-controls="findings-export-menu"
                onClick={() => setExportOpen(o => !o)}>Export ▾</Button>
              {exportOpen && (
                <div id="findings-export-menu" role="menu" style={{ position: 'absolute', top: '100%', left: 0, marginTop: 4,
                  zIndex: 20, background: 'var(--bg-surface)', border: '1px solid var(--border)',
                  borderRadius: 'var(--radius-xs)', boxShadow: '0 4px 14px rgba(0,0,0,0.28)',
                  display: 'grid', minWidth: 130 }}>
                  {(['sarif', 'json', 'csv'] as const).map(fmt => (
                    <button key={fmt} role="menuitem" onClick={() => doExport(fmt)}
                      title={fmt === 'sarif' ? 'SARIF: findings for GitHub code scanning / DefectDojo'
                        : fmt === 'json' ? 'JSON: generic machine-readable format'
                        : 'CSV: opens in Excel / Google Sheets'}
                      onMouseEnter={e => { e.currentTarget.style.background = 'color-mix(in srgb, var(--text-primary) 8%, transparent)'; }}
                      onMouseLeave={e => { e.currentTarget.style.background = 'none'; }}
                      style={{ textAlign: 'left', background: 'none', border: 'none', cursor: 'pointer',
                        padding: '7px 12px', fontFamily: MONO, fontSize: 'var(--text-sm)',
                        color: 'var(--text-primary)' }}>
                      {fmt.toUpperCase()}
                    </button>
                  ))}
                </div>
              )}
            </div>
            {dd?.enabled && (
              <Button variant="secondary" size="sm" disabled={busy} onClick={pushDefectDojo}
                title="Push promoted findings to DefectDojo">
                ⇪ Push to DefectDojo
              </Button>
            )}
            <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontVariantNumeric: 'tabular-nums' }}>
              {promotedCount}/{findings.length} promoted
            </span>
          </>
        )}
      </div>

      {adding && (
        <div style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 12, marginBottom: 12,
          display: 'grid', gap: 8, background: 'var(--bg-surface)' }}>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <input autoFocus placeholder="Finding title" value={mf.title}
              onChange={e => setMf({ ...mf, title: e.target.value })}
              style={{ flex: '2 1 220px', padding: '6px 8px', fontSize: 'var(--text-base)' }} />
            <select value={mf.severity} onChange={e => setMf({ ...mf, severity: e.target.value })}
              style={{ flex: '0 0 auto', padding: '6px 8px', fontSize: 'var(--text-base)', fontFamily: MONO }}>
              {SEV_ORDER.map(s => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
            </select>
            <input placeholder="Asset (host / URL)" value={mf.asset}
              onChange={e => setMf({ ...mf, asset: e.target.value })}
              style={{ flex: '1 1 160px', padding: '6px 8px', fontSize: 'var(--text-base)', fontFamily: MONO }} />
          </div>
          <textarea placeholder="Description (optional)" value={mf.description}
            onChange={e => setMf({ ...mf, description: e.target.value })}
            style={{ padding: '6px 8px', fontSize: 'var(--text-base)', minHeight: 56, resize: 'vertical' }} />
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button variant="primary" size="sm" disabled={busy || !mf.title.trim()} onClick={saveManual}>
              Add finding (promoted)
            </Button>
          </div>
        </div>
      )}

      {rollup && findings.length > 0 && (
        <div style={{ display: 'flex', gap: 'var(--space-2)', marginBottom: 'var(--space-2-5)', flexWrap: 'wrap' }}>
          {(['critical', 'high', 'medium', 'low'] as const).map(b => (
            <StatTile key={b} value={rollup.counts[b] ?? 0} label={b} color={SEV_COLOR[b]} />
          ))}
          <StatTile value={(rollup.worst ?? '—').toUpperCase()} label="posture"
            color={SEV_COLOR[rollup.worst ?? 'info']} valueSize="var(--text-md)" />
        </div>
      )}

      {notice.text && <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: notice.error ? 'var(--red)' : 'var(--text-muted)', marginBottom: 'var(--space-2)' }}>{notice.text}</div>}

      {findings.length === 0 ? (
        <div className="empty-state" style={{ fontSize: 'var(--text-base)' }}>
          No findings yet. Run the Active funnel (or OSINT), then <b>Collect findings</b> to derive them.
        </div>
      ) : (
        <div data-nogreek style={{ display: 'grid', gap: 'var(--space-2-5)' }}>
          {grouped.map(([sev, list]) => {
            const open = openSev.has(sev);
            const promotedInSev = list.filter(f => f.promoted).length;
            return (
            <div key={sev}>
              <button onClick={() => toggleSev(sev)} aria-expanded={open} title={open ? 'Collapse' : 'Expand'}
                style={{ display: 'flex', alignItems: 'center', gap: 6, width: '100%', background: 'none',
                  // Hard, square-ended severity rule: borderRadius 0 overrides the global button radius
                  // (which was curving the underline's ends up); 2px in the severity hue reads crisp.
                  border: 'none', borderRadius: 0,
                  borderBottom: `2px solid color-mix(in srgb, ${SEV_COLOR[sev]} 55%, transparent)`,
                  padding: '3px 0', cursor: 'pointer',
                  fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase', letterSpacing: '0.06em',
                  color: SEV_COLOR[sev], margin: '2px 0 4px' }}>
                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.4}
                  strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
                  style={{ transform: open ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s var(--ease)', flexShrink: 0 }}>
                  <path d="M9 6l6 6-6 6" />
                </svg>
                <span>{sev} · {list.length}</span>
                <span style={{ marginLeft: 'auto', color: 'var(--text-muted)', fontSize: 'var(--text-xs)', fontVariantNumeric: 'tabular-nums' }}>
                  {promotedInSev}/{list.length} promoted
                </span>
              </button>
              {open && list.map(f => {
                const isEx = expanded.has(f.id);
                return (
                  <div key={f.id} style={{ display: 'flex', flexDirection: 'column',
                    padding: 'var(--space-1) var(--space-1-5)', border: '1px solid var(--border)',
                    background: `color-mix(in srgb, ${SEV_COLOR[sev]} 6%, var(--bg-surface))`,
                    borderRadius: 'var(--radius-xs)', marginBottom: 'var(--space-1)', opacity: f.promoted ? 1 : 0.7 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <input type="checkbox" checked={!!f.promoted} onChange={() => togglePromote(f)}
                        title="Promote this finding to the reports" style={{ cursor: 'pointer', flexShrink: 0 }} />
                      <button onClick={() => toggleExpand(f.id)} aria-expanded={isEx} className="btn-glyph"
                        title={isEx ? 'Collapse' : 'Expand'}
                        style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer', color: 'var(--text-muted)', flexShrink: 0 }}>
                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.4}
                          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
                          style={{ transform: isEx ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s var(--ease)' }}>
                          <path d="M9 6l6 6-6 6" />
                        </svg>
                      </button>
                      <div style={{ flex: 1, minWidth: 0, fontSize: 'var(--text-base)', cursor: 'pointer' }} onClick={() => toggleExpand(f.id)}>
                        <b>{f.title}</b>
                        {f.asset && <span style={{ color: 'var(--text-muted)', marginLeft: 6, fontFamily: MONO, fontSize: 'var(--text-sm)' }}>{f.asset}</span>}
                        {f.cvss != null && <span style={{ color: 'var(--text-muted)', marginLeft: 6, fontFamily: MONO, fontSize: 'var(--text-xs)' }}>CVSS {f.cvss}</span>}
                      </div>
                      <div style={{ display: 'flex', flexShrink: 0, border: '1px solid var(--border)',
                        borderRadius: 'var(--radius-xs)', overflow: 'hidden' }} title="Mark exploitability">
                        <button onClick={() => setExploit(f, true)} title="Mark exploitable"
                          style={{ fontSize: 'var(--text-xs)', padding: '1px 7px', cursor: 'pointer', border: 'none',
                            background: f.exploitable === true ? 'color-mix(in srgb, var(--red) 18%, transparent)' : 'transparent',
                            color: f.exploitable === true ? 'var(--red)' : 'var(--text-muted)',
                            fontWeight: f.exploitable === true ? 600 : 400 }}>Exploitable</button>
                        <button onClick={() => setExploit(f, false)} title="Mark NOT exploitable"
                          style={{ fontSize: 'var(--text-xs)', padding: '1px 7px', cursor: 'pointer',
                            border: 'none', borderLeft: '1px solid var(--border)',
                            background: f.exploitable === false ? 'color-mix(in srgb, var(--text-primary) 7%, transparent)' : 'transparent',
                            color: f.exploitable === false ? 'var(--text-secondary)' : 'var(--text-muted)',
                            fontWeight: f.exploitable === false ? 600 : 400 }}>Not</button>
                      </div>
                      <Button size="sm" title="Mark false positive (hides it)" onClick={() => flag(f, 'false_positive')}
                        style={{ fontSize: 'var(--text-xs)', padding: '1px 6px', flexShrink: 0 }}>✕ FP</Button>
                      <Button size="sm" title="Accept the risk (hides it)" onClick={() => flag(f, 'risk_accepted')}
                        style={{ fontSize: 'var(--text-xs)', padding: '1px 6px', flexShrink: 0 }}>◇ Risk</Button>
                    </div>
                    {isEx && (
                      <div style={{ paddingLeft: 27, marginTop: 4, display: 'grid', gap: 2 }}>
                        {f.description && <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{f.description}</div>}
                        {f.remediation && (
                          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                            <b style={{ fontWeight: 600 }}>Remediation:</b> {f.remediation}
                          </div>
                        )}
                        <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{f.source}</div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
