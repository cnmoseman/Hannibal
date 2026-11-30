import { useState, useEffect } from 'react';
import type { Engagement } from '../types';
import {
  getFindingsSections, type ReportSection,
  downloadOsintReport, downloadOsintReportBundle, openOsintExecReport,
  fetchOsintHistory, openOsintRunReport, deleteOsintRun, type OsintRun,
  openSurusReport, fetchSurusStatus,
  fetchReconRuns, openReconReport,
} from '../api';
import { FindingsTriage } from './FindingsTriage';
import { ExecReportEditor } from './ExecReportEditor';
import SubtabIcon from './SubtabIcon';
import TabIcon from './TabIcons';
import { Button, Card, IconButton, Input, Select, Toggle } from './ui';
import { toast } from '../toast';
import { formatTs, useTimePrefVersion } from '../time';

interface Props {
  engagement: Engagement | null;
}

export function ReportPanel({ engagement }: Props) {
  // Report views as sub-tabs (matches the OSINT / Active tab pattern): the findings triage, and
  // the report deliverables — one job per view instead of one long scroll.
  const [reportSub, setReportSub] = useState<'findings' | 'reports'>('findings');
  // Findings Report (client deliverable) — the section picker drives this report; generating
  // it unlocks the AI Scribe. Sections default to all-on.
  const [sections, setSections] = useState<ReportSection[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [reportTitle, setReportTitle] = useState('');
  const [reportClass, setReportClass] = useState('CONFIDENTIAL');
  const [preparedFor, setPreparedFor] = useState('');
  const [generated, setGenerated] = useState(false);   // AI Scribe unlocks after Generate
  const [showReportEditor, setShowReportEditor] = useState(false);
  const [history, setHistory] = useState<OsintRun[]>([]);
  const [surusRun, setSurusRun] = useState(false);   // has a Surus pass run? gates its report
  const [reconRunCount, setReconRunCount] = useState(0);   // # recon runs; gates the Recon Report
  // Redact secrets before export (default ON, default-deny): masks breach passwords/hashes
  // and embedded API keys/tokens/private keys in the generated report + offline bundle.
  // Each deliverable card owns its own toggle — they used to share one state, so flipping
  // one silently flipped the other. The Technical toggle also governs the Surus deliverable
  // below it (a technical/offensive export with no toggle of its own).
  const [findingsRedact, setFindingsRedact] = useState(true);
  const [techRedact, setTechRedact] = useState(true);
  const [reconRedact, setReconRedact] = useState(true);   // Recon Report owns its redact toggle
  useTimePrefVersion();   // re-render when the user's time-format preference changes

  useEffect(() => {
    getFindingsSections()
      .then(s => { setSections(s); setSelected(new Set(s.map(x => x.id))); })
      .catch(() => {});
  }, []);

  // Report title + "prepared for" default to the engagement name; Scribe re-locks per engagement.
  useEffect(() => {
    setReportTitle(engagement?.name ?? '');
    setPreparedFor(engagement?.name ?? '');
    setGenerated(false);
  }, [engagement?.id]);

  // Per-scan report history (for the relocated OSINT deliverables).
  useEffect(() => {
    if (!engagement) { setHistory([]); return; }
    let live = true;
    fetchOsintHistory(engagement.id).then(h => { if (live) setHistory(h); }).catch(() => {});
    return () => { live = false; };
  }, [engagement?.id]);

  // Surus-report gating: only enable once a Surus pass has produced something to report on.
  useEffect(() => {
    if (!engagement) { setSurusRun(false); return; }
    let live = true;
    setSurusRun(false);
    fetchSurusStatus(engagement.id).then(s => { if (live) setSurusRun(s.has_run); }).catch(() => {});
    return () => { live = false; };
  }, [engagement?.id]);

  // Recon-report gating: the report 404s until a recon run exists, so disable the action until one has.
  useEffect(() => {
    if (!engagement) { setReconRunCount(0); return; }
    let live = true;
    setReconRunCount(0);
    fetchReconRuns(engagement.id)
      .then(r => { if (live) setReconRunCount(r.length); })
      // Surface a transient failure instead of swallowing it — otherwise the button stays disabled
      // with a misleading "run recon first" hint and the user has no idea the check simply failed.
      .catch(e => { if (live) toast.error(`Could not check recon runs: ${e instanceof Error ? e.message : String(e)}`); });
    return () => { live = false; };
  }, [engagement?.id]);

  async function removeRun(id: number) {
    if (!engagement) return;
    try { await deleteOsintRun(id, engagement.id); setHistory(prev => prev.filter(r => r.id !== id)); toast.success('Scan deleted'); }
    catch (e) { toast.error(`Delete failed: ${e instanceof Error ? e.message : String(e)}`); }
  }

  function toggleSection(id: string) {
    setSelected(prev => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });
  }

  const allOn = sections.length > 0 && selected.size === sections.length;

  function handleGenerateFindings() {
    if (!engagement || selected.size === 0) return;
    // All selected → full report (no filter); otherwise pass the chosen subset.
    const sel = allOn ? undefined : sections.filter(s => selected.has(s.id)).map(s => s.id);
    openOsintExecReport(engagement.id, { classification: reportClass, preparedFor, title: reportTitle, sections: sel, redact: findingsRedact });
    setGenerated(true);
  }

  if (!engagement) {
    return (
      <div className="empty-state" style={{ height:'100%' }}>
        Select an engagement to build its report.
      </div>
    );
  }

  // The Scribe edits the Findings Report, so it must honor that card's redact toggle — the
  // preview URL builder (execReportPreviewUrl) reads opts.redact. Built as a const (not an
  // inline literal) so the extra `redact` field passes through even though ExecReportEditor's
  // ReportOpts type doesn't declare it (that file is owned elsewhere; adding redact?: boolean
  // there would make this fully type-explicit).
  const scribeOpts = { classification: reportClass, preparedFor, title: reportTitle, redact: findingsRedact };

  return (
    <div style={{ display:'flex', flexDirection:'column', height:'100%', position:'relative', overflow:'hidden' }}>
      {/* Sub-tab bar — identical layout to the OSINT / Tools tabs: a flush tab-bar at the top of
          the panel, then a scrolling content area below. */}
      <div className="tab-bar" role="tablist" aria-label="Report views" style={{ flexShrink:0, position:'relative', zIndex:1, paddingTop:'var(--space-3)', alignItems:'center' }}>
        <button type="button" role="tab" id="report-tab-findings" aria-controls="report-panel-findings" aria-selected={reportSub === 'findings'} className={`tab ${reportSub === 'findings' ? 'active' : ''}`} onClick={() => setReportSub('findings')}><span className="tab-ico"><SubtabIcon name="findings" /></span>FINDINGS</button>
        <button type="button" role="tab" id="report-tab-reports" aria-controls="report-panel-reports" aria-selected={reportSub === 'reports'} className={`tab ${reportSub === 'reports' ? 'active' : ''}`} onClick={() => setReportSub('reports')}><span className="tab-ico"><SubtabIcon name="reports" /></span>REPORTS</button>
      </div>
      <div style={{ flex:1, overflowY:'auto', padding:'var(--space-4)', display:'flex', flexDirection:'column', gap:'var(--space-3)', minHeight:0, position:'relative', zIndex:1 }}>

      {reportSub === 'findings' && (
        <div id="report-panel-findings" role="tabpanel" aria-labelledby="report-tab-findings">
          <FindingsTriage engagement={engagement} />
        </div>
      )}

      {reportSub === 'reports' && (
      <div id="report-panel-reports" role="tabpanel" aria-labelledby="report-tab-reports" style={{ display:'contents' }}>
      {/* ── Findings Report — the client deliverable. Pick sections, generate, then edit with AI Scribe. ── */}
      <div>
        <div style={{ fontFamily:'var(--font-sans)', fontSize:'var(--text-md)', color:'var(--accent-text)', marginBottom:'var(--space-1)' }}>
          ▤ Findings Report
        </div>
        <div style={{ fontSize:'var(--text-sm)', color:'var(--text-secondary)', lineHeight:1.7 }}>
          The polished, client-facing report for <strong style={{ color:'var(--text-primary)' }}>{engagement.name}</strong>.
          Choose the sections to include (all selected = the full report), generate it, then refine it with the AI Scribe.
          Sections with no data are skipped automatically.
        </div>
      </div>

      <Card>
        <div style={{ display:'flex', alignItems:'center', marginBottom:12 }}>
          <span style={{ fontFamily:'var(--font-mono)', fontSize:'var(--text-sm)', color:'var(--text-muted)', textTransform:'uppercase', letterSpacing:'0.08em' }}>
            Sections <span style={{ color:'var(--text-secondary)' }}>· {selected.size}/{sections.length}</span>
          </span>
          <Button variant="secondary" size="sm" style={{ marginLeft:'auto' }}
            onClick={() => setSelected(allOn ? new Set() : new Set(sections.map(s => s.id)))}>
            {allOn ? 'Clear all' : 'Select all'}
          </Button>
        </div>
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:'8px 14px', marginBottom:16 }}>
          {sections.map(s => (
            <label key={s.id} style={{ display:'flex', alignItems:'center', gap:8, cursor:'pointer', fontSize:'var(--text-base)',
              color: selected.has(s.id) ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
              <input type="checkbox" checked={selected.has(s.id)} onChange={() => toggleSection(s.id)} style={{ width:'auto' }} />
              {s.label}
            </label>
          ))}
        </div>
        <Input label="Report title (defaults to the engagement name)"
          wrapClassName="form-group" wrapStyle={{ margin:'0 0 12px' }}
          value={reportTitle} onChange={e => setReportTitle(e.target.value)} placeholder={engagement.name} />
        <div style={{ display:'grid', gridTemplateColumns:'auto 1fr', gap:'8px 10px', alignItems:'center', marginBottom:14 }}>
          {/* label-left fields flattened into the shared grid (display:contents) so both controls
              stay column-aligned; the one-off mono sub-labels converge on the shared .eyebrow. */}
          <Select label="Classification" labelPosition="left" wrapStyle={{ display:'contents' }}
            value={reportClass} onChange={e => setReportClass(e.target.value)}
            title="Classification stamped on the title page + every page footer" style={{ fontSize:'var(--text-base)' }}>
            <option>PUBLIC</option><option>INTERNAL</option><option>CONFIDENTIAL</option>
            <option>HIGHLY CONFIDENTIAL</option>
          </Select>
          <Input label="Prepared for" labelPosition="left" wrapStyle={{ display:'contents' }}
            value={preparedFor} onChange={e => setPreparedFor(e.target.value)}
            placeholder="Client / recipient" style={{ fontSize:'var(--text-base)' }} />
        </div>
        <Toggle checked={findingsRedact} onChange={setFindingsRedact} label="Redact secrets" description="masks passwords, hashes & keys in the export" style={{ marginBottom:14 }} />
        <div style={{ display:'flex', gap:6, alignItems:'center', marginTop:12 }}>
          <Button variant="primary" style={{ flex:1 }} onClick={handleGenerateFindings} disabled={selected.size === 0}>
            ↓ Generate Findings Report
          </Button>
          <Button variant="secondary" style={{ flexShrink:0 }} disabled={!generated}
            title={generated ? 'Edit the Findings Report with the AI Scribe (non-destructive, reversible)'
                             : 'Generate the report first to unlock the AI Scribe'}
            onClick={() => setShowReportEditor(true)}>
            AI Scribe
          </Button>
        </div>
        <span style={{ display:'block', marginTop:8, fontSize:'var(--text-xs)', color:'var(--text-muted)', fontFamily:'var(--font-mono)' }}>
          {generated ? 'opens in a new tab · Save as PDF · AI Scribe is now available'
                     : 'opens in a new tab · Save as PDF · Scribe unlocks after you generate'}
        </span>
      </Card>

      {/* ── Technical Report — the full internal deliverable + offline bundle. ── */}
      <div>
        <div style={{ fontFamily:'var(--font-sans)', fontSize:'var(--text-md)', color:'var(--accent-text)', marginBottom:'var(--space-1)' }}>
          ≡ Technical Report
        </div>
        <div style={{ fontSize:'var(--text-sm)', color:'var(--text-secondary)', lineHeight:1.7 }}>
          The complete internal report: every section with full detail. Download it, or grab a
          self-contained offline bundle you can hand to anyone.
        </div>
      </div>

      <Card>
        <Toggle checked={techRedact} onChange={setTechRedact} label="Redact secrets" description="masks passwords, hashes & keys in the export" style={{ marginBottom:'var(--space-1-5)' }} />
        <Button variant="primary" style={{ width:'100%', fontSize:'var(--text-base)' }} onClick={() => downloadOsintReport(engagement.id, undefined, techRedact)}>↓ Download Technical Report</Button>
        <Button variant="secondary" style={{ width:'100%', fontSize:'var(--text-base)', marginTop:'var(--space-1-5)' }}
          title="Download a self-contained .zip (HTML + screenshots): opens and works offline, hand it to anyone"
          onClick={() => downloadOsintReportBundle(engagement.id, techRedact)}>↓ Download Offline Bundle (.zip)</Button>
      </Card>

      {/* ── Surus Report — standalone deliverable for a Surus web-application scan's findings. ── */}
      <div>
        <div style={{ fontFamily:'var(--font-sans)', fontSize:'var(--text-md)', color:'var(--accent-text)', marginBottom:'var(--space-1)', display:'flex', alignItems:'center', gap:6 }}>
          <TabIcon name="mars" size={15} />Surus Report
        </div>
        <div style={{ fontSize:'var(--text-sm)', color:'var(--text-secondary)', lineHeight:1.7 }}>
          For engagements that hold findings from a <strong style={{ color:'var(--text-primary)' }}>Surus</strong> web-application scan:
          web vulnerabilities (Nuclei), correlated CVEs, and exposed paths. Those findings also appear as their
          own section in the Findings and Technical reports above. An autonomous recon run reports through the Recon Report below.
        </div>
      </div>

      <Card>
        <Button variant="primary" style={{ width:'100%', fontSize:'var(--text-base)' }}
          disabled={!surusRun}
          title={surusRun ? "Open a standalone report of just this engagement's Surus web-application scan findings"
                          : 'Only for engagements with findings from a Surus web-application scan. For a recon run, use the Recon Report'}
          onClick={() => openSurusReport(engagement.id, techRedact)}>↓ Generate Surus Report</Button>
        <span style={{ display:'block', marginTop:8, fontSize:'var(--text-xs)', color:'var(--text-muted)', fontFamily:'var(--font-mono)' }}>
          {surusRun ? 'opens in a new tab · Save as PDF'
                    : 'no Surus web-application scan findings here · for a recon run, use the Recon Report'}
        </span>
      </Card>

      {/* ── Recon Report — standalone deliverable for the autonomous recon engine. ── */}
      <div>
        <div style={{ fontFamily:'var(--font-sans)', fontSize:'var(--text-md)', color:'var(--accent-text)', marginBottom:'var(--space-1)' }}>
          ◎ Recon Report
        </div>
        <div style={{ fontSize:'var(--text-sm)', color:'var(--text-secondary)', lineHeight:1.7 }}>
          The recon engine's deliverable for <strong style={{ color:'var(--text-primary)' }}>{engagement.name}</strong>:
          the active-recon funnel summary, the owner-attribution candidates surfaced for scope review
          (review-only — never auto-scoped), and the engagement's passive OSINT.
        </div>
      </div>

      <Card>
        <Toggle checked={reconRedact} onChange={setReconRedact} label="Redact secrets" description="masks passwords, hashes & keys in the export" style={{ marginBottom:'var(--space-1-5)' }} />
        <Button variant="primary" style={{ width:'100%', fontSize:'var(--text-base)' }}
          disabled={reconRunCount === 0}
          title={reconRunCount > 0 ? "Open this engagement's Recon Report"
                                   : 'Run the recon engine first: no recon run has been started for this engagement yet'}
          onClick={() => openReconReport(engagement.id, reconRedact)}>↓ Generate Recon Report</Button>
        <span style={{ display:'block', marginTop:8, fontSize:'var(--text-xs)', color:'var(--text-muted)', fontFamily:'var(--font-mono)' }}>
          {reconRunCount > 0 ? 'opens in a new tab · Save as PDF'
                             : 'Run the recon engine first: this report unlocks once a recon run has started'}
        </span>
      </Card>

      {/* Per-scan report history — open or delete each scan's report. */}
      <Card>
        <div style={{ fontFamily:'var(--font-mono)', fontSize:'var(--text-sm)', color:'var(--text-muted)', textTransform:'uppercase', letterSpacing:'0.08em', marginBottom:12 }}>Scan History</div>
        {history.length === 0
          ? <div className="empty-state">No scans yet. Run an OSINT scan to build history.</div>
          : (
            <div data-nogreek style={{ display:'flex', flexDirection:'column', gap:6 }}>
              {history.map(r => (
                <div key={r.id} style={{ display:'flex', alignItems:'center', gap:8, background:'var(--bg-black)', border:'1px solid var(--border)', borderRadius:4, padding:'6px 9px' }}>
                  <div style={{ flex:1, minWidth:0 }}>
                    <div style={{ fontSize:'var(--text-base)', fontFamily:'var(--font-mono)', color:'var(--text-primary)', overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{r.target}</div>
                    <div style={{ fontSize:'var(--text-2xs)', fontFamily:'var(--font-mono)', color:'var(--text-muted)', marginTop:2 }}>
                      <span style={{ textTransform:'uppercase' }}>{r.mode}</span> · {r.status} · {formatTs(r.started_at)}
                    </div>
                  </div>
                  <Button variant="secondary" size="sm" style={{ fontSize:'var(--text-xs)', flexShrink:0 }} onClick={() => openOsintRunReport(r.id, engagement.id)}>Open</Button>
                  <IconButton title="Delete this scan + report" onClick={() => removeRun(r.id)} color="var(--red)">✕</IconButton>
                </div>
              ))}
            </div>
          )}
      </Card>
      </div>)}{/* /reports view */}
      </div>{/* /scroll content */}

      {showReportEditor && (
        <ExecReportEditor
          engagementId={engagement.id}
          engagementName={engagement.name}
          reportOpts={scribeOpts}
          sections={allOn ? undefined : sections.filter(s => selected.has(s.id)).map(s => s.id)}
          onClose={() => setShowReportEditor(false)}
        />
      )}
    </div>
  );
}
