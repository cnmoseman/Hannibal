import { Fragment, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type MouseEvent as ReactMouseEvent, type ReactNode } from 'react';
import type { Engagement, AuditEntry } from '../types';
import {
  addTargetsToEngagement, advanceFunnelStage, buildCveDb, bulkSelectFunnel, classifyFunnelTypes, correlateFunnelVersionCves, cveDbStatus, enrichFunnelCveSeverity, enrichFunnelShodan, funnelCsvUrl, funnelXlsxUrl, funnelHtmlUrl, funnelNodeAction, getFunnel,
  getFunnelCommands, getFunnelEgress, getFunnelEstimate, enrichFunnelNode, addManualFinding, screenshotUrl, seedFunnel, setFunnelConfig, setFunnelNodeFields,
  setFunnelNodeType, getHostScanCommands, regenerateHostScanCommands, runCommandStream,
  recordScanResult, getScanResult, nmapScanHost, screenshotHits, fetchAuditLog,
  type AddTargetsResult, type CveDbStatus, type FunnelCommands, type FunnelEstimate, type FunnelNode, type FunnelState, type FuzzShot, type HostScanCommand, type NodeFields, type ShodanData,
} from '../api';
import { SudoModal } from './SudoModal';
import { Button, Chevron, Input, Modal, Toggle, isActivationKey } from './ui';
import { severityColor } from '../severity';
import { toast, updateToast } from '../toast';
import { nodeMatchesFilter } from '../funnelFilter';

// Curated site types the operator can hand-assign (mirrors SITE_TYPES in
// active_funnel/scoring.py — the four score-nudging ones plus the neutral rest).
// "Other…" reveals a free-text box for anything off-list.
const SITE_TYPES = [
  'Login Portal', 'Admin Panel', 'API / Service', 'Dashboard (Kibana/Grafana)',
  'Marketing / Info', 'File / Storage', 'Dev / Staging', 'Parked / Empty',
] as const;

interface Props { engagement: Engagement | null }

const STAGE_LABEL: Record<string, string> = {
  seed: 'Seed', resolve: 'Resolve', liveness: 'Liveness', visual: 'Visual',
  fingerprint: 'Fingerprint', select: 'Select', deep: 'Deep', ports: 'Ports',
};
// What each step actually runs, shown on hover (command + effect on the funnel).
const STAGE_RUN: Record<string, string> = {
  seed: 'SEED: no target contact\n'
    + 'Pulls hosts + resolved IPs from the passive scan into the funnel.\n'
    + '→ de-dupes; out-of-scope hosts skipped. Nothing eliminated.',
  resolve: 'RESOLVE: DNS lookup per host (system resolver)\n'
    + 'getaddrinfo(<host>)   ·   IP nodes pass through\n'
    + '→ resolves: advance (IP recorded)\n'
    + '→ no record: eliminated (no DNS resolution)',
  liveness: 'LIVENESS: one batched httpx probe over a WIDE web-port set\n'
    + 'status / title / server per host across http:80,https:443,…:8080,:8443,… (narrows to 80/443 when stealthy)\n'
    + '→ any port responds: alive; every responder kept as a port sub-row\n'
    + '→ no response: eliminated. Falls back to a per-host GET if httpx is absent. 403/429 → back off.',
  visual: 'VISUAL: screenshot + tech (enrich only)\n'
    + 'gowitness scan file -f <alive web hosts>\n'
    + '→ keeps screenshot + browser-detected tech; never eliminates.',
  fingerprint: 'FINGERPRINT: EASM score (enrich only)\n'
    + 'scores from the batched-probe data (login / WAF / TLS / headers) with no new contact\n'
    + '→ never eliminates; attaches the priority score.',
  select: 'SELECT: judgment gate, the funnel\'s last step (no target contact)\n'
    + 'hand-pick the hosts worth a closer look\n'
    + '→ then scan them per-host from the Scan panel.',
  deep: 'DEEP (loud): nuclei + common paths\n'
    + 'nuclei -u https://<host> -u http://<host> -tags … -rate-limit 60\n'
    + '  + ~28 sensitive paths (/.git/HEAD, /.env, /api, /swagger.json…)\n'
    + '→ produces findings; never eliminates.',
  ports: 'PORTS (loud, privileged): two-phase nmap, per host\n'
    + '① SYN/UDP discovery → ② -sV -O + NSE "default or (safe and vuln)" on the open ports\n'
    + '→ TCP/UDP switch; runs under sudo; enrich only (ports, services, OS, script output).',
};
// Stages 'Next step' walks through, in order. Deep/Ports are loud (confirm first).
const ADVANCEABLE = ['resolve', 'liveness', 'visual', 'fingerprint', 'select', 'ports', 'deep'];
const LOUD = ['deep', 'ports'];
// Quiet probe steps the "Run step on N selected" toolbar can re-run per host (Select is the
// judgment gate — governed by the Pick checkbox — so it's excluded from the per-host menu).
const STEP_STAGES = ['resolve', 'liveness', 'visual', 'fingerprint'] as const;
const PROFILES = ['paranoid', 'sneaky', 'polite', 'normal', 'aggressive'];

const MONO = 'var(--font-mono)';

// Alive-table windowing: rows mounted per reveal step. Rows are memoized (NodeRow), but a
// thousand-host funnel still costs a thousand mounted <tr>s; render a page at a time and grow
// as the sentinel scrolls into view. Select-all / counts still operate over the FULL filtered
// list — only the DOM render is capped.
const RENDER_PAGE = 200;

// A sentinel table row that fires onReveal when it nears the bottom of the scroll box, so the
// alive host table grows a page at a time instead of mounting every row up front.
function RevealRow({ rootRef, onReveal, remaining, colSpan }: {
  rootRef: { current: HTMLDivElement | null }; onReveal: () => void; remaining: number; colSpan: number;
}) {
  const ref = useRef<HTMLTableCellElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(
      entries => { if (entries.some(e => e.isIntersecting)) onReveal(); },
      { root: rootRef.current ?? null, rootMargin: '400px' },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [onReveal, rootRef]);
  return (
    <tr>
      <td ref={ref} colSpan={colSpan} style={{ padding: '10px 8px', textAlign: 'center',
        color: 'var(--text-muted)', fontFamily: MONO, fontSize: 'var(--text-xs)' }}>
        Loading {remaining.toLocaleString()} more…
      </td>
    </tr>
  );
}

// A thin vertical rule that separates the toolbar's weight groups (primary · populate · enrich).
function TbDiv() {
  return <span aria-hidden="true" style={{ width: 1, height: 20, background: 'var(--border)', margin: '0 2px', flex: '0 0 auto' }} />;
}

// Outcome of one awaited Enrich action: completed, failed (chain continues, counted), or
// cancelled by Halt/engagement-switch (chain stops, no misleading summary).
type SseResult = 'ok' | 'error' | 'aborted';

// The passive side-actions folded into the split "Enrich" checklist. `enrich` actions add data;
// `grade` scores what's been surfaced. Order here is display order; execution order is ENRICH_ORDER.
const ENRICH_ACTIONS: { key: string; name: string; desc: string; group: 'enrich' | 'grade' }[] = [
  { key: 'shodan',   name: 'Shodan',        desc: 'Passive ports & CVEs by IP, never touches the target', group: 'enrich' },
  { key: 'vcve',     name: 'Version CVEs',  desc: "Correlate each host's observed versions to known CVEs",  group: 'enrich' },
  { key: 'takeover', name: 'Takeover sweep',desc: 'Test alive hosts for dangling CNAMEs & claimable services', group: 'enrich' },
  { key: 'aitypes',  name: 'AI site types', desc: 'Classify what each host is, using the LLM',              group: 'enrich' },
  { key: 'sev',      name: 'CVE severity',  desc: 'Score the CVEs found: CVSS · KEV · EPSS',                group: 'grade'  },
];

// Small line-art glyphs for the Enrich menu (drawn, not font, so they render identically everywhere).
function EnrichIcon({ name }: { name: string }) {
  const p = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.7, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const };
  switch (name) {
    case 'shodan':   return <svg viewBox="0 0 24 24" {...p}><circle cx="12" cy="12" r="8" /><circle cx="12" cy="12" r="2.8" /><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3" /></svg>;
    case 'vcve':     return <svg viewBox="0 0 24 24" {...p}><path d="M4 4.5h7.2L20 13.3l-6.7 6.7L4 11z" /><circle cx="7.7" cy="8.2" r="1.3" fill="currentColor" stroke="none" /></svg>;
    case 'takeover': return <svg viewBox="0 0 24 24" {...p}><path d="M18.84 12.25l1.72-1.71a5 5 0 0 0-7.07-7.07l-1.72 1.71" /><path d="M5.17 11.75l-1.72 1.71a5 5 0 0 0 7.07 7.07l1.72-1.71" /><path d="M8 2v2M2 8h2M16 22v-2M22 16h-2" /></svg>;
    case 'aitypes':  return <svg viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M12 2.6 13.8 10.2 21.4 12 13.8 13.8 12 21.4 10.2 13.8 2.6 12 10.2 10.2z" /></svg>;
    case 'sev':      return <svg viewBox="0 0 24 24" {...p}><path d="M12 3 21.5 19.5H2.5z" /><path d="M12 9v4.4" /><circle cx="12" cy="16.6" r=".6" fill="currentColor" stroke="none" /></svg>;
    case 'cvedb':    return <svg viewBox="0 0 24 24" {...p}><ellipse cx="12" cy="5.6" rx="7.5" ry="2.8" /><path d="M4.5 5.6v12.8c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8V5.6" /><path d="M4.5 12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8" /></svg>;
    default:         return null;
  }
}

// HTTP status → colour band (2xx green, 3xx yellow, 4xx/5xx red, none muted). Shared by the
// primary Status cell and the per-port sub-rows.
function statusColor(status?: number | null): string {
  if (status == null) return 'var(--text-muted)';
  return status < 300 ? 'var(--green)' : status < 400 ? 'var(--yellow)' : 'var(--red)';
}

// Sortable table columns. Numeric columns default to descending (biggest first).
type SortKey = 'host' | 'stage' | 'status' | 'owner' | 'title' | 'priority' | 'findings' | 'pick';
const NUMERIC_SORT: SortKey[] = ['status', 'priority', 'findings', 'pick'];

// Owner sort clusters by hosting bucket (on-prem first) then org name, so the operator can
// group directly-owned hosts together for triage.
const HOSTING_RANK: Record<string, number> = { 'on-prem': 0, cloud: 1, unknown: 2 };

function cmpNodes(a: FunnelNode, b: FunnelNode, key: SortKey, stages: string[]): number {
  switch (key) {
    case 'host': return a.value.localeCompare(b.value);
    case 'stage': return stages.indexOf(a.stage) - stages.indexOf(b.stage);
    case 'status': return (a.http_status ?? -1) - (b.http_status ?? -1);
    case 'owner': {
      const d = (HOSTING_RANK[a.hosting ?? 'unknown'] ?? 2) - (HOSTING_RANK[b.hosting ?? 'unknown'] ?? 2);
      return d !== 0 ? d : (a.net_org || '').localeCompare(b.net_org || '');
    }
    case 'title': return (a.title || a.server || '').localeCompare(b.title || b.server || '');
    case 'priority': return (a.score ?? -1) - (b.score ?? -1);
    case 'findings': return (a.findings ?? 0) - (b.findings ?? 0);
    case 'pick': return (a.selected ? 1 : 0) - (b.selected ? 1 : 0);
  }
}

// Live URL for a host/IP — its detected scheme (from liveness) or https by default.
// Hard-gate the scheme: a content-derived scheme (liveness/OSINT) that isn't exactly
// http/https could yield a javascript:/data: href that executes in the app origin when
// the operator clicks it. Anything but http(s) falls back to https, so normal hosts are
// unchanged and no unsafe scheme ever reaches an anchor href. See safeUrl.ts / audit L.
const hostUrl = (n: { value: string; scheme?: string }) => {
  const scheme = n.scheme === 'http' || n.scheme === 'https' ? n.scheme : 'https';
  return `${scheme}://${n.value}`;
};

// Priority (EASM 0–100) → heat colour, so the column scans by severity at a glance
// rather than by bar length alone. Bands: critical / high / medium / low.
function scoreColor(score: number): string {
  if (score >= 75) return 'var(--red)';
  if (score >= 50) return 'var(--orange)';
  if (score >= 25) return 'var(--yellow)';
  return 'var(--green)';
}

// ── CVE severity model (V1 tactical dossier) ────────────────────────────────
// The funnel's CVEs live on the node's Shodan blob: shodan.vulns is the id list, shodan.cvss
// the keyed-Shodan CVSS map, and shodan.cve_meta the graded metadata the ▲ CVE severity /
// ⊛ version-CVE steps write (cvss / severity band / exploit category / CISA-KEV). We read all
// three — never invent data. Bands + thresholds mirror src/severity.py from_cvss.
type CveBand = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none';
const CVE_BANDS: readonly string[] = ['critical', 'high', 'medium', 'low', 'info'];
// Worst-first order (the distribution bar + worst-band colour + explorer sort all use it).
const CVE_WORST_ORDER: CveBand[] = ['critical', 'high', 'medium', 'low', 'info', 'none'];
// Band → colour. Delegates to the shared severityColor() so a CVE band reads the SAME
// Command Ember hue as the equivalent finding severity everywhere else (single source of
// truth). Only 'none'/ungraded stays muted, so an un-scored set never masquerades as critical.
function bandColor(b: CveBand): string {
  return b === 'none' ? 'var(--text-muted)' : severityColor(b);
}
function bandFromCvss(c: number | null): CveBand {
  if (c == null) return 'none';
  if (c >= 9) return 'critical'; if (c >= 7) return 'high';
  if (c >= 4) return 'medium'; if (c > 0) return 'low'; return 'info';
}
interface HostCve {
  id: string; cvss: number | null; band: CveBand; kev: boolean;
  category: string | null; cpe: string | null;
  epss: number | null; exploited: boolean | null; trending: boolean | null;
  exploitedBy: string[];
}
// A host's CVEs, folded from the real shodan store. Prefers the graded cve_meta (severity band,
// KEV, category), falling back to whatever CVSS the keyed-Shodan tier carried; ungraded → 'none'.
function hostCves(n: FunnelNode): HostCve[] {
  const s = n.shodan;
  if (!s || !(s.vulns?.length)) return [];
  const cvssMap = s.cvss ?? {};
  const meta = s.cve_meta ?? {};
  const cpe = (s.cpes && s.cpes.length) ? s.cpes[0] : null;
  type Meta = NonNullable<ShodanData['cve_meta']>[string];
  return s.vulns.map(id => {
    const u = id.toUpperCase();
    const m: Partial<Meta> = meta[u] ?? {};
    const cvss = (m.cvss ?? cvssMap[id] ?? cvssMap[u] ?? null) as number | null;
    const band: CveBand = (m.severity && CVE_BANDS.includes(m.severity))
      ? (m.severity as CveBand) : bandFromCvss(cvss);
    return {
      id, cvss, band, kev: !!m.kev,
      category: (m.category as string | null) ?? null,
      cpe,   // per-host CPE (Shodan doesn't map CPE per-CVE) — best-effort context
      epss: (m.epss as number | null) ?? null,
      exploited: (m.exploited as boolean | null) ?? null,
      trending: (m.trending as boolean | null) ?? null,
      exploitedBy: Array.isArray(m.exploited_by) ? m.exploited_by.map(String) : [],
    };
  });
}
function cveCounts(cves: HostCve[]): Record<CveBand, number> {
  const c: Record<CveBand, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0, none: 0 };
  for (const v of cves) c[v.band]++;
  return c;
}
function cveWorst(cves: HostCve[]): CveBand {
  for (const b of CVE_WORST_ORDER) if (cves.some(v => v.band === b)) return b;
  return 'none';
}
// Worst-first, ungraded to the end (matches the mockup's explorer + the CVE tab).
function cvesSorted(cves: HostCve[]): HostCve[] {
  return [...cves].sort((a, b) => {
    const ca = a.cvss == null ? -1 : a.cvss, cb = b.cvss == null ? -1 : b.cvss;
    if (cb !== ca) return cb - ca;
    return (b.kev ? 1 : 0) - (a.kev ? 1 : 0);
  });
}
// KEV is marked one way everywhere: red uppercase "KEV" text (see kevMark).
const kevMark = (
  <span style={{ color: 'var(--red)', fontWeight: 600, fontSize: 'var(--text-2xs)', letterSpacing: '0.04em' }}
    title="CISA known-exploited">KEV</span>
);

// The V1 CVE severity badge: one box — worst-band colour + count + KEV mark + a mini
// distribution bar. Clicking it opens the dossier straight on the CVEs tab. Fed from real
// per-node CVE data (hostCves). `data-norow` keeps the row-click from also firing.
function CveBadge({ cves, onOpen }: { cves: HostCve[]; onOpen: () => void }) {
  const n = cves.length;
  const worst = cveWorst(cves);
  const col = bandColor(worst);
  const kev = cves.some(v => v.kev);
  const exploited = cves.filter(v => v.kev || v.exploited).length;
  if (n === 0) {
    return (
      <button data-norow onClick={onOpen} title="No CVEs correlated yet. Open the dossier"
        style={{ display: 'inline-flex', flexDirection: 'column', gap: 3, minWidth: 56, cursor: 'pointer',
          padding: '4px 8px 5px', borderRadius: 7, background: 'var(--bg-surface)',
          border: '1px solid var(--border)', color: 'var(--text-muted)' }}>
        <span style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 6 }}>
          <span style={{ fontFamily: MONO, fontSize: 16, fontWeight: 600, lineHeight: 1, color: 'var(--text-muted)', fontVariantNumeric: 'tabular-nums' }}>0</span>
          <span style={{ fontSize: 9, letterSpacing: '0.09em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>CVE</span>
        </span>
        <span style={{ display: 'flex', height: 4, borderRadius: 3, background: 'var(--border)' }} />
      </button>
    );
  }
  const c = cveCounts(cves);
  const segs = CVE_WORST_ORDER.filter(b => c[b] > 0).map(b => (
    <span key={b} style={{ flex: c[b], background: bandColor(b), opacity: b === 'none' || b === 'info' ? 0.55 : 1 }} />
  ));
  const title = `${n} CVE${n === 1 ? '' : 's'}`
    + ([['critical', c.critical], ['high', c.high], ['medium', c.medium], ['low', c.low], ['info', c.info], ['ungraded', c.none]]
      .filter(([, v]) => (v as number) > 0).map(([k, v]) => `\n  ${v} ${k}`).join(''))
    + (kev ? '\n  KEV, CISA known-exploited' : '')
    + (exploited ? `\n  ${exploited} known exploited` : '') + '\nClick to open the CVE explorer';
  return (
    <button data-norow onClick={onOpen} title={title}
      style={{ display: 'inline-flex', flexDirection: 'column', gap: 3, minWidth: 56, cursor: 'pointer',
        padding: '4px 8px 5px', borderRadius: 7, border: `1px solid ${col}`,
        background: `color-mix(in srgb, ${col} 13%, var(--bg-surface))` }}>
      <span style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 6 }}>
        <span style={{ fontFamily: MONO, fontSize: 16, fontWeight: 600, lineHeight: 1, color: col, fontVariantNumeric: 'tabular-nums' }}>{n}</span>
        {kev ? (
          kevMark
        ) : (
          <span style={{ fontSize: 9, letterSpacing: '0.09em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>CVE</span>
        )}
      </span>
      <span style={{ display: 'flex', height: 4, borderRadius: 3, overflow: 'hidden', gap: 1 }}>{segs}</span>
    </button>
  );
}

// Compact metric tile that matches the CVE badge chrome — a bordered box with a big mono
// number, a small uppercase label, and a full-width colour bar. Greys out when inactive so the
// Priority / Findings / CVE cells all read as one family. Renders a <button> when clickable.
function MetricBox({ value, label, color, active, title, onClick, fill }: {
  value: ReactNode; label: string; color: string; active: boolean; title?: string; onClick?: () => void; fill?: number;
}) {
  const boxStyle: CSSProperties = {
    display: 'inline-flex', flexDirection: 'column', gap: 3, minWidth: 56,
    cursor: onClick ? 'pointer' : 'default', padding: '4px 8px 5px', borderRadius: 7,
    border: `1px solid ${active ? color : 'var(--border)'}`,
    background: active ? `color-mix(in srgb, ${color} 13%, var(--bg-surface))` : 'var(--bg-surface)',
    textAlign: 'left',
  };
  const inner = (
    <>
      <span style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 6 }}>
        <span style={{ fontFamily: MONO, fontSize: 16, fontWeight: 600, lineHeight: 1, color: active ? color : 'var(--text-muted)', fontVariantNumeric: 'tabular-nums' }}>{value}</span>
        <span style={{ fontSize: 9, letterSpacing: '0.09em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>{label}</span>
      </span>
      {typeof fill === 'number' ? (
        // Proportional score fill (e.g. Priority 0–100): the filled portion is `fill` of the
        // full width on a muted track, so a 75 reads as a ~3/4-filled bar at a glance.
        <span style={{ display: 'flex', height: 4, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
          <span style={{ width: `${Math.max(0, Math.min(1, fill)) * 100}%`, background: active ? color : 'var(--text-muted)', borderRadius: 3 }} />
        </span>
      ) : (
        <span style={{ display: 'flex', height: 4, borderRadius: 3, background: active ? color : 'var(--border)' }} />
      )}
    </>
  );
  return onClick
    ? <button data-norow onClick={onClick} title={title} style={boxStyle}>{inner}</button>
    : <span title={title} style={boxStyle}>{inner}</span>;
}

// Full host dossier — the click-through codex. A centered <Modal> (its own focus-trap + Esc)
// with Overview / Ports / CVEs / Commands / Notes tabs, every one fed from real FunnelNode data.
// The Commands tab uses the app's REAL per-host generator (getHostScanCommands) — never the
// mockup's hardcoded strings.
type DossierTab = 'overview' | 'cves' | 'scans' | 'commands' | 'notes' | 'shots';
// Notes tab: a big, directly-editable text box (no separate ✎ Edit step). Auto-saves on blur, and
// makes a best-effort flush on unmount so an edit is not usually lost when the dossier is closed via
// Escape/✕ before onBlur fires — through the same note-enrichment endpoint the ✎ editor uses.
// data-nogreek keeps operator text out of the cipher.
function NotesEditor({ engId, node, onChanged }: {
  engId: string; node: FunnelNode; onChanged?: () => void;
}) {
  const [draft, setDraft] = useState(node.notes ?? '');
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  const savedRef = useRef(node.notes ?? '');
  const draftRef = useRef(draft);
  draftRef.current = draft;
  const nodeValueRef = useRef(node.value);
  nodeValueRef.current = node.value;
  // Adopt the server value when the dossier switches host (node.value) OR the note is edited
  // elsewhere (the ✎ Edit → Note path writes the same field), but never clobber an in-progress
  // local edit: if the operator has unsaved text we keep their draft and only advance the saved
  // baseline. This closes the lost-update where an external note-write would otherwise be
  // overwritten by a stale draft on the next blur.
  useEffect(() => {
    const incoming = node.notes ?? '';
    const hadUnsavedEdit = draftRef.current !== savedRef.current;
    savedRef.current = incoming;
    if (!hadUnsavedEdit) { setDraft(incoming); setStatus('idle'); }
  }, [node.value, node.notes]);

  async function save() {
    const text = draftRef.current;
    if (text === savedRef.current) return;
    const prev = savedRef.current;
    savedRef.current = text; // optimistic: also blocks the unmount-flush from firing a duplicate POST
    setStatus('saving');
    try {
      await enrichFunnelNode(engId, node.value, { kind: 'note', text });
      setStatus('saved');
      onChanged?.();
    } catch {
      savedRef.current = prev; // revert so the edit reads as unsaved again and a later blur retries
      setStatus('error');
    }
  }
  // Best-effort flush of an unsaved edit on unmount (dossier closed via Escape/✕ before onBlur).
  // Fire-and-forget: the component is already gone, so a failure here cannot be surfaced — the
  // onBlur path (which does show errors) is the primary save. Reads refs so it targets the
  // currently-displayed host/draft, not a first-render capture.
  useEffect(() => () => {
    if (draftRef.current !== savedRef.current) {
      enrichFunnelNode(engId, nodeValueRef.current, { kind: 'note', text: draftRef.current }).then(() => onChanged?.()).catch(() => {});
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty = draft !== savedRef.current;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <textarea data-nogreek value={draft}
        onChange={e => { setDraft(e.target.value); if (status !== 'idle') setStatus('idle'); }}
        onBlur={save}
        placeholder="Operator notes for this host. Type here; saved when you click away."
        style={{ width: '100%', minHeight: 260, resize: 'vertical', boxSizing: 'border-box',
          border: '1px solid var(--border)', borderRadius: 8, padding: '12px 14px',
          background: 'var(--bg-surface)', color: 'var(--text-primary)', fontSize: 13,
          fontFamily: 'inherit', lineHeight: 1.55 }} />
      <div style={{ fontSize: 11, minHeight: 14, textAlign: 'right',
        color: status === 'error' ? 'var(--danger, #c0392b)' : 'var(--text-muted)' }}>
        {status === 'saving' ? 'Saving…'
          : status === 'error' ? 'Save failed; your edit is kept, click away to retry'
          : status === 'saved' ? 'Saved'
          : dirty ? 'Unsaved. Click away to save' : ''}
      </div>
    </div>
  );
}

function HostDossier({ engId, node, initialTab, onClose, onDrop, onShot, onChanged, onInfo }: {
  engId: string; node: FunnelNode; initialTab: DossierTab; onClose: () => void; onDrop?: () => void;
  onShot?: (s: { file: string; host: string; tech: string[]; status?: number | null }) => void;
  onChanged?: () => void;
  onInfo?: (node: FunnelNode, kind: string) => void;
}) {
  // 'commands' folded into the merged 'scans' ("Command") tab — normalise any deep-link to it.
  const [tab, setTab] = useState<DossierTab>(initialTab === 'commands' ? 'scans' : initialTab);
  const cves = useMemo(() => hostCves(node), [node]);
  const worst = cveWorst(cves);
  const kev = cves.some(v => v.kev);
  // Web ports: the primary responder + any extra responding ports (each a sub-row on the table).
  const webPorts = useMemo(() => {
    const list = [...(node.ports ?? [])];
    if (node.port != null && !list.some(p => p.port === node.port)) {
      list.unshift({ port: node.port, scheme: node.scheme ?? 'https', http_status: node.http_status ?? undefined, title: node.title, server: node.server });
    }
    return list;
  }, [node]);
  const otherPorts = (node.shodan?.ports ?? []).filter(p => !webPorts.some(w => w.port === p));

  // Every screenshot this host carries: the primary page, any per-port captures, and the
  // ffuf/feroxbuster discovered-page shots. A dedicated Screen tab appears only when there are 2+.
  const allShots = useMemo(() => {
    const out: { file: string; label: string; status?: number | null }[] = [];
    if (node.screenshot) out.push({ file: node.screenshot, label: node.value, status: node.http_status });
    for (const p of (node.ports ?? [])) if (p.screenshot) out.push({ file: p.screenshot, label: `${node.value}:${p.port}`, status: p.http_status });
    for (const fs of (node.fuzz_shots ?? [])) out.push({ file: fs.file, label: fs.url, status: fs.status });
    return out;
  }, [node]);

  const TABS: [DossierTab, string, number | null][] = [['overview', 'Overview', null]];
  if (allShots.length > 1) TABS.push(['shots', 'Screen', allShots.length]);
  // Scans (run new per-host commands) + Commands (history) are merged into one "Command" tab.
  TABS.push(['cves', 'CVEs', cves.length || null], ['scans', 'Command', null],
    ['notes', 'Notes', null]);
  const siteType = (node.operator_type || '').trim() || node.ai_type?.type || '';

  const kvRow = (k: string, v: ReactNode) => (
    <div style={{ display: 'contents' }}>
      <dt className="eyebrow" style={{ paddingTop: 2 }}>{k}</dt>
      <dd style={{ margin: 0, color: 'var(--text-primary)', fontSize: 13 }}>{v}</dd>
    </div>
  );
  const muted = <span style={{ color: 'var(--text-muted)' }}>—</span>;

  return (
    <Modal onClose={onClose} align="center" maxWidth="min(920px, 94vw)" width="min(920px, 94vw)"
      padding="0" ariaLabel={`Dossier for ${node.value}`}
      card={{ height: 'min(680px, 90vh)', display: 'flex', flexDirection: 'column', overflow: 'hidden', position: 'relative' }}>
      {/* Dossier brand marks — a faint corner seal, scoped INSIDE the modal so it
          survives the wash-suppression that hides .center-watermark under modals. */}
      <div className="dossier-seal" aria-hidden="true" />
      {/* header */}
      <div style={{ padding: '16px 20px 12px', borderBottom: '1px solid var(--border)',
        background: 'linear-gradient(180deg, color-mix(in srgb, var(--bronze-bright) 10%, transparent), transparent)',
        flex: '0 0 auto' }}>
        <div style={{ display: 'flex', alignItems: 'stretch', gap: 16, flexWrap: 'wrap' }}>
          {/* LEFT: identity + chips + priority strip. flex 0 0 auto = natural width, NEVER shrink,
              so it keeps the original compact one-line height and the screenshot takes the rest.
              flexWrap on the row lets the screenshot / buttons drop to a new line on narrow widths
              instead of the buttons clipping off-screen. */}
          <div style={{ flex: '0 0 auto' }}>
            <h2 style={{ fontSize: 19, fontWeight: 700, letterSpacing: '-0.01em', margin: 0, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <a className="af-hostlink" href={hostUrl(node)} target="_blank" rel="noopener noreferrer"
                title={`Open ${hostUrl(node)}`} data-nogreek>{node.value}</a>
              {node.ip && node.ip !== node.value && (
                <span data-nogreek style={{ fontFamily: MONO, fontSize: 12.5, fontWeight: 500, color: 'var(--text-muted)' }}>{node.ip}</span>
              )}
            </h2>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 8, fontFamily: MONO, fontSize: 'var(--text-xs)' }}>
              <span style={{ padding: '1px 7px', borderRadius: 'var(--radius-sm)', border: `1px solid color-mix(in srgb, ${statusColor(node.http_status)} 45%, transparent)`, color: statusColor(node.http_status) }}>
                {(node.scheme ?? 'https').toUpperCase()} {node.http_status ?? '—'}
              </span>
              <span style={{ padding: '1px 7px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                stage: {STAGE_LABEL[node.stage] ?? node.stage}
              </span>
              {siteType && (
                <span style={{ padding: '1px 7px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>{siteType}</span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 18, flexWrap: 'wrap', marginTop: 12 }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span className="eyebrow">Priority</span>
                {node.score != null ? (
                  <span style={{ fontFamily: MONO, fontSize: 15, fontWeight: 600, color: scoreColor(node.score) }}>
                    {node.score}<span style={{ color: 'var(--text-muted)', fontSize: 11 }}>/100</span>
                  </span>
                ) : <span style={{ fontFamily: MONO, color: 'var(--text-muted)' }}>—</span>}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span className="eyebrow">CVEs</span>
                <span style={{ fontFamily: MONO, fontSize: 15, fontWeight: 600, color: bandColor(worst) }}>
                  {cves.length}{kev && <> · {kevMark}</>}
                </span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span className="eyebrow">Findings</span>
                <span style={{ fontFamily: MONO, fontSize: 15, fontWeight: 600, color: node.findings ? 'var(--red)' : 'var(--text-muted)' }}>{node.findings ?? 0}</span>
              </div>
              {(node.net_org || node.hosting) && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 }}>
                  <span className="eyebrow">Owner</span>
                  <span data-nogreek style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                    {node.net_org || node.hosting}{node.net_asn ? ` (AS${node.net_asn})` : ''}
                  </span>
                </div>
              )}
            </div>
          </div>
          {/* MIDDLE: page screenshot fills the gap and matches the header height (never taller). */}
          {node.screenshot && (
            <button onClick={() => onShot?.({ file: node.screenshot!, host: node.value, tech: node.technologies ?? [], status: node.http_status })}
              title="Open the page screenshot" data-nogreek aria-label="Open page screenshot"
              style={{ flex: '1 1 auto', minWidth: 60, alignSelf: 'stretch', padding: '2px 0', margin: 0,
                border: 'none', background: 'none', cursor: 'pointer', lineHeight: 0, overflow: 'hidden' }}>
              <img src={screenshotUrl(engId, node.screenshot)} alt={`${node.value} screenshot`}
                style={{ display: 'block', width: '100%', height: '100%', maxHeight: 150, objectFit: 'cover', objectPosition: 'top',
                  borderRadius: 8, border: '1px solid var(--border)' }} />
            </button>
          )}
          {/* RIGHT: Edit / Drop / close */}
          <div style={{ flex: '0 0 auto', display: 'flex', alignItems: 'flex-start', gap: 8 }}>
            {onInfo && (
              <button onClick={() => onInfo(node, 'title')} aria-label="Edit host"
                title="Edit host: title, server, scheme/status, site type, technology, CVE, finding, note"
                style={{ height: 30, padding: '0 12px', borderRadius: 7, cursor: 'pointer', display: 'flex',
                  alignItems: 'center', gap: 5, fontFamily: MONO, fontSize: 'var(--text-xs)',
                  background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>Edit</button>
            )}
            <button onClick={() => { onDrop?.(); }} aria-label="Drop host"
              title="Drop this host. Moves it to the eliminated bucket (re-includable later)"
              style={{ height: 30, padding: '0 10px', borderRadius: 7, cursor: 'pointer', display: 'flex',
                alignItems: 'center', gap: 5, fontFamily: MONO, fontSize: 'var(--text-xs)',
                background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>Drop</button>
          </div>
        </div>
      </div>
      {/* tabs */}
      <div role="tablist" style={{ display: 'flex', gap: 2, padding: '0 16px', borderBottom: '1px solid var(--border)', overflowX: 'auto', flex: '0 0 auto' }}>
        {TABS.map(([k, label, ct]) => {
          const on = k === tab;
          return (
            <button key={k} role="tab" aria-selected={on} onClick={() => setTab(k)}
              style={{ border: 'none', background: 'none', padding: '10px 12px', fontSize: 12.5, fontWeight: 500,
                whiteSpace: 'nowrap', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6,
                color: on ? 'var(--text-primary)' : 'var(--text-muted)',
                borderBottom: `2px solid ${on ? 'var(--bronze-bright)' : 'transparent'}` }}>
              {label}
              {ct != null && (
                <span style={{ fontFamily: MONO, fontSize: 10, borderRadius: 'var(--radius-sm)', padding: '0 6px',
                  background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-muted)' }}>{ct}</span>
              )}
            </button>
          );
        })}
      </div>
      {/* body */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '18px 20px 24px' }}>
        {tab === 'overview' && (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '22px 30px', alignItems: 'start' }}>
              {/* LEFT: host / tech info */}
              <dl style={{ display: 'grid', gridTemplateColumns: '112px 1fr', gap: '8px 14px', margin: 0, alignContent: 'start' }}>
                {kvRow('Hostname', <span data-nogreek style={{ fontFamily: MONO }}>{node.value}</span>)}
                {kvRow('IP address', <span data-nogreek style={{ fontFamily: MONO }}>{node.ip || muted}</span>)}
                {kvRow('PTR', node.ptr ? <span data-nogreek style={{ fontFamily: MONO }}>{node.ptr}</span> : muted)}
                {kvRow('Page title', node.title || muted)}
                {kvRow('Server', node.server ? <span data-nogreek style={{ fontFamily: MONO }}>{node.server}</span> : muted)}
                {kvRow('Site type', siteType
                  ? <>{siteType}{!(node.operator_type || '').trim() && node.ai_type ? <span style={{ color: 'var(--text-muted)', fontSize: 11 }}> · AI {Math.round(node.ai_type.confidence * 100)}%</span> : null}</>
                  : muted)}
                {kvRow('Owner', (node.net_org || node.hosting)
                  ? <span data-nogreek>{node.net_org || ''}{node.net_asn ? ` (AS${node.net_asn})` : ''}{node.hosting ? ` · ${node.hosting}` : ''}</span>
                  : muted)}
                {kvRow('CDN', (node.cdn_name || node.cdn) ? <span data-nogreek>{node.cdn_name || 'CDN'}</span> : muted)}
              </dl>
              {/* RIGHT: ports, then the priority score + signals under them */}
              <div>
                {(webPorts.length > 0 || otherPorts.length > 0) && (
                  <>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '0 0 10px' }}>
                      <h3 className="eyebrow">Ports</h3>
                      <span style={{ flex: 1, height: 1, background: 'var(--border)' }} />
                    </div>
                    {webPorts.map(p => (
                      <div key={p.port} style={{ display: 'flex', gap: 10, alignItems: 'baseline', padding: '3px 0', fontSize: 13 }}>
                        <span data-nogreek style={{ fontFamily: MONO, fontWeight: 600, minWidth: 52 }}>{p.port}</span>
                        <span data-nogreek style={{ fontFamily: MONO, color: statusColor(p.http_status), minWidth: 78 }}>{p.scheme}/{p.http_status ?? '—'}</span>
                        <span style={{ color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.title || (p.server ? <span data-nogreek style={{ fontFamily: MONO }}>{p.server}</span> : '')}</span>
                      </div>
                    ))}
                    {otherPorts.length > 0 && (
                      <div style={{ marginTop: webPorts.length ? 10 : 0 }}>
                        <div className="eyebrow" style={{ marginBottom: 6 }}>Other observed (Shodan)</div>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {otherPorts.map(p => (
                            <span key={p} data-nogreek style={{ fontFamily: MONO, fontSize: 12, padding: '2px 7px', borderRadius: 'var(--radius-sm)',
                              background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>{p}</span>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                )}
                {(node.score != null || (node.score_breakdown?.length ?? 0) > 0) && (
                  <>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: (webPorts.length || otherPorts.length) ? '20px 0 10px' : '0 0 10px' }}>
                      <h3 className="eyebrow" style={{ fontSize: 11.5 }}>Priority</h3>
                      <span style={{ flex: 1, height: 1, background: 'var(--border)' }} />
                    </div>
                    {node.score != null && (
                      <div style={{ fontFamily: MONO, fontSize: 22, fontWeight: 700, lineHeight: 1, color: scoreColor(node.score), marginBottom: (node.score_breakdown?.length ?? 0) > 0 ? 10 : 0 }}>
                        {node.score}<span style={{ color: 'var(--text-muted)', fontSize: 12, fontWeight: 400 }}>/100</span>
                      </div>
                    )}
                    {(node.score_breakdown?.length ?? 0) > 0 && (
                      <dl style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: '6px 16px', margin: 0 }}>
                        {node.score_breakdown!.map((b, i) => (
                          <div key={i} style={{ display: 'contents' }}>
                            <dt style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{b.desc}</dt>
                            <dd style={{ margin: 0, fontFamily: MONO, fontSize: 12, textAlign: 'right',
                              color: b.points < 0 ? 'var(--green)' : 'var(--bronze-bright)' }}>{b.points > 0 ? '+' : ''}{b.points}</dd>
                          </div>
                        ))}
                      </dl>
                    )}
                  </>
                )}
              </div>
            </div>
          </>
        )}

        {tab === 'shots' && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 12 }}>
            {allShots.map((sh, i) => (
              <button key={i} onClick={() => onShot?.({ file: sh.file, host: sh.label, tech: node.technologies ?? [], status: sh.status })}
                title={`Open ${sh.label}`} data-nogreek aria-label={`Open screenshot ${sh.label}`}
                style={{ padding: 0, border: '1px solid var(--border)', borderRadius: 8, background: 'var(--bg-surface)',
                  cursor: 'pointer', overflow: 'hidden', textAlign: 'left' }}>
                <img src={screenshotUrl(engId, sh.file)} alt={`${sh.label} screenshot`} loading="lazy"
                  style={{ display: 'block', width: '100%', height: 124, objectFit: 'cover', objectPosition: 'top' }} />
                <div data-nogreek style={{ padding: '5px 8px', fontFamily: MONO, fontSize: 11, color: 'var(--text-secondary)',
                  overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{sh.label}</div>
              </button>
            ))}
          </div>
        )}

        {tab === 'cves' && <CveExplorer cves={cves} />}

        {tab === 'scans' && (
          <>
            <ScanPanel n={node} engId={engId} onChanged={onChanged} onShot={onShot} />
            <div style={{ marginTop: 18, paddingTop: 16, borderTop: '1px solid var(--border)' }}>
              <DossierHistory engId={engId} node={node} />
            </div>
          </>
        )}

        {tab === 'notes' && <NotesEditor engId={engId} node={node} onChanged={onChanged} />}
      </div>
    </Modal>
  );
}

// Worst-first CVE explorer (the CVEs tab): CVSS, KEV, category, CPE, NVD link; ungraded to the end.
function CveExplorer({ cves }: { cves: HostCve[] }) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (cves.length === 0) {
    return (
      <div style={{ border: '1px solid var(--border)', borderRadius: 8, padding: '14px', textAlign: 'center',
        color: 'var(--text-muted)', fontSize: 13 }}>
        No CVEs correlated for this host. Version→CVE runs at Fingerprint; ⌖ Shodan / ⊛ Version CVEs add more, and ▲ CVE severity grades them.
      </div>
    );
  }
  const sorted = cvesSorted(cves);
  const legend: [CveBand, string][] = [['critical', 'Critical 9+'], ['high', 'High 7-8.9'], ['medium', 'Medium 4-6.9'], ['low', 'Low <4'], ['none', 'Ungraded']];
  return (
    <>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
        {legend.map(([b, l]) => (
          <span key={b} style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11, color: 'var(--text-muted)' }}>
            <span style={{ width: 9, height: 9, borderRadius: 2, background: bandColor(b), display: 'inline-block' }} />{l}
          </span>
        ))}
      </div>
      {sorted.map(v => {
        const col = bandColor(v.band);
        const isOpen = open.has(v.id);
        return (
          <div key={v.id} style={{ border: '1px solid var(--border)', borderLeft: `3px solid ${col}`, borderRadius: 8, marginBottom: 8, overflow: 'hidden', background: 'var(--bg-surface)' }}>
            <button onClick={() => setOpen(s => { const x = new Set(s); x.has(v.id) ? x.delete(v.id) : x.add(v.id); return x; })}
              aria-expanded={isOpen}
              style={{ width: '100%', display: 'grid', gridTemplateColumns: '1fr 60px 1fr auto', gap: 12, alignItems: 'center',
                padding: '10px 14px', cursor: 'pointer', background: 'none', border: 'none', textAlign: 'left' }}>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 13, fontWeight: 600, color: 'var(--text-primary)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                {v.id}{v.kev && kevMark}
              </span>
              <span style={{ fontFamily: MONO, fontWeight: 600, fontSize: 14, color: col }}>{v.cvss == null ? '—' : v.cvss.toFixed(1)}</span>
              <span style={{ fontSize: 12.5, color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{v.category || ''}</span>
              <span style={{ fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em', textTransform: 'uppercase', color: col,
                border: `1px solid ${col}`, borderRadius: 'var(--radius-sm)', padding: '1px 8px', justifySelf: 'end' }}>{v.band === 'none' ? 'ungraded' : v.band}</span>
            </button>
            {isOpen && (
              <div style={{ padding: '0 14px 14px', borderTop: '1px solid var(--border)' }}>
                <dl style={{ display: 'grid', gridTemplateColumns: '120px 1fr', gap: '7px 14px', margin: '12px 0 0', fontSize: 13 }}>
                  <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>CVSS base</dt>
                  <dd style={{ margin: 0, fontFamily: MONO }}>{v.cvss == null ? 'not graded' : `${v.cvss.toFixed(1)} · ${v.band}`}</dd>
                  <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Exploited</dt>
                  <dd style={{ margin: 0 }}>
                    {v.kev ? <span style={{ color: 'var(--red)' }}>Yes, <span data-nogreek>CISA</span> KEV</span> : (v.exploited ? 'Yes, exploited' : 'No known campaign')}
                    {v.exploitedBy.length > 0 && (
                      <div data-nogreek style={{ fontFamily: MONO, fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}
                        title="Known-exploited catalogues that list this CVE (CIRCL)">
                        Listed by {v.exploitedBy.join(', ')}
                      </div>
                    )}
                  </dd>
                  {v.trending && (<>
                    <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Trending</dt>
                    <dd style={{ margin: 0 }}>Discussed now (CVE Crowd)</dd>
                  </>)}
                  {v.category && (<>
                    <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Category</dt>
                    <dd style={{ margin: 0 }}>{v.category}</dd>
                  </>)}
                  {v.cpe && (<>
                    <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Affected</dt>
                    <dd data-nogreek style={{ margin: 0, fontFamily: MONO, fontSize: 12, wordBreak: 'break-all' }}>{v.cpe}</dd>
                  </>)}
                  {v.epss != null && (<>
                    <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>EPSS</dt>
                    <dd style={{ margin: 0, fontFamily: MONO }}>{(v.epss * 100).toFixed(1)}%</dd>
                  </>)}
                  <dt style={{ fontFamily: MONO, fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>Reference</dt>
                  <dd style={{ margin: 0 }}>
                    <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.id)}`} target="_blank" rel="noopener noreferrer"
                      data-nogreek style={{ color: 'var(--bronze-bright)', fontFamily: MONO, fontSize: 12 }}>nvd.nist.gov/vuln/detail/{v.id} ↗</a>
                  </dd>
                </dl>
              </div>
            )}
          </div>
        );
      })}
    </>
  );
}

// What the ACTIVE FUNNEL did to this host, derived from the node's own recorded evidence (the
// funnel probes hosts in batches, so per-host argv isn't in the audit log — but the node carries
// the result of each stage it went through). Rendered above the audit command history.
function funnelActivity(n: FunnelNode): { stage: string; tool: string; detail: string }[] {
  const out: { stage: string; tool: string; detail: string }[] = [];
  if (n.ip) out.push({ stage: 'Resolve', tool: 'dns', detail: `→ ${n.ip}${n.ptr ? ` · PTR ${n.ptr}` : ''}` });
  if (n.http_status != null || n.scheme) out.push({ stage: 'Liveness', tool: 'httpx', detail: `→ ${(n.scheme ?? 'https').toUpperCase()} ${n.http_status ?? '—'}` });
  if (n.screenshot) out.push({ stage: 'Visual', tool: 'gowitness', detail: '→ screenshot captured' });
  if (n.server || (n.fingerprints?.length ?? 0) > 0 || (n.technologies?.length ?? 0) > 0) {
    const fps = [...(n.fingerprints?.map(f => f.product) ?? []), ...(n.technologies ?? [])];
    out.push({ stage: 'Fingerprint', tool: 'whatweb / httpx', detail: `→ ${n.server || fps.slice(0, 4).join(', ') || 'fingerprinted'}` });
  }
  if ((n.scanned_tools ?? []).includes('nmap') || (n.open_ports?.length ?? 0) > 0 || (n.ports?.length ?? 0) > 0) {
    // Prefer the structured L4 open ports (nmap/masscan/import) for the actual numbers; fall back
    // to responding web ports.
    const op = (n.open_ports ?? []).map(p => `${p.port}/${p.proto ?? 'tcp'}`);
    const wp = (n.ports ?? []).map(p => String(p.port));
    const ports = (op.length ? op : wp).join(', ');
    out.push({ stage: 'Ports', tool: 'nmap', detail: ports ? `→ ${ports}` : '→ port scan' });
  }
  if (n.shodan) {
    const np = n.shodan.ports?.length ?? 0, nv = n.shodan.vulns?.length ?? 0;
    out.push({ stage: 'Shodan', tool: 'shodan', detail: `→ ${np} port(s)${nv ? `, ${nv} CVE(s)` : ''}` });
  }
  for (const t of (n.scanned_tools ?? [])) {
    if (t === 'nmap') continue;                              // already covered under Ports
    out.push({ stage: 'Deep', tool: t, detail: '→ scanned' });
  }
  return out;
}

// History half of the merged "Command" tab — the full HISTORY against this host: what the ACTIVE
// FUNNEL did (derived from the node) plus every command run from the durable audit log (executed
// events, filtered to this host / IP). Newest first; each audit row expands to show captured output.
// Rendered directly below ScanPanel (which runs new commands) in the same tab.
function DossierHistory({ engId, node }: { engId: string; node: FunnelNode }) {
  const [rows, setRows] = useState<AuditEntry[] | null>(null);
  const [err, setErr] = useState('');
  const [open, setOpen] = useState<Set<number>>(new Set());
  const [copied, setCopied] = useState<number | null>(null);
  const host = node.value, ip = node.ip;
  useEffect(() => {
    let live = true;
    setErr(''); setRows(null);
    // The audit `q` search is server-side across the whole log; query by hostname AND (if
    // different) IP so a command written against either is caught, then merge + dedupe.
    const queries = [host, ...(ip && ip !== host ? [ip] : [])];
    Promise.all(queries.map(q => fetchAuditLog(engId, { q, eventTypes: ['executed'], limit: 500 })))
      .then(lists => {
        if (!live) return;
        const byId = new Map<number, AuditEntry>();
        for (const e of lists.flat()) byId.set(e.id, e);
        // Keep only entries that actually reference this host (not an incidental match in output).
        const refs = (e: AuditEntry) =>
          (e.target && (e.target === host || e.target === ip)) ||
          (e.command && (host && e.command.includes(host) || (ip && e.command.includes(ip))));
        const list = [...byId.values()].filter(refs).sort((a, b) => b.id - a.id);
        setRows(list);
      })
      .catch(e => { if (live) setErr(e instanceof Error ? e.message : String(e)); });
    return () => { live = false; };
  }, [engId, host, ip]);
  const copy = (id: number, text: string) => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(id); setTimeout(() => setCopied(c => (c === id ? null : c)), 1200);
    }, () => {});
  };
  const funnel = funnelActivity(node);
  const subhead: CSSProperties = { fontFamily: MONO, fontSize: 10.5, letterSpacing: '0.11em', textTransform: 'uppercase',
    color: 'var(--text-muted)', margin: '4px 0 8px' };
  if (err) return <div style={{ color: 'var(--red)', fontSize: 13 }}>Could not load command history: {err}</div>;
  if (!rows) return <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Loading command history…</div>;
  if (rows.length === 0 && funnel.length === 0) return (
    <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
      Nothing has run against this host yet. Advance the funnel, or generate and run a command above.
    </div>
  );
  return (
    <>
      {funnel.length > 0 && (
        <>
          <div style={subhead}>Active funnel</div>
          {funnel.map((f, i) => (
            <div key={`f${i}`} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '6px 12px', marginBottom: 6,
              border: '1px solid var(--border)', borderRadius: 8, background: 'var(--bg-surface)' }}>
              <span style={{ fontFamily: MONO, fontSize: 10, padding: '1px 7px', borderRadius: 'var(--radius-sm)', flex: '0 0 auto',
                color: 'var(--bronze-bright)', border: '1px solid color-mix(in srgb, var(--bronze-bright) 40%, transparent)' }}>{f.stage}</span>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 12, color: 'var(--text-secondary)', flex: '0 0 auto' }}>{f.tool}</span>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 12.5, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f.detail}</span>
            </div>
          ))}
        </>
      )}
      <div style={{ ...subhead, marginTop: funnel.length ? 16 : 4 }}>Commands{rows.length ? ` (${rows.length})` : ''}</div>
      {rows.length === 0 && (
        <div style={{ color: 'var(--text-muted)', fontSize: 13, marginBottom: 4 }}>No individual commands logged against this host yet.</div>
      )}
      {rows.map(e => {
        const isOpen = open.has(e.id);
        const ok = e.exit_code === 0;
        const unknownExit = e.exit_code == null;
        const toggle = () => setOpen(s => { const n = new Set(s); n.has(e.id) ? n.delete(e.id) : n.add(e.id); return n; });
        return (
          <div key={e.id} style={{ border: '1px solid var(--border)', borderRadius: 8, marginBottom: 8, overflow: 'hidden', background: 'var(--bg-surface)' }}>
            {/* Rows with captured output are interactive: role=button + keyboard toggle (guarded to the
                header itself so the nested Copy button never triggers it). No output → no role/handler,
                matching the cursor gate. Nested <button> rules out <Disclosure>; AuditLog precedent. */}
            <div onClick={toggle}
              role={e.output ? 'button' : undefined} tabIndex={e.output ? 0 : undefined} aria-expanded={e.output ? isOpen : undefined}
              onKeyDown={e.output ? (ev => { if (ev.target === ev.currentTarget && isActivationKey(ev.key)) { ev.preventDefault(); toggle(); } }) : undefined}
              style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '7px 12px', cursor: e.output ? 'pointer' : 'default',
                borderBottom: isOpen ? '1px solid var(--border)' : 'none', background: 'var(--bg-black)' }}>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 11, color: 'var(--text-muted)', flex: '0 0 auto' }}>{e.timestamp?.replace('T', ' ').slice(0, 19)}</span>
              <span style={{ fontFamily: MONO, fontSize: 10, padding: '1px 6px', borderRadius: 'var(--radius-sm)', flex: '0 0 auto',
                color: unknownExit ? 'var(--text-muted)' : ok ? 'var(--green)' : 'var(--red)',
                border: `1px solid color-mix(in srgb, ${unknownExit ? 'var(--text-muted)' : ok ? 'var(--green)' : 'var(--red)'} 45%, transparent)` }}>
                exit {e.exit_code ?? '—'}
              </span>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 12.5, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>{e.command}</span>
              <button onClick={ev => { ev.stopPropagation(); copy(e.id, e.command ?? ''); }}
                style={{ flex: '0 0 auto', fontFamily: MONO, fontSize: 11, padding: '3px 9px', borderRadius: 6, cursor: 'pointer',
                  background: 'var(--bg-surface)', border: '1px solid var(--border)',
                  color: copied === e.id ? 'var(--green)' : 'var(--text-secondary)' }}>
                {copied === e.id ? 'Copied' : 'Copy'}
              </button>
              {e.output ? <Chevron open={isOpen} color="var(--text-muted)" size={12} style={{ flex: '0 0 auto' }} /> : null}
            </div>
            {isOpen && e.output && (
              <pre data-nogreek style={{ margin: 0, padding: 12, maxHeight: 320, overflow: 'auto', fontFamily: MONO, fontSize: 12, lineHeight: 1.6, color: 'var(--text-secondary)', whiteSpace: 'pre-wrap' }}>{e.output}</pre>
            )}
          </div>
        );
      })}
    </>
  );
}

// Scan-tool tags (row tags, Select-box counters, scan-panel rail) all use the theme accent
// (--bronze-bright) so they read as one system and rebind with the active theme.
// The five named Scan tools; everything else buckets into "other".
const SCAN_TOOLS5 = ['nuclei', 'ffuf', 'feroxbuster', 'nikto', 'nmap'];

// Human-friendly wall-time estimate ("~4m", "~45s", "~1h 5m", "instant").
function fmtDur(sec: number): string {
  if (sec <= 0) return 'instant';
  if (sec < 60) return `~${Math.round(sec)}s`;
  const m = Math.round(sec / 60);
  if (m < 60) return `~${m}m`;
  const h = Math.floor(m / 60), mm = m % 60;
  return mm ? `~${h}h ${mm}m` : `~${h}h`;
}

export function ActiveFunnelPanel({ engagement }: Props) {
  const engId = engagement?.id ?? null;
  const [state, setState] = useState<FunnelState | null>(null);
  const [loading, setLoading] = useState(true);   // funnel fetch in flight — distinguishes "loading" from a genuinely empty funnel (stops the seed-CTA flash)
  const [running, setRunning] = useState<string | null>(null);   // stage currently advancing
  // Split "Enrich" button: a checklist of passive side-actions the operator can tick and fire
  // together. Default set = the everyday pipeline (Shodan → Version CVEs → CVE severity).
  const [enrichSel, setEnrichSel] = useState<Set<string>>(() => new Set(['shodan', 'vcve', 'sev']));
  const [enrichMenuOpen, setEnrichMenuOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [showElim, setShowElim] = useState(false);
  const [hostFilter, setHostFilter] = useState('');   // free-text filter over the alive host table
  const [elimSel, setElimSel] = useState<Set<string>>(new Set());   // eliminated hosts checked for bulk re-include
  const [codexOpen, setCodexOpen] = useState(false);   // report key/legend modal
  const [cveDb, setCveDb] = useState<CveDbStatus>({ built: false, count: 0, built_at: '', years: '' });

  // The local CVE grading mirror is global (not per-engagement) — load its status once.
  useEffect(() => { cveDbStatus().then(setCveDb).catch(() => {}); }, []);
  const [pendingLoud, setPendingLoud] = useState<FunnelEstimate | null>(null);
  const [loudRerun, setLoudRerun] = useState(false);   // is the pending loud confirm a re-run?
  const [portsProto, setPortsProto] = useState<'tcp' | 'udp' | 'both'>('tcp');   // Ports stage protocol switch
  // When the privileged Ports stage asks for sudo, hold the pending run so the modal can resume it.
  const [sudoPrompt, setSudoPrompt] = useState<{ stage: string; confirm: boolean; rerun: boolean } | null>(null);
  const [egress, setEgress] = useState('');
  const [shot, setShot] = useState<{ file: string; host: string; tech: string[]; status?: number | null } | null>(null);
  const [infoModal, setInfoModal] = useState<{ node: FunnelNode; kind: string } | null>(null);
  const [dossier, setDossier] = useState<{ node: FunnelNode; tab: DossierTab } | null>(null);   // V1 click-through host codex
  const [xlsxScope, setXlsxScope] = useState<'selected' | 'live' | 'eliminated' | 'all'>('all');
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'priority', dir: 'desc' });
  // Alive-table windowing-lite (see RENDER_PAGE): cap mounted rows, reveal more on scroll. The cap
  // is reset render-phase (keyed on list identity, below) rather than in an effect, so switching
  // engagements or re-sorting after scrolling never mounts a stale-size window or double-paints.
  const scrollBoxRef = useRef<HTMLDivElement>(null);
  const [renderCap, setRenderCap] = useState(RENDER_PAGE);
  const revealMore = useCallback(() => setRenderCap(c => c + RENDER_PAGE), []);
  const [expandedClusters, setExpandedClusters] = useState<Set<string>>(new Set());
  // Which host rows have the per-host Scan panel expanded (independent of the funnel run-lock).
  const [scanExpanded, setScanExpanded] = useState<Set<string>>(new Set());
  const [openTool, setOpenTool] = useState<Map<string, string>>(new Map());   // host → tool to focus when its Scan panel opens
  // The row checkbox = the host's persisted `selected` (picked) flag: it promotes to the Select
  // stage, scopes the "Selected" exports, AND is the target set for the "Run step on N selected"
  // bar. One control, one meaning (replaced the old separate transient step-select + Pick column).
  const [runningHosts, setRunningHosts] = useState<Set<string> | null>(null);  // hosts a per-host step run is touching (row spinner)
  const [showAdd, setShowAdd] = useState(false);   // manual "add host" modal open
  const stepAnchor = useRef<number | null>(null);  // last-clicked row index, for shift-click range select
  const abortRef = useRef<(() => void) | null>(null);
  // Monotonic token for the split-Enrich chain: a Halt/switch mid-chain settles the awaited
  // action and reaches the chain's `finally`; if a NEW run has started since, its token differs,
  // so the stale chain's finally must NOT clear the run-lock out from under the new run.
  const enrichRunRef = useRef(0);
  const lightboxRef = useRef<HTMLDivElement>(null);   // screenshot dialog container — focused on open
  const visibleAliveRef = useRef<FunnelNode[]>([]);   // live visible rows — for shift-select from a memo-skipped row

  // Reset per-host expansion state SYNCHRONOUSLY when the engagement changes — during render, not in
  // an effect. An effect runs too late: the ScanPanel would render once with the NEW engagement id but
  // the PREVIOUS engagement's still-expanded host and fire a 404 scan-commands/scan-result fetch before
  // the effect could collapse it. Adjusting state during render is React's sanctioned "reset on prop
  // change" pattern (it re-renders immediately without committing the stale intermediate).
  const prevEngForScan = useRef(engId);
  if (prevEngForScan.current !== engId) {
    prevEngForScan.current = engId;
    setScanExpanded(new Set());
    setOpenTool(new Map());
    setExpandedClusters(new Set());
    setHostFilter('');
    setElimSel(new Set());
  }

  // Reset the render window + shift-select anchor whenever the LIST IDENTITY changes (engagement,
  // filter, or sort) — render-phase, React's sanctioned "reset on change" pattern, so a re-sort
  // after scrolling doesn't first paint the old (large) window in the new order then trim it.
  const listId = `${engId} ${hostFilter} ${sort.key} ${sort.dir}`;
  const prevListId = useRef(listId);
  if (prevListId.current !== listId) {
    prevListId.current = listId;
    setRenderCap(RENDER_PAGE);
    stepAnchor.current = null;   // a re-ordered/filtered list invalidates the numeric anchor
  }
  // Snap the scroll box to the top of the new ordering (best-priority rows) on any identity change.
  useLayoutEffect(() => {
    if (scrollBoxRef.current) scrollBoxRef.current.scrollTop = 0;
  }, [listId]);

  // Tracks the engagement currently shown, so an in-flight getFunnel() that resolves
  // AFTER the operator switches engagements can be dropped instead of painting one
  // engagement's hosts onto another (audit M12).
  const curEngRef = useRef(engId);
  curEngRef.current = engId;

  const load = useCallback(async () => {
    if (!engId) return;
    const reqEng = engId;
    setLoading(true);
    try {
      const data = await getFunnel(reqEng);
      if (curEngRef.current !== reqEng) return;   // engagement switched mid-flight — stale
      setState(data);
    } catch { /* fresh engagement — no funnel yet */ }
    finally { if (curEngRef.current === reqEng) setLoading(false); }
  }, [engId]);

  // Jump the main host table to a row + briefly highlight it (Select-box host lists, tag deep-links).
  const jumpToHost = useCallback((value: string) => {
    const el = document.getElementById(`hostrow-${value}`);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.classList.add('af-row-flash');
    setTimeout(() => el.classList.remove('af-row-flash'), 1200);
  }, []);

  // Open a host's Scan panel focused on a specific tool (from a row's scan tag).
  const openScanTool = useCallback((host: string, tool: string) => {
    setScanExpanded(s => new Set(s).add(host));
    setOpenTool(m => new Map(m).set(host, tool));
    setTimeout(() => jumpToHost(host), 60);
  }, [jumpToHost]);

  // Per-tool scan tallies for the Select box — count of ALIVE hosts that ran each tool + their
  // host lists. 'other' = hosts that ran any tool outside the five named ones.
  const scanSummary = useMemo(() => {
    const rows: Record<string, string[]> = { nuclei: [], ffuf: [], feroxbuster: [], nikto: [], nmap: [], other: [] };
    for (const nd of state?.nodes ?? []) {
      if (nd.eliminated_stage) continue;
      let other = false;
      for (const t of nd.scanned_tools ?? []) {
        if (SCAN_TOOLS5.includes(t)) rows[t].push(nd.value); else other = true;
      }
      if (other) rows.other.push(nd.value);
    }
    return rows;
  }, [state]);

  useEffect(() => {
    // Abort any stage stream from the previous engagement so its SSE can't clobber the
    // new engagement's table, and clear the run-lock so the new engagement's buttons
    // aren't left disabled by a `running` value that belonged to the old one.
    abortRef.current?.(); abortRef.current = null;
    setRunning(null);
    setRunningHosts(null);
    stepAnchor.current = null;
    setState(null);
    load();
  }, [engId, load]);
  useEffect(() => { if (engId) getFunnelEgress(engId).then(r => setEgress(r.ip)).catch(() => {}); }, [engId]);
  useEffect(() => () => abortRef.current?.(), []);
  // Esc closes the screenshot lightbox; while it's open, hide the page watermark so it
  // doesn't show through the backdrop over the screenshot. Also move focus into the dialog on
  // open and restore it to the trigger (the thumbnail button) on close, for keyboard/AT users.
  useEffect(() => {
    document.body.classList.toggle('af-lightbox-open', !!shot);
    if (!shot) return;
    const prevFocus = document.activeElement as HTMLElement | null;
    lightboxRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setShot(null); };
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('keydown', onKey); prevFocus?.focus?.(); };
  }, [shot]);
  // Hide the persistent brand watermark while the Codex popup is open (it would otherwise
  // show through the modal's translucent backdrop).
  useEffect(() => {
    document.body.classList.toggle('af-codex-open', codexOpen || !!dossier);
    return () => document.body.classList.remove('af-codex-open');
  }, [codexOpen, dossier]);
  useEffect(() => () => document.body.classList.remove('af-lightbox-open'), []);

  const alive = state?.nodes.filter(n => n.alive) ?? [];
  const eliminated = state?.nodes.filter(n => !n.alive) ?? [];
  const stages = state?.stages ?? [];

  // Hosts that PASSED the Liveness gate (answered http/s) — this must equal the "2. Liveness"
  // funnel-rail box: total minus everyone dropped AT or BEFORE liveness. A host dropped at a LATER
  // stage (e.g. parked at Visual) still answered HTTP/S, so it stays counted here — the stat tracks
  // "answered liveness", not "currently alive past it", and so never drops below the Liveness box.
  const answeredCount = (() => {
    const li = stages.indexOf('liveness');
    if (li < 0) return alive.length;
    const es = state?.eliminated_summary ?? {};
    const droppedThroughLiveness = stages.slice(0, li + 1).reduce((n, s) => n + (es[s] ?? 0), 0);
    return Math.max(0, (state?.nodes.length ?? 0) - droppedThroughLiveness);
  })();

  // Next runnable quiet stage = the earliest whose predecessor holds an alive node.
  const nextStage = useMemo(() => {
    if (!state) return null;
    for (const s of ADVANCEABLE) {
      const prev = stages[stages.indexOf(s) - 1];
      if (alive.some(n => n.stage === prev)) return s;
    }
    return null;
  }, [state, alive, stages]);

  async function doSeed() {
    if (!engId) return;
    setBusy(true);
    try {
      const s = await seedFunnel(engId);
      setState(s);
      const scope = s.scope_enforced
        ? `, ${s.out_of_scope} out-of-scope excluded`
        : ' (no scope set, all in scope)';
      const priv = s.private_ips ? ` · ${s.private_ips} private IP(s) excluded` : '';
      toast.success(`Seeded ${s.added} new host(s)/IP(s) from passive${scope}${priv}.`);
    } catch (e) { toast.error(`Seed failed: ${e instanceof Error ? e.message : String(e)}`); }
    finally { setBusy(false); }
  }

  async function onNext(stage: string) {
    if (!engId || running) return;
    if (LOUD.includes(stage)) {
      // Loud: show the footprint estimate and let the operator confirm first.
      setLoudRerun(false);
      try { setPendingLoud(await getFunnelEstimate(engId, stage)); }
      catch (e) { toast.error(`Estimate failed: ${e instanceof Error ? e.message : String(e)}`); }
      return;
    }
    runStage(stage, false, false);
  }

  // Re-run an already-run stage over the hosts that reached it — refresh in place, keep
  // progress. Loud stages still go through the footprint-confirm gate (re-scan = traffic).
  async function onRerun(stage: string) {
    if (!engId || running) return;
    if (LOUD.includes(stage)) {
      setLoudRerun(true);
      try { setPendingLoud(await getFunnelEstimate(engId, stage)); }
      catch (e) { toast.error(`Estimate failed: ${e instanceof Error ? e.message : String(e)}`); }
      return;
    }
    runStage(stage, false, true);
  }

  function runStage(stage: string, confirm: boolean, rerun: boolean, sudoPassword?: string) {
    if (!engId) return;
    setPendingLoud(null);
    setRunning(stage);
    const protocols = stage === 'ports' ? portsProto : undefined;
    abortRef.current = advanceFunnelStage(engId, stage, ev => {
      if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        setRunning(null);
      } else if (ev.type === 'error') {
        toast.error(`Stage failed: ${ev.error}`);
        setRunning(null);
      } else if (ev.type === 'warning') {
        toast.info(String(ev.message));
      } else if (ev.type === 'sudo_required') {
        // Privileged Ports stage with no cached credential — stop and pop the sudo modal,
        // which re-runs this exact stage with the password once entered.
        abortRef.current?.(); abortRef.current = null;
        setRunning(null);
        setSudoPrompt({ stage, confirm, rerun });
        toast.info(String(ev.message ?? 'sudo password required'));
      }
      // per-node 'node' events could animate the table live; the 'done' state refresh
      // already reflects the final result, so we keep it simple here.
    }, confirm, rerun, { protocols, sudoPassword });
  }

  // Run ONE quiet step on just the hand-picked hosts (the "Run step on N selected" toolbar
  // action) — scoped server-side via `only`, so it re-probes those hosts in place without
  // re-running the step over the whole cohort. Shares the `running` lock (single funnel writer);
  // the touched rows show a spinner. Selection is kept after the run so another step can follow.
  function runStepOnSelected(stage: string) {
    if (!engId || running) return;
    const only = (state?.nodes ?? []).filter(n => n.alive && n.selected && !n.duplicate_of).map(n => n.value);
    if (only.length === 0) return;
    setRunning(stage); setRunningHosts(new Set(only));
    let processed = 0;
    abortRef.current = advanceFunnelStage(engId, stage, ev => {
      if (ev.type === 'node') { if (ev.node) processed++; }
      else if (ev.type === 'warning') { toast.info(String(ev.message)); }
      else if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        setRunning(null); setRunningHosts(null);
        toast.success(`Ran ${STAGE_LABEL[stage]} on ${processed} of ${only.length} selected host(s).`);
      } else if (ev.type === 'error') {
        toast.error(`Step failed: ${ev.error}`);
        setRunning(null); setRunningHosts(null);
      }
    }, false, false, { only });
  }

  // Manual add: paste hosts/IPs (records them in the OSINT inventory AND seeds the funnel).
  function onHostsAdded(res: AddTargetsResult & FunnelState) {
    setState(res);
    setShowAdd(false);
    const bits = [`Added ${res.added} new host(s)/IP(s)`];
    if (res.invalid?.length) bits.push(`${res.invalid.length} invalid skipped`);
    if (res.private_ips) bits.push(`${res.private_ips} private IP(s) excluded`);
    if (res.scope_enforced && res.out_of_scope) bits.push(`${res.out_of_scope} out-of-scope excluded`);
    toast.success(bits.join(' · ') + '.');
  }

  // Halt the running scan: abort the SSE fetch (the backend cancels the stage and still
  // persists whatever it probed so far), clear the running lock, then re-load the saved state.
  function haltScan() {
    abortRef.current?.();
    abortRef.current = null;
    setRunning(null);
    toast.info('Scan halted. Progress so far kept.');
    setTimeout(() => { load(); }, 600);   // give the server a moment to persist, then refresh
  }

  // The picked (selected) host values — the scope for an enrichment pass. Empty = run on the
  // action's default cohort (current phase / all alive). Excludes duplicate-of members (hidden).
  function pickedValues(): string[] {
    return (state?.nodes ?? []).filter(n => n.alive && n.selected && !n.duplicate_of).map(n => n.value);
  }

  // Wrap one of the abort-returning SSE streamers as a promise the split-Enrich chain can await.
  // It resolves on the stream's terminal 'done'/'error' event AND when abortRef is fired (Halt,
  // engagement-switch, unmount) — so a chained run can never leave the `running` lock stuck if a
  // stream is cancelled or the connection closes early. Resolves 'error' on a failed action and
  // 'aborted' on cancellation, so the orchestrator stops the chain on Halt but keeps an honest
  // partial-success summary when an individual action merely errors.
  function sseRun(
    start: (onEvent: (ev: Record<string, unknown>) => void) => (() => void),
    onEvent: (ev: Record<string, unknown>) => void,
  ): Promise<SseResult> {
    return new Promise<SseResult>(resolve => {
      let settled = false, ok = true;
      const settle = (r: SseResult) => { if (!settled) { settled = true; resolve(r); } };
      const raw = start(ev => {
        if (ev.type === 'error') ok = false;
        try { onEvent(ev); }
        finally { if (ev.type === 'done' || ev.type === 'error') settle(ok ? 'ok' : 'error'); }
      });
      abortRef.current = () => { try { raw(); } finally { settle('aborted'); } };
    });
  }

  // Opt-in Shodan enrichment. Passive (Shodan's DB by IP, never the target), so it runs outside
  // the stealth stage flow — but shares the `running` lock so the operator can't fire a stage and
  // an enrich at once. Runs on the SELECTED hosts if any are picked, else the current-phase cohort.
  function pShodan(only?: string[]): Promise<SseResult> {
    if (!engId) return Promise.resolve('error');
    const eid = engId;
    return sseRun(cb => enrichFunnelShodan(eid, cb, only), ev => {
      if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        toast.success(only ? `Shodan enriched ${only.length} selected host(s).` : 'Shodan enrichment complete.');
      } else if (ev.type === 'error') {
        toast.error(`Shodan enrichment failed: ${ev.error}`);
      }
    });
  }

  // Subdomain-takeover sweep — checks each alive host's CNAME/response against the
  // dangling-service fingerprints (unclaimed S3/GitHub Pages/Heroku/… targets). Goes through the
  // funnel's own advance route with stage 'takeover'; enrich-only (never eliminates). Runs on the
  // selected hosts if any are picked, else the current-phase cohort. Shares the `running` lock.
  function pTakeover(only?: string[]): Promise<SseResult> {
    if (!engId) return Promise.resolve('error');
    const eid = engId;
    return sseRun(cb => advanceFunnelStage(eid, 'takeover', cb, false, false, { only }), ev => {
      if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        toast.success(only ? `Takeover sweep ran on ${only.length} selected host(s).` : 'Takeover sweep complete.');
      } else if (ev.type === 'warning') {
        toast.info(String(ev.message));
      } else if (ev.type === 'error') {
        toast.error(`Takeover sweep failed: ${ev.error}`);
      }
    });
  }

  // Opt-in CVE severity grading over whatever CVEs the funnel has surfaced (typically from
  // Shodan). Passive (NVD by CVE id, never the target); shares the `running` lock. On done,
  // refresh with fresh state so the graded metadata reaches the report export.
  // Grade CVEs from the LOCAL mirror — instant + deterministic, no network. Nothing to retry.
  function pCveSeverity(only?: string[]): Promise<SseResult> {
    if (!engId) return Promise.resolve('error');
    const eid = engId;
    let graded = 0, missing = 0, kev = 0, seen = 0, unique = 0, dbBuilt = false;
    return sseRun(cb => enrichFunnelCveSeverity(eid, cb, only), ev => {
      if (ev.type === 'node') {
        seen++;
        if (ev.outcome === 'graded') graded++; else missing++;
        if (ev.kev) kev++;
        if (typeof ev.unique === 'number') unique = ev.unique;
        if (typeof ev.db_built === 'boolean') dbBuilt = ev.db_built;
      } else if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        if (!seen) {
          toast.info('No CVEs to grade yet. Run Shodan first.');
        } else if (!dbBuilt) {
          toast.info(`Graded ${graded} of ${unique} from Shodan. Click "Build CVE DB" to grade all of them offline.`);
        } else {
          const bits = [`Graded ${graded} of ${unique}`];
          if (only) bits[0] += ` on ${only.length} selected host(s)`;
          if (kev) bits.push(`${kev} KEV`);
          if (missing) bits.push(`${missing} not in the CVE database`);
          toast.success(bits.join(' · ') + '.');
        }
      } else if (ev.type === 'error') {
        toast.error(`CVE grading failed: ${ev.error}`);
      }
    });
  }

  // Correlate each host's fingerprinted product VERSIONS → real CVEs (covers every fingerprinted
  // host, not just Shodan-indexed IPs). Results fold into the same CVE chips; grade with CVE severity.
  function pVersionCves(only?: string[]): Promise<SseResult> {
    if (!engId) return Promise.resolve('error');
    const eid = engId;
    let hosts = 0, found = 0, trending = 0, exploited = 0;
    return sseRun(cb => correlateFunnelVersionCves(eid, cb, only), ev => {
      if (ev.type === 'node') {
        hosts++;
        if (typeof ev.found === 'number') found += ev.found as number;
        if (typeof ev.trending === 'number') trending += ev.trending as number;
        if (typeof ev.exploited === 'number') exploited += ev.exploited as number;
      } else if (ev.type === 'done') {
        setState(ev as unknown as FunnelState);
        if (!hosts) {
          // No host carried a versioned product — a genuinely empty cohort, not a lookup miss.
          toast.info('No fingerprinted versions yet. Run Liveness/Fingerprint first so product versions are detected.');
        } else if (!found) {
          // We DID look up N host(s)' versions and matched nothing. Don't blame the fingerprint;
          // on a large cohort the keyless CVE source may be rate-limiting.
          toast.info(`Checked ${hosts} host(s); no CVEs matched their versions. On a large cohort the CVE source can rate-limit, so set an NVD_API_KEY (or Build CVE DB) and retry.`);
        } else {
          const bits = [`${found} version→CVE match(es) across ${hosts} host(s)`];
          if (only) bits[0] += ' (selected)';
          if (exploited) bits.push(`${exploited} exploited`);
          if (trending) bits.push(`${trending} trending`);
          bits.push('grade them with ▲ CVE severity');
          toast.success(bits.join(' · ') + '.');
        }
      } else if (ev.type === 'error') {
        toast.error(`Version→CVE correlation failed: ${ev.error}`);
      }
    });
  }

  // Build/refresh the local CVE mirror (one-time-ish; grading then reads it offline).
  function runBuildCveDb() {
    if (running) return;
    setRunning('cvedb');
    const cveToastId = toast.info('Building CVE database. Downloading the NVD mirror from GitHub…', { ttl: 0 });
    let total = 0;
    abortRef.current = buildCveDb(ev => {
      if (ev.type === 'progress') {
        if (typeof ev.total === 'number') total = ev.total;
        const feed = typeof ev.feed === 'string' ? ` (${ev.feed})` : '';
        updateToast(cveToastId, { msg: `Building CVE database…${feed} ${total.toLocaleString()} CVEs so far` });
      } else if (ev.type === 'done') {
        setCveDb(ev as unknown as CveDbStatus);
        updateToast(cveToastId, { kind: 'success', ttl: 7000, msg: typeof ev.count === 'number' && ev.count > 0
          ? `CVE database ready: ${(ev.count as number).toLocaleString()} CVEs. Run ▲ CVE severity.`
          : 'CVE database build finished but is empty. Check connectivity to github.com.' });
        setRunning(null);
      } else if (ev.type === 'error') {
        updateToast(cveToastId, { kind: 'error', ttl: 7000, msg: `CVE database build failed: ${ev.error}` });
        setRunning(null);
      }
    });
  }

  async function nodeAct(value: string, action: 'eliminate' | 'reinstate' | 'select' | 'deselect') {
    if (!engId) return;
    // funnelNodeAction returns the single updated node — splice it in place instead of refetching
    // the whole funnel (the optimistic pattern applySelect already uses). Keep eliminated_summary
    // in step with the row's move so the stat strip + funnel rail track it without a full reload.
    const prev = state?.nodes.find(n => n.value === value);
    try {
      const updated = await funnelNodeAction(engId, value, action);
      setState(s => {
        if (!s) return s;
        const nodes = s.nodes.map(n => (n.value === value ? updated : n));
        const summary = { ...s.eliminated_summary };
        const was = prev?.eliminated_stage, now = updated.eliminated_stage;
        if (was && !now) summary[was] = Math.max(0, (summary[was] ?? 0) - 1);
        else if (!was && now) summary[now] = (summary[now] ?? 0) + 1;
        return { ...s, nodes, eliminated_summary: summary };
      });
    } catch { load(); }
  }

  // Bulk re-include: flip a batch of eliminated hosts back to active, reusing the optimistic
  // single-node nodeAct plumbing per host (each splices its own node + keeps eliminated_summary
  // in step). Clears the eliminated-bucket selection once fired.
  async function reincludeMany(values: string[]) {
    if (!engId || values.length === 0) return;
    setElimSel(new Set());
    // Bounded concurrency, not one POST per host at once: "re-include all" over a large
    // eliminated bucket would otherwise be a thundering herd (there is no bulk-reinstate
    // endpoint yet). Process in small batches so the backend isn't hit with N requests at once.
    const LIMIT = 6;
    for (let i = 0; i < values.length; i += LIMIT) {
      await Promise.all(values.slice(i, i + LIMIT).map(v => nodeAct(v, 'reinstate')));
    }
  }

  // Bulk drop: eliminate a batch of selected hosts (moves them to the eliminated bucket,
  // re-includable later), reusing the optimistic single-node nodeAct per host and bounded
  // concurrency like reincludeMany. Selected rows leave the alive set, so the selection bar
  // clears itself once they're gone.
  async function dropMany(values: string[]) {
    if (!engId || values.length === 0) return;
    const LIMIT = 6;
    for (let i = 0; i < values.length; i += LIMIT) {
      await Promise.all(values.slice(i, i + LIMIT).map(v => nodeAct(v, 'eliminate')));
    }
  }

  // AI auto site-type classification over the alive cohort (one LLM pass, text signals).
  // Confident guesses auto-apply + re-score server-side; the returned state reflects them.
  // classifyFunnelTypes has no AbortController, so wire abortRef to a cancel flag: a Halt or
  // engagement-switch fires abortRef, which settles this promise AND suppresses the late setState
  // so a classify for the old engagement can't clobber a freshly loaded table.
  function pClassify(only?: string[]): Promise<SseResult> {
    return new Promise<SseResult>(resolve => {
      if (!engId) return resolve('error');
      let settled = false;
      const settle = (r: SseResult) => { if (!settled) { settled = true; resolve(r); } };
      abortRef.current = () => settle('aborted');
      classifyFunnelTypes(engId, only)
        .then(s => {
          if (settled) return;   // cancelled mid-flight — don't clobber the current table
          setState(s);
          toast.success(`AI classified ${s.classified}/${s.hosts} host(s)${only ? ' (selected)' : ''}; ${s.applied} applied confidently.`);
          settle('ok');
        })
        .catch(e => {
          if (settled) return;
          toast.error(`Classify failed: ${e instanceof Error ? e.message : String(e)}`);
          settle('error');
        });
    });
  }

  // Everyday-pipeline order for the split Enrich button: gather data first (Shodan, version→CVE,
  // takeover, AI types), THEN grade (CVE severity) so grading sees everything just surfaced. The
  // operator's tick order doesn't matter — actions always run in this canonical sequence.
  const ENRICH_ORDER = ['shodan', 'vcve', 'takeover', 'aitypes', 'sev'] as const;

  function toggleEnrich(k: string) {
    setEnrichSel(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  }

  // Run every ticked Enrich action in sequence under one `running` lock. Each action reports its
  // own result toast; a multi-action run adds an honest summary. A Halt/switch mid-chain ('aborted')
  // stops the run without a misleading "complete" toast; an individual 'error' is counted but the
  // rest of the pipeline still runs. Scope = selected hosts, else each action's default cohort.
  async function runEnrichSelected(keys: string[]) {
    if (!engId || running) return;
    const ordered = ENRICH_ORDER.filter(k => keys.includes(k));
    if (!ordered.length) return;
    const picked = pickedValues();
    const only = picked.length ? picked : undefined;
    setEnrichMenuOpen(false);
    const myRun = ++enrichRunRef.current;
    setRunning('enrich');
    let failures = 0, aborted = false;
    try {
      for (const k of ordered) {
        const res = k === 'shodan' ? await pShodan(only)
          : k === 'vcve' ? await pVersionCves(only)
          : k === 'takeover' ? await pTakeover(only)
          : k === 'aitypes' ? await pClassify(only)
          : await pCveSeverity(only);
        if (res === 'aborted') { aborted = true; break; }
        if (res === 'error') failures++;
      }
      if (!aborted && ordered.length > 1) {
        const scope = only ? ` on ${only.length} selected host(s)` : '';
        if (failures === 0) toast.success(`Enrich complete: ${ordered.length} actions${scope}.`);
        else toast.info(`Enrich finished: ${ordered.length - failures}/${ordered.length} action(s) succeeded${scope}.`);
      }
    } finally {
      // Only clear the lock if this run still owns it — a Halt/switch that started a newer run
      // (or already reset `running`) must not have its lock cleared by this stale chain.
      if (enrichRunRef.current === myRun) setRunning(null);
    }
  }

  // Close the Enrich checklist on an outside click.
  useEffect(() => {
    if (!enrichMenuOpen) return;
    const onDoc = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest('.enrich-split')) setEnrichMenuOpen(false);
    };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, [enrichMenuOpen]);

  // Operator sets/clears a host's site type; the backend re-scores it, so reload
  // to pick up the nudged Priority.
  async function setNodeType(value: string, siteType: string) {
    if (!engId) return;
    try { await setFunnelNodeType(engId, value, siteType); await load(); } catch { /* ignore */ }
  }

  // Operator inline-edits a host's probed fields (scheme/status/title/server/tech). The
  // backend re-scores, so reload to reflect the corrected data + Priority.
  async function setNodeFields(value: string, fields: NodeFields) {
    if (!engId) return;
    try { await setFunnelNodeFields(engId, value, fields); await load(); } catch { /* ignore */ }
  }

  async function changeProfile(profile: string) {
    if (!engId) return;
    try { setState(await setFunnelConfig(engId, { stealth_profile: profile })); } catch { /* ignore */ }
  }

  if (!engagement) return <div className="empty-state">Select an engagement to run active recon.</div>;

  const seeded = (state?.nodes.length ?? 0) > 0;
  // Funnel-rail baseline: the seed cohort of alive nodes = the widest bar.
  const totalNodes = state?.nodes.length ?? 0;
  const base = Math.max(1, totalNodes);
  // "Reached" per stage = how many nodes ENTERED it = total − everything eliminated at
  // EARLIER stages. reached(s) − its "−N out" = reached(next stage), so the rail narrows
  // like a real funnel. (The backend's live `counts` collapse every completed stage to the
  // current-alive total, which is why Seed and Resolve looked identical.)
  const reachedByStage = computeReached(totalNodes, stages, state?.eliminated_summary ?? {});
  const currentIdx = nextStage ? stages.indexOf(nextStage) : stages.length;

  // Estimated wall-time for a stage = (hosts it will process × per-host requests) bounded
  // by the profile's rate budget — the same formula the backend uses. Recomputes on its
  // own when the stealth profile changes (changeProfile swaps in fresh pacing). Shown on
  // the running stage, or the next one to run.
  const estTargetStage = running ?? nextStage;
  const estSeconds = (stage: string): number | null => {
    const p = state?.pacing;
    if (!p) return null;
    const idx = stages.indexOf(stage);
    const prev = idx > 0 ? stages[idx - 1] : null;
    const ready = prev ? alive.filter(n => n.stage === prev).length : alive.length;
    // Count the hosts a run/RE-RUN of this stage will actually probe. reachedByStage[stage] =
    // everything that ENTERED the stage (including hosts it later eliminated) = exactly the
    // re-run cohort, since a re-run reinstates & re-probes those. max() so a re-run isn't
    // undercounted by `ready` (which, mid-re-run, only sees the reinstated hosts at the prev stage).
    const hosts = Math.max(ready, reachedByStage[stage] ?? 0);
    if (hosts <= 0) return 0;
    // Visual (gowitness) is concurrency-bound: time ≈ ceil(hosts/threads) × sec/host.
    if (stage === 'visual') {
      const threads = p.visual_threads ?? 6;
      return Math.ceil(hosts / threads) * (p.visual_sec_per_host ?? 8);
    }
    const rph = p.req_per_host[stage] ?? 0;
    const requests = rph * hosts;
    if (requests <= 0) return 0;
    const byRate = p.rpm > 0 ? requests / (p.rpm / 60) : 0;
    const byHost = rph * p.per_host_gap;
    return Math.max(byRate, byHost);
  };
  const findingsTotal = alive.reduce((n, x) => n + (x.findings ?? 0), 0);
  // Derive from live nodes, NOT state.counts['select']: the optimistic nodeAct splice updates
  // nodes but not counts, so a counts-backed stat would over-report after an eliminate/reinstate
  // that also deselects a host, diverging from the nodes-derived picked count until a full reload.
  const selectedCount = state?.nodes.filter(n => n.selected).length ?? 0;

  function toggleSort(key: SortKey) {
    setSort(s => s.key === key
      ? { key, dir: s.dir === 'asc' ? 'desc' : 'asc' }
      : { key, dir: NUMERIC_SORT.includes(key) ? 'desc' : 'asc' });
  }
  const sortedAlive = [...alive].sort((a, b) => {
    const c = cmpNodes(a, b, sort.key, stages);
    return sort.dir === 'asc' ? c : -c;
  });
  // De-dupe view: same-app hosts collapse under their representative. Members (duplicate_of)
  // are hidden from the main table and revealed by expanding the representative's ×N badge.
  const membersByRep = new Map<string, FunnelNode[]>();
  for (const n of alive) {
    if (n.duplicate_of) {
      const arr = membersByRep.get(n.duplicate_of) ?? [];
      arr.push(n);
      membersByRep.set(n.duplicate_of, arr);
    }
  }
  const visibleAliveAll = sortedAlive.filter(n => !n.duplicate_of);
  // Apply the operator's free-text filter over the (non-duplicate) rows. Empty query = all.
  const filterActive = hostFilter.trim() !== '';
  const visibleAlive = filterActive
    ? visibleAliveAll.filter(n => nodeMatchesFilter(n, hostFilter))
    : visibleAliveAll;
  // Current visible rows behind a ref: a memo-skipped NodeRow keeps a stale onStepSelect closure,
  // so shift-select must read the LIVE list (not the array captured when that row last rendered),
  // else a row inserted after the anchor is silently missed from the range.
  visibleAliveRef.current = visibleAlive;
  // Windowing-lite: mount only the first `renderCap` filtered rows; the RevealRow sentinel grows
  // the cap as it scrolls into view. rowIdx is a slice-from-0 index, so it still lines up with
  // visibleAlive for shift-select. Reset to page one whenever the list identity changes.
  const renderedAlive = renderCap < visibleAlive.length ? visibleAlive.slice(0, renderCap) : visibleAlive;
  const moreCount = visibleAlive.length - renderedAlive.length;
  // Select-all state for the leading step-selection column (over the visible, non-duplicate rows).
  const allStepSel = visibleAlive.length > 0 && visibleAlive.every(n => n.selected);
  const someStepSel = visibleAlive.some(n => n.selected);
  const pickedCount = visibleAlive.filter(n => n.selected).length;   // picked (selected) hosts — drives the run-step bar
  // Persist the picked flag on a batch of hosts — optimistic (flip locally now) then reconcile
  // with the server's fresh state. Backs the row checkbox, its shift-range, and select-all.
  async function applySelect(values: string[], selected: boolean) {
    if (!engId || values.length === 0) return;
    const set = new Set(values);
    setState(s => (s ? { ...s, nodes: s.nodes.map(n => (set.has(n.value) ? { ...n, selected } : n)) } : s));
    try { setState(await bulkSelectFunnel(engId, values, selected)); }
    catch { load(); }
  }
  // Row-checkbox toggle with shift-click range support: shift-clicking extends from the last
  // clicked row to this one, setting the whole span to the clicked box's new state (like a file
  // list). `index` is the row's position in the visible (non-duplicate) order.
  const toggleStepSel = (index: number, value: string, checked: boolean, shift: boolean) => {
    const anchor = stepAnchor.current;
    stepAnchor.current = index;   // this click becomes the anchor for the next shift-click
    if (shift && anchor != null) {
      const lo = Math.min(anchor, index), hi = Math.max(anchor, index);
      applySelect(visibleAliveRef.current.slice(lo, hi + 1).map(n => n.value), checked);
    } else {
      applySelect([value], checked);
    }
  };
  const th = (label: string, key?: SortKey, title?: string) => (
    <th title={title}
      onClick={key ? () => toggleSort(key) : undefined}
      onKeyDown={key ? (e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleSort(key); } }) : undefined}
      tabIndex={key ? 0 : undefined}
      role={key ? 'button' : undefined}
      aria-sort={key ? (sort.key === key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none') : undefined}
      style={{ padding: '4px 8px', whiteSpace: 'nowrap', userSelect: 'none', cursor: key ? 'pointer' : 'default',
        // Pin the column headers so the labels stay visible while scrolling the host list. The bg
        // matches the content behind the table (MAIN = --bg-black) so the pinned row reads as a
        // normal header, not a highlighted bar; a bottom hairline keeps rows from bleeding through.
        position: 'sticky', top: 0, zIndex: 3,
        background: 'var(--bg-black)', boxShadow: 'inset 0 -1px 0 var(--border)' }}>
      {label}{key && sort.key === key ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}
    </th>
  );

  return (
    // When empty, fill the panel so the "no hosts" state centers. When seeded, stay
    // content-sized so the stat strip, stage rail, and table render at natural height
    // and the OSINT scroll container scrolls them — otherwise flex-shrink squashes them.
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14,
      ...(seeded ? {} : { flex: 1, minHeight: 0 }) }}>
      {/* loud-stage footprint confirm */}
      {pendingLoud && (
        <div style={{ border: '1px solid var(--red)', borderRadius: 6, padding: 12,
          background: 'color-mix(in srgb, var(--red) 8%, transparent)', display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)' }}>
            <b>{STAGE_LABEL[pendingLoud.stage]}</b> is a loud stage. Estimated footprint at the{' '}
            <b>{pendingLoud.profile}</b> profile:
          </div>
          <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--red)' }}>
            ~{pendingLoud.requests} requests across {pendingLoud.hosts} host(s) · ~{Math.round(pendingLoud.est_seconds)}s
          </div>
          {pendingLoud.stage === 'ports' && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontFamily: MONO, fontSize: 'var(--text-base)' }}>
              <span style={{ color: 'var(--text-muted)' }}>Protocols:</span>
              {(['tcp', 'udp', 'both'] as const).map(p => (
                <button key={p} onClick={() => setPortsProto(p)}
                  style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '2px 10px', borderRadius: 4,
                    cursor: 'pointer', textTransform: 'uppercase', letterSpacing: '0.04em',
                    color: portsProto === p ? 'var(--bg-panel)' : 'var(--text-secondary)',
                    background: portsProto === p ? 'var(--red)' : 'var(--bg-surface)',
                    border: `1px solid ${portsProto === p ? 'var(--red)' : 'var(--border)'}` }}>
                  {p}
                </button>
              ))}
              <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}>
                UDP is slow. Opt in only when needed. Privileged (sudo).
              </span>
            </div>
          )}
          <div style={{ display: 'flex', gap: 8 }}>
            <Button variant="danger" onClick={() => runStage(pendingLoud.stage, true, loudRerun)}>
              {loudRerun ? 'Re-run' : 'Run'} {STAGE_LABEL[pendingLoud.stage]}
            </Button>
            <Button variant="secondary" onClick={() => setPendingLoud(null)}>Cancel</Button>
          </div>
        </div>
      )}

      {sudoPrompt && (
        <SudoModal
          command={`sudo nmap (privileged ${STAGE_LABEL[sudoPrompt.stage] ?? sudoPrompt.stage} scan)`}
          onSubmit={pw => { const p = sudoPrompt; setSudoPrompt(null); runStage(p.stage, p.confirm, p.rerun, pw); }}
          onCancel={() => setSudoPrompt(null)} />
      )}

      {/* summary stat strip */}
      {seeded && (
        <div style={{ display: 'flex', border: '1px solid var(--border)', borderRadius: 6,
          background: 'var(--bg-panel)', overflow: 'hidden' }}>
          <Stat first label="Surface" value={state!.nodes.length} sub="Hosts + IPs" dot="var(--text-muted)" />
          <Stat label="Alive" value={answeredCount} sub="Answering HTTP/S" dot="var(--green)" />
          <Stat label="Selected" value={selectedCount} sub="Promoted" dot="var(--bronze-bright)" />
          <Stat label="Findings" value={findingsTotal} sub="From Deep" dot="var(--red)" />
        </div>
      )}

      {/* controls — only once seeded; before that the seed CTA lives in the empty state below */}
      {seeded && (
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        {/* PRIMARY — the funnel's next action (the single prominent button) */}
        {nextStage ? (
          <Button variant={LOUD.includes(nextStage) ? 'danger' : 'primary'}
            className={running && STAGE_LABEL[running] ? 'btn-running' : undefined}
            disabled={!!running} onClick={() => onNext(nextStage)}>
            {running && STAGE_LABEL[running] ? `Running ${STAGE_LABEL[running]}…`
              : `Next step: ${STAGE_LABEL[nextStage]}${LOUD.includes(nextStage) ? ' (loud)' : ''} →`}
          </Button>
        ) : (
          <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: MONO }}>
            Funnel complete. All stages run.
          </span>
        )}
        <TbDiv />

        {/* POPULATE — re-seed / add hosts (secondary) */}
        <Button variant="secondary" size="sm" disabled={busy || !!running} onClick={doSeed}
          title="Re-seed the funnel from this engagement's completed passive scans (de-dupes; won't duplicate existing hosts).">
          Re-seed
        </Button>
        <Button variant="secondary" size="sm" disabled={!!running} onClick={() => setShowAdd(true)}
          title="Manually add a host or IP to this engagement. Records it in the OSINT inventory and seeds it into the funnel at the Seed stage.">
          + Add host
        </Button>
        <TbDiv />

        {/* ENRICH — one split button folds the six passive side-actions into a tick-and-run
            checklist: the bronze face runs the ticked set in one click; the caret opens the menu. */}
        <div className={`enrich-split${running === 'enrich' ? ' is-running' : ''}`}>
          <button type="button" className="enrich-primary" disabled={!!running || enrichSel.size === 0}
            onClick={() => runEnrichSelected([...enrichSel])}
            title="Run the ticked enrichment actions together, in one pass, on the selected hosts (or the whole alive cohort if none are checked). All passive. Never contacts the target.">
            <span className="enrich-ico" aria-hidden="true"><EnrichIcon name="shodan" /></span>
            {running === 'enrich' ? 'Enriching…' : <>Enrich <span className="enrich-count">({enrichSel.size})</span></>}
          </button>
          <button type="button" className={`enrich-caret${enrichMenuOpen ? ' open' : ''}`} disabled={!!running}
            aria-label="Choose enrichment actions" aria-expanded={enrichMenuOpen} aria-haspopup="menu"
            onClick={() => setEnrichMenuOpen(o => !o)}><Chevron open={enrichMenuOpen} size={12} /></button>
          {enrichMenuOpen && (
            <div className="enrich-menu" role="menu">
              <div className="enrich-grp"><span>Enrich · add data</span><span className="enrich-hint">{enrichSel.size} selected</span></div>
              {ENRICH_ACTIONS.filter(a => a.group === 'enrich').map(a => (
                <button type="button" role="menuitemcheckbox" aria-checked={enrichSel.has(a.key)} key={a.key}
                  className={`enrich-mi${enrichSel.has(a.key) ? ' on' : ''}`} onClick={() => toggleEnrich(a.key)}>
                  <span className="enrich-cbx" aria-hidden="true">{enrichSel.has(a.key) ? '✓' : ''}</span>
                  <span className="enrich-g" aria-hidden="true"><EnrichIcon name={a.key} /></span>
                  <span className="enrich-txt"><span className="enrich-nm">{a.name}</span><span className="enrich-ds">{a.desc}</span></span>
                </button>
              ))}
              <div className="enrich-sep" />
              <div className="enrich-grp"><span>Grade</span></div>
              {ENRICH_ACTIONS.filter(a => a.group === 'grade').map(a => (
                <button type="button" role="menuitemcheckbox" aria-checked={enrichSel.has(a.key)} key={a.key}
                  className={`enrich-mi${enrichSel.has(a.key) ? ' on' : ''}`} onClick={() => toggleEnrich(a.key)}>
                  <span className="enrich-cbx" aria-hidden="true">{enrichSel.has(a.key) ? '✓' : ''}</span>
                  <span className="enrich-g" aria-hidden="true"><EnrichIcon name={a.key} /></span>
                  <span className="enrich-txt"><span className="enrich-nm">{a.name}</span><span className="enrich-ds">{a.desc}</span></span>
                </button>
              ))}
              <div className="enrich-runbar">
                <button type="button" className="enrich-run" disabled={enrichSel.size === 0}
                  onClick={() => runEnrichSelected([...enrichSel])}>Run selected ({enrichSel.size})</button>
              </div>
              <button type="button" className="enrich-action" onClick={() => { setEnrichMenuOpen(false); runBuildCveDb(); }}
                title={cveDb.built
                  ? `Local CVE database: ${cveDb.count.toLocaleString()} CVEs${cveDb.years ? ` (${cveDb.years})` : ''}. Click to refresh from the NVD mirror on GitHub. CVE grading reads this offline, with no live NVD calls.`
                  : 'Build the local CVE database. Downloads the NVD mirror from GitHub (~a few minutes, one time). CVE grading then works offline on any box.'}>
                <span className="enrich-g" aria-hidden="true"><EnrichIcon name="cvedb" /></span>
                <span className="enrich-nm">{cveDb.built ? 'Rebuild CVE DB' : 'Build CVE DB'}</span>
                <span className="enrich-ds">{cveDb.built ? `offline · ${cveDb.count.toLocaleString()} CVEs` : 'offline · one-time'}</span>
              </button>
            </div>
          )}
        </div>

        {/* UTILITY — help + export, pushed right, quietest tier */}
        <div style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <Button variant="ghost" size="sm" onClick={() => setCodexOpen(true)}
            title="Codex, the key to this table: what every column, colour and badge means, and how a host earns its Priority.">
            ☰ Codex
          </Button>
          {engId && (
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6,
              border: '1px solid var(--border)', borderRadius: 6, padding: '3px 5px 3px 9px', background: 'var(--bg-panel)' }}>
              <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: MONO, textTransform: 'uppercase', letterSpacing: '0.07em' }}>Export</span>
              <select className="btn-secondary btn-sm" value={xlsxScope}
                onChange={e => setXlsxScope(e.target.value as typeof xlsxScope)}
                title="Which hosts every export below includes">
                <option value="selected">Selected</option>
                <option value="live">Live</option>
                <option value="eliminated">Eliminated</option>
                <option value="all">All hosts</option>
              </select>
              <a className="btn-secondary btn-sm" href={funnelCsvUrl(engId, xlsxScope)} style={{ textDecoration: 'none' }}
                title="Download the chosen hosts as a CSV for Excel or Google Sheets">CSV</a>
              <a className="btn-secondary btn-sm" href={funnelXlsxUrl(engId, xlsxScope)} style={{ textDecoration: 'none' }}
                title="Excel workbook with each gowitness screenshot embedded per row. Self-contained and emailable">Excel</a>
              <a className="btn-secondary btn-sm" href={funnelHtmlUrl(engId, xlsxScope)}
                onClick={e => {
                  // Pass the operator's live theme accent so the export matches what they see.
                  const acc = getComputedStyle(document.documentElement).getPropertyValue('--bronze-bright').trim();
                  if (acc) { e.preventDefault(); window.location.href = funnelHtmlUrl(engId, xlsxScope, false, acc); }
                }}
                style={{ textDecoration: 'none' }}
                title="Self-contained interactive HTML page mirroring the Active table: sort, filter, expand, and view screenshots offline without the app">HTML</a>
            </div>
          )}
        </div>
      </div>
      )}

      {/* stealth profile — sits directly under the Seed/Re-seed control; only once seeded */}
      {seeded && (
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: MONO }}>STEALTH</span>
        {/* width:auto overrides the global `select { width:100% }` so the pill stays content-
            sized on its own row instead of stretching the full width. */}
        <select value={state?.stealth_profile ?? 'polite'} disabled={!!running}
          onChange={e => changeProfile(e.target.value)}
          style={{ fontFamily: MONO, fontSize: 'var(--text-base)', padding: '3px 6px', width: 'auto' }}>
          {PROFILES.map(p => <option key={p} value={p}>{p.charAt(0).toUpperCase() + p.slice(1)}</option>)}
        </select>
        {/* Halt — stop whatever active-tab scan is running; the backend keeps progress so far. */}
        {running && (
          <Button variant="secondary" size="sm" onClick={haltScan}
            title="Stop the running scan now. Hosts already probed are kept"
            style={{ marginLeft: 4, color: 'var(--red)', borderColor: 'var(--red)', fontFamily: MONO }}>
            ■ Halt
          </Button>
        )}
      </div>
      )}

      {/* telemetry — quiet status line under the controls */}
      {seeded && ((state?.total_requests ?? 0) > 0 || egress) && (
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 'var(--text-sm)',
          color: 'var(--text-muted)', fontFamily: MONO }}>
          {(state?.total_requests ?? 0) > 0 && (
            <span title="Cumulative active requests sent / target pushbacks (403/429) this engagement">
              ⌁ {state!.total_requests} sent{state!.total_blocks ? ` · ${state!.total_blocks} blocked` : ''}</span>
          )}
          {egress && <span title="The source IP the target sees for your active traffic">Egress {egress}</span>}
        </div>
      )}


      {/* Funnel still loading — show a quiet spinner, NOT the seed CTA (which would
          otherwise flash for a frame before the hosts arrive on every engagement switch). */}
      {!seeded && loading && (
        <div className="empty-state" style={{ flex: 1, display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center', gap: 12 }}>
          <span className="thinking-dots" role="status" aria-label="Loading funnel" style={{ display: 'flex' }}>
            <span className="dot" /><span className="dot" /><span className="dot" />
          </span>
          <div style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' }}>Loading funnel…</div>
        </div>
      )}
      {!seeded && !loading && (
        <div className="empty-state" style={{ flex: 1, display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center', gap: 16, textAlign: 'center' }}>
          <div style={{ maxWidth: 360, lineHeight: 1.6 }}>
            No hosts yet. Seed the funnel from a passive scan's domains &amp; IPs, or add a host by hand.
          </div>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', justifyContent: 'center' }}>
            <Button variant="primary" disabled={busy || !!running} onClick={doSeed}>
              {busy ? 'Seeding…' : 'Seed from passive'}
            </Button>
            <Button variant="secondary" disabled={busy || !!running} onClick={() => setShowAdd(true)}>
              + Add host manually
            </Button>
          </div>
        </div>
      )}

      {/* funnel rail — connected steps, cohort bar narrows left→right */}
      {seeded && (
        <div style={{ display: 'flex', gap: 0, overflowX: 'auto', paddingBottom: 4,
          border: '1px solid var(--border)', borderRadius: 6, background: 'var(--bg-panel)' }}>
          {stages.map((s, i) => {
            const c = reachedByStage[s] ?? 0;                // entered this stage
            const dropped = state!.eliminated_summary[s] ?? 0;
            const passed = Math.max(0, c - dropped);         // survived it — headline; for Liveness this = the Alive box (answered http/s)
            const isCurrent = i === currentIdx;
            const isDone = i < currentIdx;
            const isPending = i > currentIdx;
            const isLoud = LOUD.includes(s);
            const isRunning = running === s;
            const canRerun = isDone && ADVANCEABLE.includes(s) && c > 0 && !running;
            return (
              <div key={s} title={STAGE_RUN[s] ?? ''} style={{
                position: 'relative', flex: '1 0 auto', minWidth: 108, padding: '9px 12px', cursor: 'default',
                borderLeft: i === 0 ? 'none' : '1px solid var(--border)',
                background: isCurrent ? 'rgba(var(--bronze-rgb),0.08)' : 'transparent',
                opacity: isPending ? 0.5 : 1,
              }}>
                {canRerun && (
                  <button onClick={() => onRerun(s)}
                    title={`Re-run ${STAGE_LABEL[s] ?? s}: re-test every host from the previous step; hosts it previously dropped get another chance, and hosts that already advanced are kept${isLoud ? ' (loud: re-scans)' : ''}${state?.pacing ? ` · ~est ${fmtDur(estSeconds(s) ?? 0)}` : ''}`}
                    aria-label={`Re-run ${STAGE_LABEL[s] ?? s}`}
                    style={{ position: 'absolute', top: 4, right: 4, width: 18, height: 18, padding: 0,
                      lineHeight: '16px', textAlign: 'center', fontSize: 'var(--text-base)', cursor: 'pointer',
                      background: 'transparent', border: '1px solid var(--border)', borderRadius: 4,
                      color: isLoud ? 'var(--red)' : 'var(--text-muted)' }}>
                    ↻
                  </button>
                )}
                <div style={{ fontSize: 'var(--text-xs)', color: isDone ? 'var(--green)' : 'var(--text-muted)',
                  fontFamily: MONO, textTransform: 'uppercase', letterSpacing: '0.06em',
                  display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span className={isRunning ? 'af-pulse-dot' : undefined} style={{
                    width: 6, height: 6, borderRadius: '50%', flex: '0 0 auto',
                    background: isRunning ? undefined : isDone ? 'var(--green)' : 'var(--text-muted)',
                  }} />
                  {i}. {STAGE_LABEL[s] ?? s}{isLoud ? ' ◈' : ''}
                </div>
                {/* The Select box carries the per-tool Scan summary instead of a stage count. */}
                {s !== 'select' && (<>
                <div style={{ fontSize: 20, fontWeight: 600, marginTop: 4, fontVariantNumeric: 'tabular-nums',
                  color: isPending ? 'var(--text-muted)' : 'var(--text-primary)' }}>
                  <AnimatedNumber value={passed} dash={isPending && passed === 0} />
                </div>
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--red)', fontFamily: MONO, height: 13 }}>
                  {dropped > 0 ? `−${dropped} out` : ' '}
                </div>
                {/* cohort bar — width = alive nodes reaching this stage / seed cohort */}
                <div style={{ height: 4, borderRadius: 2, background: 'var(--border)', marginTop: 6, overflow: 'hidden' }}>
                  <div style={{ height: '100%', borderRadius: 2, width: `${Math.round((passed / base) * 100)}%`,
                    background: isCurrent ? 'var(--bronze)' : isDone ? 'rgba(var(--bronze-rgb),0.5)' : 'var(--text-muted)' }} />
                </div>
                </>)}
                {/* Estimated wall-time — on the running stage, else the next to run. Reflects
                    host count × stage cost × stealth profile; updates when the profile changes. */}
                {s !== 'select' && s === estTargetStage && state?.pacing && (
                  <div style={{ fontSize: 'var(--text-xs)', marginTop: 5, fontFamily: MONO,
                    color: isRunning ? 'var(--bronze-bright)' : 'var(--text-secondary)' }}
                    title={`Estimated wall-time for ${STAGE_LABEL[s] ?? s} at the "${state.stealth_profile}" stealth profile, from the host count. Assumes the fast batched probe; change the profile to see it update.`}>
                    {isRunning ? 'running · ' : 'next · '}est {fmtDur(estSeconds(s) ?? 0)}
                  </div>
                )}
                {s === 'select' && <ScanSummary summary={scanSummary} onJump={jumpToHost} />}
              </div>
            );
          })}
        </div>
      )}

      {/* contextual bulk-action bar — appears when hosts are checked. Run one quiet step on
          just those hosts (scoped server-side), without re-running it over the whole cohort. */}
      {seeded && pickedCount > 0 && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap',
          padding: '8px 12px', border: '1px solid var(--bronze-bright)', borderRadius: 6,
          background: 'color-mix(in srgb, var(--bronze-bright) 8%, transparent)' }}>
          <span style={{ fontFamily: MONO, fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600 }}>
            {pickedCount} host{pickedCount > 1 ? 's' : ''} selected
          </span>
          <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: MONO }}>· run one step on just these:</span>
          <div style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap' }}>
            {STEP_STAGES.map(s => (
              <Button key={s} variant="secondary" size="sm" disabled={!!running}
                className={running === s && runningHosts ? 'btn-running' : undefined}
                onClick={() => runStepOnSelected(s)}
                title={`Re-run ${STAGE_LABEL[s]} on just the ${pickedCount} selected host(s): re-probes them in place. Hosts already past this step are refreshed; a host still waiting for it advances. The rest of the cohort is untouched.`}>
                {running === s && runningHosts ? `Running ${STAGE_LABEL[s]}…` : `↻ ${STAGE_LABEL[s]}`}
              </Button>
            ))}
          </div>
          <Button variant="secondary" size="sm" disabled={!!running}
            onClick={() => dropMany(visibleAlive.filter(n => n.selected).map(n => n.value))}
            style={{ marginLeft: 'auto' }}
            title={`Drop the ${pickedCount} selected host(s). Moves them to the eliminated bucket (re-includable later)`}>
            Drop{pickedCount > 1 ? ` (${pickedCount})` : ''}
          </Button>
          <Button variant="secondary" size="sm" disabled={!!running}
            onClick={() => applySelect(visibleAlive.filter(n => n.selected).map(n => n.value), false)}
            title="Clear the selection">Clear</Button>
        </div>
      )}

      {/* free-text filter over the alive table — matches host/IP, title, server, tech, type,
          owner, status & stage (see nodeMatchesFilter). Narrows the visible rows only; the
          eliminated bucket and the funnel rail are untouched. */}
      {seeded && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: MONO }}>SEARCH</span>
          <input type="text" value={hostFilter} onChange={e => setHostFilter(e.target.value)}
            placeholder="host · ip · title · tech · status…" aria-label="Search hosts"
            style={{ fontFamily: MONO, fontSize: 'var(--text-base)', padding: '3px 8px', width: 'auto', minWidth: 260,
              background: 'var(--bg-surface)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 4 }} />
          {filterActive && (
            <>
              <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: MONO }}>
                {visibleAlive.length} of {visibleAliveAll.length} shown
              </span>
              <Button variant="ghost" size="sm" onClick={() => setHostFilter('')} title="Clear the search">✕ Clear</Button>
            </>
          )}
        </div>
      )}

      {/* alive host table — bounded scroll box: maxHeight caps the table so its horizontal
          scrollbar sits at the bottom of a visible region rather than thousands of px down at
          the end of every row (otherwise a narrow pane hides the right-hand columns with no
          reachable way to scroll to them). minWidth keeps the columns readable so the box
          scrolls horizontally instead of crushing them. */}
      {seeded && (
        <div ref={scrollBoxRef} style={{ overflow: 'auto', maxHeight: '60vh' }}>
          <table style={{ width: '100%', minWidth: 1150, borderCollapse: 'collapse', fontSize: 'var(--text-base)' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontFamily: MONO, fontSize: 'var(--text-xs)' }}>
                <th style={{ padding: '4px 4px 4px 8px', width: 24,
                  position: 'sticky', top: 0, zIndex: 3,
                  background: 'var(--bg-black)', boxShadow: 'inset 0 -1px 0 var(--border)' }}
                  title="Select hosts. Promotes them and targets them for the run-step bar. Toggle all.">
                  <input type="checkbox" aria-label="Select all hosts"
                    ref={el => { if (el) el.indeterminate = !allStepSel && someStepSel; }}
                    checked={allStepSel}
                    onChange={e => applySelect(visibleAlive.map(n => n.value), e.target.checked)} />
                </th>
                {th('Host / IP', 'host')}
                {th('Stage', 'stage')}
                {th('Status', 'status')}
                {th('Title / Server', 'title')}
                {th('Type')}
                {th('Priority', 'priority',
                  'Priority: EASM score 0-100 (role, login panels, banners, TLS, headers…). '
                  + 'Informational ranking; check a host (left) to promote it. Computed at the Fingerprint stage.')}
                {th('Findings', 'findings',
                  'Findings: what the loud Deep stage discovered (nuclei matches + exposed paths).')}
                {th('CVEs', undefined,
                  'Correlated CVEs: worst-severity colour, count, KEV mark and the severity spread. '
                  + 'Click to open the host dossier on its CVE explorer.')}
              </tr>
            </thead>
            <tbody>
              {renderedAlive.map((n, rowIdx) => {
                const members = membersByRep.get(n.value) ?? [];
                const open = expandedClusters.has(n.value);
                const scanOpen = scanExpanded.has(n.value);
                return (
                  <Fragment key={n.value}>
                    <NodeRow n={n} engId={engId!} enterIndex={rowIdx}
                      clusterCount={members.length}
                      clusterOpen={open}
                      onToggleCluster={members.length ? () => setExpandedClusters(s => {
                        const next = new Set(s); next.has(n.value) ? next.delete(n.value) : next.add(n.value); return next;
                      }) : undefined}
                      scanOpen={scanOpen}
                      onOpenScan={(tool) => openScanTool(n.value, tool)}
                      stepSelected={!!n.selected}
                      onStepSelect={(value, checked, shift) => toggleStepSel(rowIdx, value, checked, shift)}
                      stepRunning={runningHosts?.has(n.value) ? (running ?? undefined) : undefined}
                      onAct={nodeAct} onType={setNodeType} onFields={setNodeFields} onShot={setShot}
                      onInfo={(node, kind) => setInfoModal({ node, kind })}
                      onOpenDossier={tab => setDossier({ node: n, tab })} />
                    {scanOpen && (
                      <tr>
                        <td colSpan={9} style={{ padding: 0, position: 'relative' }}>
                          <button onClick={() => setScanExpanded(sx => { const next = new Set(sx); next.delete(n.value); return next; })}
                            title="Close scan panel" aria-label={`Close scan panel for ${n.value}`}
                            style={{ position: 'absolute', top: 8, right: 10, zIndex: 2, width: 24, height: 24,
                              display: 'inline-flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer',
                              background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text-muted)', fontSize: 15, lineHeight: 1 }}>×</button>
                          <ScanPanel n={n} engId={engId!} onChanged={load} initialTool={openTool.get(n.value)} onShot={setShot} />
                        </td>
                      </tr>
                    )}
                    {open && members.map(m => (
                      <tr key={m.value} style={{ borderTop: '1px solid var(--border)', background: 'color-mix(in srgb, var(--text-primary) 3%, transparent)' }}>
                        <td colSpan={9} style={{ padding: '3px 8px 3px 26px', fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                          ↳ {m.value}: duplicate (same app as {n.value})
                        </td>
                      </tr>
                    ))}
                    {/* Extra responding web ports (host-node + port-children) — each its own sub-row. */}
                    {(n.ports ?? []).filter(p => p.port !== n.port).map(p => (
                      <tr key={`${n.value}:${p.port}`} style={{ borderTop: '1px dotted var(--border)', background: 'color-mix(in srgb, var(--bronze-bright) 4%, transparent)' }}>
                        <td colSpan={9} style={{ padding: '3px 8px 3px 26px', fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                          <span style={{ color: 'var(--bronze-bright)' }}>↳ :{p.port}</span>
                          {' '}<span style={{ color: statusColor(p.http_status) }}>{p.scheme}/{p.http_status ?? '—'}</span>
                          {p.title ? ` · ${p.title}` : ''}{p.server ? ` · ${p.server}` : ''}
                          {p.screenshot && (
                            <button onClick={() => setShot({ file: p.screenshot!, host: `${n.value}:${p.port}`, tech: [] })}
                              title="Screenshot of this port"
                              style={{ display: 'inline-flex', verticalAlign: '-2px', marginLeft: 8, background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: 0 }}>
                              {picIcon(11)}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </Fragment>
                );
              })}
              {moreCount > 0 && (
                <RevealRow rootRef={scrollBoxRef} onReveal={revealMore} remaining={moreCount} colSpan={9} />
              )}
            </tbody>
          </table>
          {alive.length === 0 && <div className="empty-state">All hosts eliminated. Check the bucket below.</div>}
          {alive.length > 0 && visibleAlive.length === 0 && filterActive && (
            <div className="empty-state">No hosts match “{hostFilter.trim()}”.</div>
          )}
          <div style={{ marginTop: 6, fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
            display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            <span>hover a priority score for the score breakdown · ×N = duplicate hosts (same app, scanned once) · ↻ = re-run a stage · ◈ = loud stage</span>
          </div>
        </div>
      )}

      {/* eliminated bucket */}
      {eliminated.length > 0 && (
        <div style={{ borderTop: '1px solid var(--border)', paddingTop: 8 }}>
          <Button variant="secondary" size="sm" onClick={() => setShowElim(v => !v)}>
            <Chevron open={showElim} size={12} /> Eliminated ({eliminated.length})
          </Button>
          {showElim && (() => {
            // Only count checks that still refer to a currently-eliminated host (a prior
            // re-include may have emptied some out from under the selection).
            const elimSelValid = eliminated.filter(n => elimSel.has(n.value)).map(n => n.value);
            const allElimSel = eliminated.length > 0 && elimSelValid.length === eliminated.length;
            return (
            <div style={{ overflowX: 'auto' }}>
            {/* bulk re-include — flip a batch (checked, or all) back to active at once */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '8px 0 4px', flexWrap: 'wrap' }}>
              <Button variant="secondary" size="sm" disabled={elimSelValid.length === 0 || !!running}
                onClick={() => reincludeMany(elimSelValid)}
                title="Re-include the checked eliminated hosts. Flips them back to active at the Seed stage">
                ↺ Re-include selected{elimSelValid.length ? ` (${elimSelValid.length})` : ''}
              </Button>
              <Button variant="secondary" size="sm" disabled={!!running}
                onClick={() => reincludeMany(eliminated.map(n => n.value))}
                title="Re-include every eliminated host. Flips the whole bucket back to active">
                ↺ Re-include all ({eliminated.length})
              </Button>
            </div>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 'var(--text-base)', marginTop: 2 }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontFamily: MONO, fontSize: 'var(--text-xs)' }}>
                  <th style={{ padding: '3px 4px 3px 8px', width: 24 }}>
                    <input type="checkbox" aria-label="Select all eliminated hosts"
                      ref={el => { if (el) el.indeterminate = elimSelValid.length > 0 && !allElimSel; }}
                      checked={allElimSel}
                      onChange={e => setElimSel(e.target.checked ? new Set(eliminated.map(n => n.value)) : new Set())} />
                  </th>
                  <th style={{ padding: '3px 8px' }}>Host / IP</th>
                  <th style={{ padding: '3px 8px' }}>Eliminated at</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {eliminated.map(n => (
                  <tr key={n.value} style={{ color: 'var(--text-secondary)' }}>
                    <td style={{ padding: '3px 4px 3px 8px', width: 24 }}>
                      <input type="checkbox" aria-label={`Select ${n.value}`}
                        checked={elimSel.has(n.value)}
                        onChange={e => setElimSel(s => {
                          const next = new Set(s); e.target.checked ? next.add(n.value) : next.delete(n.value); return next;
                        })} />
                    </td>
                    <td style={{ padding: '3px 8px', fontFamily: MONO }}>
                      <a className="af-hostlink" href={hostUrl(n)} target="_blank" rel="noopener noreferrer"
                        title={`Open ${hostUrl(n)} in a new tab`}>{n.value}</a>
                    </td>
                    <td style={{ padding: '3px 8px', color: 'var(--text-muted)', wordBreak: 'break-word' }}>
                      {STAGE_LABEL[n.eliminated_stage ?? ''] ?? n.eliminated_stage}: {n.eliminated_reason}
                    </td>
                    <td style={{ padding: '3px 8px', textAlign: 'right' }}>
                      <Button variant="secondary" size="sm" onClick={() => nodeAct(n.value, 'reinstate')}>re-include</Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
            );
          })()}
        </div>
      )}

      {/* screenshot lightbox — click outside the image (or Esc) to close */}
      {shot && (
        <div onClick={() => setShot(null)} style={{
          // Above the dossier <Modal> (--z-modal:1000) that launches it, or the screenshot opens
          // BEHIND the still-open dossier. --z-lightbox (1050) sits above the modal, below toasts.
          position: 'fixed', inset: 0, zIndex: 'var(--z-lightbox)' as unknown as number, display: 'flex', flexDirection: 'column',
          // Anchor to the top and reserve a banner-clearing gap (scales with zoom / viewport)
          // so the app header never crops the top of the screenshot.
          alignItems: 'center', justifyContent: 'flex-start', gap: 10,
          paddingTop: 'max(80px, 10vh)', paddingBottom: 24, paddingLeft: 24, paddingRight: 24,
          cursor: 'zoom-out', background: 'rgba(0,0,0,0.85)',
        }}>
          <div ref={lightboxRef} role="dialog" aria-modal="true" aria-label={`Screenshot of ${shot.host}`} tabIndex={-1}
            onClick={e => e.stopPropagation()} style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: '95vw',
            maxHeight: 'calc(100vh - max(80px, 10vh) - 24px)', cursor: 'default', outline: 'none' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: MONO, fontSize: 'var(--text-base)', color: '#f5f5f7' }}>
              {shot.status != null && (
                <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '1px 8px', borderRadius: 'var(--radius-sm)',
                  background: 'rgba(255,255,255,0.14)', border: '1px solid rgba(255,255,255,0.28)', color: '#f5f5f7' }}>
                  {shot.status}
                </span>
              )}
              <span data-nogreek>{shot.host}</span>
              {shot.tech.length > 0 && (
                <span data-nogreek style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                  {shot.tech.map(t => <TechChip key={t} t={t} onDark />)}
                </span>
              )}
              <span style={{ marginLeft: 'auto', color: 'rgba(255,255,255,0.6)', fontSize: 'var(--text-sm)' }}>click outside or Esc to close</span>
            </div>
            <img src={screenshotUrl(engId!, shot.file)} alt={`${shot.host} screenshot`}
              style={{ maxWidth: '100%', maxHeight: 'calc(100vh - max(80px, 10vh) - 72px)', borderRadius: 6, background: '#fff',
                border: '1px solid var(--border)', objectFit: 'contain' }} />
          </div>
        </div>
      )}

      {codexOpen && <CodexModal onClose={() => setCodexOpen(false)}
        initialProfile={state?.stealth_profile ?? 'polite'} />}

      {dossier && (
        // Look up the LIVE node from state each render so inline edits (title/server/type/status/
        // note/CVE) reflect immediately without reopening the dossier.
        <HostDossier engId={engId!}
          node={state?.nodes.find(n => n.value === dossier.node.value) ?? dossier.node}
          initialTab={dossier.tab}
          onClose={() => setDossier(null)}
          onDrop={() => { nodeAct(dossier.node.value, 'eliminate'); setDossier(null); }}
          onShot={setShot} onChanged={load}
          onInfo={(nd, kind) => setInfoModal({ node: nd, kind })} />
      )}

      {infoModal && (
        <NodeInfoModal engId={engId!} node={infoModal.node} initialKind={infoModal.kind}
          onClose={() => setInfoModal(null)} onSaved={() => { setInfoModal(null); load(); }} />
      )}

      {showAdd && engId && (
        <AddHostModal engId={engId} onClose={() => setShowAdd(false)} onAdded={onHostsAdded} />
      )}
    </div>
  );
}

// Manually add hosts/IPs to the engagement: paste one per line. Records them in the OSINT
// inventory (so they show in the report) AND seeds them into the funnel at the Seed stage —
// out-of-scope entries are eliminated up front exactly like a passive seed.
function AddHostModal({ engId, onClose, onAdded }: {
  engId: string; onClose: () => void; onAdded: (res: AddTargetsResult & FunnelState) => void;
}) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [fileNote, setFileNote] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  // Read a dropped/picked .txt list client-side and MERGE its lines into the textarea (appending
  // to whatever's already there), so the operator can review/edit before it goes through the same
  // scope-gated add-targets endpoint. 5 MB cap so a huge paste can't hang the tab.
  async function loadFile(f: File | undefined | null) {
    if (!f) return;
    if (f.size > 5 * 1024 * 1024) { setErr(`"${f.name}" is over the 5 MB limit.`); return; }
    setErr('');
    try {
      const content = (await f.text()).replace(/\r\n/g, '\n');
      const lines = content.split('\n').filter(l => l.trim()).length;
      setText(prev => (prev.trim() ? prev.replace(/\s*$/, '') + '\n' : '') + content.trim() + '\n');
      setFileNote(`Loaded ${lines} line(s) from ${f.name}.`);
    } catch { setErr(`Could not read "${f.name}".`); }
  }

  async function save() {
    const t = text.trim();
    if (!t) return;
    setBusy(true); setErr('');
    try { onAdded(await addTargetsToEngagement(engId, t)); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); setBusy(false); }
  }

  const inp: CSSProperties = { width: '100%', padding: '8px 10px', fontSize: 'var(--text-base)', fontFamily: MONO, boxSizing: 'border-box' };
  return (
    <Modal onClose={onClose} ariaLabel="Add host">
      <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', fontWeight: 600, marginBottom: 2 }}>Add host</div>
      <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginBottom: 10 }}>
        One host or IP per line: paste, drop a .txt file, or upload one. Added to the OSINT inventory
        and seeded into the funnel; out-of-scope entries are excluded.
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
        <input ref={fileRef} type="file" accept=".txt,.lst,.csv,text/plain" style={{ display: 'none' }}
          onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; loadFile(f); }} />
        <Button variant="secondary" size="sm" onClick={() => fileRef.current?.click()}
          title="Load a .txt host list. Its lines are added to the box below for review">⭱ Upload .txt</Button>
        {fileNote && <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: MONO }}>{fileNote}</span>}
      </div>
      <textarea data-nogreek
        style={{ ...inp, minHeight: 130, resize: 'vertical',
          outline: dragOver ? '2px dashed var(--bronze-bright)' : undefined, outlineOffset: 2 }}
        autoFocus value={text}
        onChange={e => setText(e.target.value)}
        onKeyDown={e => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') save(); }}
        onDragOver={e => { e.preventDefault(); setDragOver(true); }}
        onDragLeave={() => setDragOver(false)}
        onDrop={e => { e.preventDefault(); setDragOver(false); loadFile(e.dataTransfer.files?.[0]); }}
        placeholder={'app.example.com\napi.example.com\n203.0.113.10\n\n…or drop a .txt file here'} />
      {err && <div style={{ color: 'var(--red)', fontSize: 'var(--text-sm)', marginTop: 8 }}>{err}</div>}
      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 16 }}>
        <Button variant="secondary" size="sm" onClick={onClose}>Cancel</Button>
        <Button variant="primary" size="sm" disabled={busy || !text.trim()} onClick={save}>
          {busy ? 'Adding…' : 'Add to funnel'}
        </Button>
      </div>
    </Modal>
  );
}

// How many nodes ENTERED each stage: total minus everything eliminated at earlier stages.
// Gives a true funnel (reached[s] − the stage's "−N out" = reached[next]); the backend's
// live `counts` instead show current-alive-reaching-≥s, which collapses finished stages.
function computeReached(total: number, order: string[], elim: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  let cumulativeBefore = 0;
  for (const s of order) {
    out[s] = total - cumulativeBefore;
    cumulativeBefore += elim[s] ?? 0;
  }
  return out;
}

function Stat({ label, value, sub, dot, first }: { label: string; value: number; sub: string; dot: string; first?: boolean }) {
  return (
    <div style={{ flex: 1, minWidth: 0, padding: '11px 14px', borderLeft: first ? 'none' : '1px solid var(--border)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontFamily: MONO, fontSize: 'var(--text-xs)',
        letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
        <span style={{ width: 6, height: 6, borderRadius: '50%', background: dot, flex: '0 0 auto' }} />
        {label}
      </div>
      <div style={{ fontSize: 26, fontWeight: 640, lineHeight: 1, marginTop: 5, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums' }}>{value}</div>
      <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', marginTop: 5 }}>{sub}</div>
    </div>
  );
}

// Compact Shodan enrichment row under a host: open ports as chips + a known-CVE badge
// (the vuln list on hover). Passive intel from Shodan's DB, distinct from live findings.
// Small tag. Neutral (bg-surface + border) by default; pass `color` to tint the border
// and text (used to keep the HTTP-status colour semantics: green 2xx / yellow 3xx / red 4xx+).
function Chip({ label, color }: { label: string; color?: string }) {
  return (
    <span style={{
      fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '1px 6px', borderRadius: 4, whiteSpace: 'nowrap',
      color: color ?? 'var(--text-secondary)',
      background: color ? 'transparent' : 'var(--bg-surface)',
      border: `1px solid ${color ? `color-mix(in srgb, ${color} 45%, transparent)` : 'var(--border)'}`,
    }}>{label}</span>
  );
}

// Codex — the Active table's key/legend, opened from the toolbar. A read-only reference
// describing every column, colour and badge, and how a host earns its Priority. Mirrors the
// Codex baked into the standalone HTML export (html_export.py) so both surfaces read alike.
function CodexModal({ onClose, initialProfile }: { onClose: () => void; initialProfile: string }) {
  // Per-stage exact commands, fetched from the backend (rendered there from the real runner flag
  // constants). Profile-selectable so the operator can see how each stage changes with the dial —
  // most visibly the liveness pre-filter (passive InternetDB on stealthy profiles, nmap on loud).
  const [cmdProfile, setCmdProfile] = useState(initialProfile);
  const [cmds, setCmds] = useState<FunnelCommands | null>(null);
  useEffect(() => {
    let live = true;
    getFunnelCommands(cmdProfile).then(c => { if (live) setCmds(c); }).catch(() => {});
    return () => { live = false; };
  }, [cmdProfile]);

  const sw = (c: string) => (
    <i style={{ width: 13, height: 13, borderRadius: 3, background: c,
      border: '1px solid rgba(255,255,255,0.15)', flex: '0 0 auto' }} />
  );
  const Row = ({ term, children }: { term: ReactNode; children: ReactNode }) => (
    <>
      <dt style={{ color: 'var(--text-primary)', fontWeight: 600, fontSize: 'var(--text-base)', whiteSpace: 'nowrap' }}>{term}</dt>
      <dd style={{ margin: 0, color: 'var(--text-muted)', fontSize: 'var(--text-base)', lineHeight: 1.5 }}>{children}</dd>
    </>
  );
  const H4 = ({ children }: { children: ReactNode }) => (
    <h4 style={{ margin: '18px 0 7px', fontSize: 'var(--text-xs)', letterSpacing: '0.07em', textTransform: 'uppercase',
      color: 'var(--bronze-bright)', borderBottom: '1px solid var(--border)', paddingBottom: 4 }}>{children}</h4>
  );
  const lead: CSSProperties = { color: 'var(--text-secondary)', fontSize: 'var(--text-base)', lineHeight: 1.5 };
  const dl: CSSProperties = { margin: 0, display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 14px' };
  const swrow: CSSProperties = { display: 'flex', flexWrap: 'wrap', gap: '8px 16px', margin: '2px 0', alignItems: 'center' };
  const swspan: CSSProperties = { display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--text-muted)', fontSize: 'var(--text-base)' };

  return (
    <Modal onClose={onClose} ariaLabel="Codex, reading the Active table" maxWidth={820}
      scroll padding="22px 26px 26px">
      <h3 style={{ margin: '0 0 4px', fontSize: 16, color: 'var(--bronze-bright)', letterSpacing: '0.06em' }}>Codex</h3>
        <p style={{ margin: '0 0 16px', ...lead }}>
          How to read the Active table: every column, colour and badge, and how a host earns its Priority.
        </p>

        <H4>Commands: exactly what each stage runs</H4>
        <p style={{ margin: '0 0 8px', ...lead }}>
          The precise tool + flags each stage fires, for the selected stealth profile. Rendered from
          the live code, so this is what actually executes. The liveness pre-filter changes with the
          profile: stealthy profiles dead-skip <b>passively</b> via Shodan InternetDB (no scan);
          louder profiles use a fast nmap connect scan.
        </p>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, margin: '0 0 10px' }}>
          {(cmds?.profiles ?? PROFILES).map(p => (
            <button key={p} onClick={() => setCmdProfile(p)}
              style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '2px 10px', borderRadius: 4,
                cursor: 'pointer', textTransform: 'capitalize',
                color: p === cmdProfile ? 'var(--bg-panel)' : 'var(--text-secondary)',
                background: p === cmdProfile ? 'var(--bronze-bright)' : 'var(--bg-surface)',
                border: `1px solid ${p === cmdProfile ? 'var(--bronze-bright)' : 'var(--border)'}` }}>
              {p}
            </button>
          ))}
        </div>
        <div style={{ display: 'grid', gap: 8 }}>
          {(cmds?.stages ?? []).map(s => (
            <div key={s.stage} style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr',
              gap: '2px 14px', alignItems: 'baseline' }}>
              <div style={{ fontSize: 'var(--text-sm)', fontWeight: 600, color: 'var(--text-primary)',
                whiteSpace: 'nowrap' }}>
                {s.label}{s.passive && <span style={{ marginLeft: 6, fontSize: 'var(--text-xs)', fontWeight: 600,
                  letterSpacing: '0.04em', color: 'var(--green)' }}>PASSIVE</span>}
              </div>
              <div style={{ display: 'grid', gap: 3 }}>
                {s.lines.map((ln, i) => (
                  <code key={i} style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', lineHeight: 1.45,
                    color: 'var(--text-muted)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                    {ln}
                  </code>
                ))}
              </div>
            </div>
          ))}
          {!cmds && <p style={{ margin: 0, ...lead }}>Loading commands…</p>}
        </div>

        <H4>Scan: per-host, on-demand</H4>
        <p style={{ margin: '0 0 8px', ...lead }}>
          Hit <b>Scan</b> on any host row to drop down ready-to-run commands for just that host:{' '}
          <b>nuclei</b>, <b>ffuf</b>, <b>feroxbuster</b>, <b>nikto</b> and <b>nmap</b>, plus a
          tech-based tool when the stack calls for it (e.g. <b>wpscan</b> on WordPress). Each command
          is editable and streams its output inline. Unlike the cohort <b>Ports</b> / <b>Deep</b>{' '}
          stages (which scan every promoted survivor as a batch), the Scan panel aims the same tools
          at one host, by hand, whenever you want.
        </p>
        <dl style={dl}>
          <Row term="✦ AI">Rewrites a single command tailored to this host's stack, ports and CVEs. Every AI suggestion is scope-checked and lint-flagged before it appears.</Row>
          <Row term="Guardrails">Runs through the same executor as the Command tab: engagement scope, the sudo prompt for privileged scans, and a rotating browser User-Agent all apply.</Row>
        </dl>

        <H4>Columns</H4>
        <dl style={dl}>
          <Row term="Host / IP">The hostname (links out) with its resolved IP. The picture icon opens the screenshot; ×N marks a cluster of duplicate hosts served once.</Row>
          <Row term="Stage">Furthest step the host passed in the recon funnel (see the pipeline below).</Row>
          <Row term="Status">The HTTP response: scheme + status code, colour-coded.</Row>
          <Row term="Owner">The AS org announcing the route, with an On-Prem / Cloud tag.</Row>
          <Row term="Title / Server / Tech">Page title, Server banner and tech; the shodan row adds passive ports / CVEs.</Row>
          <Row term="Type">Site type: your pick, or Hannibal's ✦ AI suggestion.</Row>
          <Row term="Priority">The 0-100 EASM score and its bar. Higher = more worth your attention.</Row>
          <Row term="Find">◆ count of findings from per-host Scan panel runs (nuclei + exposed paths + content hits).</Row>
          <Row term="Select">The leftmost checkbox. Check a host to promote it: it counts in Selected, is included in Selected-scope exports, passes the Select stage, and is the target for the run-step bar. Shift-click to select a range.</Row>
        </dl>

        <H4>Priority: how the 0-100 score is built</H4>
        <p style={{ margin: '0 0 8px', ...lead }}>
          An explainable EASM model: points are ADDED for exposure and sensitivity signals. Hover a score for its exact breakdown.
        </p>
        <dl style={dl}>
          <Row term="Role">Admin, auth, API, staging / dev, remote access, or exposed cloud storage.</Row>
          <Row term="Login panel">A sign-in surface is present.</Row>
          <Row term="Status codes">Telling responses: 403 forbidden, 5xx errors.</Row>
          <Row term="Banner">A version-disclosing Server banner.</Row>
          <Row term="Unshielded">No WAF / CDN in front of the origin.</Row>
          <Row term="TLS">Expired, self-signed, or obsolete (TLS 1.0 / 1.1).</Row>
          <Row term="Headers">Missing security headers.</Row>
        </dl>

        <H4>Stage: the funnel pipeline</H4>
        <dl style={dl}>
          <Row term="Seed">Discovered by passive recon.</Row>
          <Row term="Resolve">DNS resolves (dead names dropped).</Row>
          <Row term="Liveness">Answers on HTTP/S across a wide web-port set (non-web dropped); each responding port becomes a sub-row.</Row>
          <Row term="Visual">Screenshot + tech (parked / empty may be dropped).</Row>
          <Row term="Fingerprint">TLS / headers / tech, and the Priority score is assigned.</Row>
          <Row term="Select">Hand-pick the hosts worth a closer look, the funnel's last step. Loud scanning is then per-host in the Scan panel.</Row>
        </dl>

        <H4>Colours &amp; badges</H4>
        <div style={swrow}>
          <span style={swspan}>{sw('var(--green)')}2xx OK</span>
          <span style={swspan}>{sw('var(--yellow)')}3xx redirect</span>
          <span style={swspan}>{sw('var(--red)')}4xx / 5xx error</span>
          <span style={swspan}>{sw('var(--text-muted)')}no response</span>
        </div>
        <p style={{ margin: '8px 0 4px', ...lead }}>
          The shodan row's CVE badge is coloured by the worst CVSS (red ≥7, amber ≥4). Run <b>▲ CVE severity</b> to grade every
          CVE. The full per-CVE severity, exploit class and <span data-nogreek>CISA</span>-KEV flag appear in the exported HTML report.
        </p>
        <dl style={{ ...dl, marginTop: 10 }}>
          <Row term={<Chip label="On-Prem" color="var(--green)" />}>The org routes its own space, often a better target.</Row>
          <Row term={<Chip label="Cloud" />}>Hosted or behind a CDN.</Row>
          <Row term="Priority bar">Fills in proportion to the 0-100 score.</Row>
          <Row term="◆ N">Findings gathered from per-host Scan panel runs.</Row>
          <Row term="✦ type">Hannibal's AI site-type guess (bright = applied &amp; nudged Priority; dim = low-confidence suggestion). Your pick always wins.</Row>
        </dl>

        <H4>Getting around</H4>
        <p style={{ margin: 0, ...lead }}>
          Sort by any column header. Hover a Priority score for its point breakdown, or a truncated cell for the full value.
          Check hosts (leftmost box) to select them, then <b>Scan</b> them per-host. Export the table (CSV / Excel / HTML) from the toolbar.
          The HTML export carries this same Codex.
        </p>
    </Modal>
  );
}

function TechChip({ t, onDark }: { t: string; onDark?: boolean }) {
  return (
    <span style={{
      fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '2px 8px', borderRadius: 4,
      color: onDark ? 'rgba(255,255,255,0.82)' : 'var(--text-secondary)',
      background: onDark ? 'rgba(255,255,255,0.10)' : 'var(--bg-surface)',
      border: `1px solid ${onDark ? 'rgba(255,255,255,0.2)' : 'var(--border)'}`,
    }}>{t}</span>
  );
}

// A recognized product/service (Server banner, favicon, or header/cookie signature). Stronger
// identity than a detected tech, so it reads as an accent-tinted chip. The tooltip explains the
// inferred role (which nudges Priority) and where the match came from.
// Screenshot (picture) icon at a given px size — same glyph everywhere, just scaled (the
// per-port sub-rows use a smaller one so they read as a lighter-weight version of the host row).
function picIcon(size = 14) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ display: 'block' }}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="8.5" cy="9.5" r="1.5" fill="currentColor" stroke="none" />
      <path d="M21 15l-5-5L5 21" />
    </svg>
  );
}
const PIC_ICON = picIcon(14);

// Pencil (note) icon — same construction/size as the picture icon so the two host-cell buttons
// line up exactly (a text glyph baselined differently and looked off).
function noteIcon(size = 14) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ display: 'block' }}>
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z" />
    </svg>
  );
}

// Per-host site-type picker: curated list + "Other…" free text. Empty clears.
// A curated pick nudges Priority server-side; the value shown reflects whatever
// the operator last set (including an off-list custom label).
function SiteTypeSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const isCustom = value !== '' && !(SITE_TYPES as readonly string[]).includes(value);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  const boxStyle = {
    fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '2px 5px', minWidth: 104, maxWidth: 168,
    flexShrink: 0, background: 'var(--bg-surface)', color: 'var(--text-secondary)',
    border: '1px solid var(--border)', borderRadius: 4,
  } as const;

  if (editing) {
    const commit = () => { onChange(draft.trim()); setEditing(false); };
    return (
      <input autoFocus value={draft} placeholder="custom type…"
        onChange={e => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={e => { if (e.key === 'Enter') commit(); if (e.key === 'Escape') setEditing(false); }}
        style={{ ...boxStyle, width: 150 }} />
    );
  }

  return (
    <select value={isCustom ? '__custom__' : value}
      title="Manually set what kind of site this is. Corrects a blank or mislabeled AI guess and nudges Priority."
      onChange={e => {
        const v = e.target.value;
        if (v === '__other__') { setDraft(isCustom ? value : ''); setEditing(true); }
        else onChange(v);   // '' clears; a curated label sets + re-scores
      }}
      style={boxStyle}>
      <option value="">— set —</option>
      {SITE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
      {isCustom && <option value="__custom__">{value}</option>}
      <option value="__other__">Other…</option>
    </select>
  );
}

// Common HTTP codes offered in the status dropdown (operator can't free-type a code).
const STATUS_CODES = [200, 201, 204, 301, 302, 304, 307, 308, 400, 401, 403, 404, 405, 429, 500, 501, 502, 503];

// Editable STATUS cell: click the scheme chip to flip HTTP↔HTTPS; pick the code from a
// dropdown. Both persist + re-score server-side. Shows the IP when there's no status yet.
function StatusCell({ n, onFields }: { n: FunnelNode; onFields: (v: string, f: NodeFields) => void }) {
  const scheme = n.scheme === 'http' ? 'http' : 'https';
  const statusCol = statusColor(n.http_status);
  const codes = n.http_status != null && !STATUS_CODES.includes(n.http_status)
    ? [n.http_status, ...STATUS_CODES] : STATUS_CODES;
  return (
    <span style={{ display: 'inline-flex', gap: 5, alignItems: 'center', whiteSpace: 'nowrap' }}>
      <button title="Click to switch scheme (HTTP ↔ HTTPS)"
        onClick={() => onFields(n.value, { scheme: scheme === 'http' ? 'https' : 'http' })}
        style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '1px 6px', borderRadius: 4, cursor: 'pointer',
          flex: '0 0 auto',
          color: 'var(--text-secondary)', background: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
        {scheme.toUpperCase()}
      </button>
      <select value={n.http_status ?? ''} title="Set the HTTP status code"
        onChange={e => onFields(n.value, { http_status: e.target.value === '' ? null : Number(e.target.value) })}
        style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '1px 6px', borderRadius: 4, cursor: 'pointer',
          flex: '0 0 auto', width: 'auto', minWidth: 46,
          color: statusCol, background: 'transparent', textAlignLast: 'center',
          appearance: 'none', WebkitAppearance: 'none', MozAppearance: 'none',
          border: `1px solid color-mix(in srgb, ${statusCol} 45%, transparent)` }}>
        <option value="">—</option>
        {codes.map(c => <option key={c} value={c}>{c}</option>)}
      </select>
      {n.edited_fields?.some(f => f === 'scheme' || f === 'http_status') && <EditedDot />}
      {n.http_status == null && n.ip && (
        <span style={{ color: 'var(--text-muted)', fontFamily: MONO, fontSize: 'var(--text-sm)' }}>{n.ip}</span>
      )}
    </span>
  );
}

// Network owner cell: the AS org announcing the route + an on-prem/cloud tag (Team Cymru).
// on-prem is highlighted (often a better target); cloud/CDN is muted. Org truncates; full
// value + ASN on hover.
// CDN provider fronting the host (from the httpx probe). Blank when no CDN was detected.
// A small accent dot marking a field the operator manually overrode (survives re-probes).
function EditedDot() {
  return <span title="Manually edited; survives stage re-runs"
    style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--bronze-bright)',
      display: 'inline-block', flex: '0 0 auto', cursor: 'default' }} />;
}

// Editable TITLE / SERVER / TECH: click to edit all three inline (tech is comma-separated).
// Cinematic count-up for the funnel stage numbers: when a stage run populates the next
// stage's count, the number rolls up to its new value with a brief accent glow. Skips the
// initial mount (from === to) so it only fires on real changes, and honours
// prefers-reduced-motion (snaps). Always kept mounted (even while a stage is pending and
// showing '—') so a 0 → N change animates. [Impeccable #5 — Cinematic hero moment]
function AnimatedNumber({ value, dash }: { value: number; dash?: boolean }) {
  const [display, setDisplay] = useState(value);
  const [glow, setGlow] = useState(false);
  const prev = useRef(value);
  const raf = useRef<number | null>(null);
  const glowT = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    const from = prev.current, to = value;
    prev.current = value;
    if (from === to) return;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) { setDisplay(to); return; }
    const dur = 440, start = performance.now(), ease = (t: number) => 1 - Math.pow(1 - t, 3);
    setGlow(true);
    if (raf.current) cancelAnimationFrame(raf.current);
    const step = (now: number) => {
      const k = Math.min((now - start) / dur, 1);
      setDisplay(Math.round(from + (to - from) * ease(k)));
      if (k < 1) { raf.current = requestAnimationFrame(step); }
      else { glowT.current = setTimeout(() => setGlow(false), 260); }
    };
    raf.current = requestAnimationFrame(step);
    return () => { if (raf.current) cancelAnimationFrame(raf.current); if (glowT.current) clearTimeout(glowT.current); };
  }, [value]);
  return (
    <span style={{
      textShadow: glow ? '0 0 14px rgba(var(--bronze-rgb),0.55)' : '0 0 0 rgba(var(--bronze-rgb),0)',
      transition: 'text-shadow 300ms var(--ease)',
    }}>{dash ? '—' : display}</span>
  );
}

function TitleServerTech({ n, onFields }: { n: FunnelNode; onFields: (v: string, f: NodeFields) => void }) {
  const [editing, setEditing] = useState(false);
  const [title, setTitle] = useState(n.title ?? '');
  const [server, setServer] = useState(n.server ?? '');
  const [tech, setTech] = useState((n.technologies ?? []).join(', '));
  useEffect(() => {
    if (editing) return;   // don't clobber an in-progress edit when a background reload lands
    setTitle(n.title ?? ''); setServer(n.server ?? ''); setTech((n.technologies ?? []).join(', '));
    // join to a stable string so a background reload that hands back an equal-but-new
    // technologies array doesn't re-run this sync effect on every poll.
  }, [n.title, n.server, (n.technologies ?? []).join(','), editing]);

  if (editing) {
    const save = () => {
      onFields(n.value, { title, server, technologies: tech.split(',').map(t => t.trim()).filter(Boolean) });
      setEditing(false);
    };
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}
        onKeyDown={e => { if (e.key === 'Escape') setEditing(false); }}>
        <Input surface="surface" size="sm" autoFocus value={title} placeholder="title" onChange={e => setTitle(e.target.value)} style={{ width: 210, maxWidth: '100%', padding: '2px 5px' }} />
        <Input surface="surface" size="sm" value={server} placeholder="server" onChange={e => setServer(e.target.value)} style={{ width: 210, maxWidth: '100%', padding: '2px 5px' }} />
        <Input surface="surface" size="sm" value={tech} placeholder="tech, comma, separated" onChange={e => setTech(e.target.value)} style={{ width: 210, maxWidth: '100%', padding: '2px 5px' }} />
        <div style={{ display: 'flex', gap: 6 }}>
          <Button variant="secondary" size="sm" onClick={save}>Save</Button>
          <Button variant="secondary" size="sm" onClick={() => setEditing(false)}>Cancel</Button>
        </div>
      </div>
    );
  }
  return (
    <div className="af-editable" onClick={() => setEditing(true)} title="Click to edit title / server / tech"
      style={{ cursor: 'text', minWidth: 80, borderRadius: 3, padding: '1px 3px', margin: '-1px -3px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <span>{n.title || n.server || <span style={{ color: 'var(--text-muted)' }}>— add title / server —</span>}</span>
        {n.edited_fields?.some(f => f === 'title' || f === 'server' || f === 'technologies') && <EditedDot />}
        <span className="af-edit-glyph" aria-hidden="true" style={{ color: 'var(--text-muted)', display: 'inline-flex' }}>{noteIcon(11)}</span>
      </div>
    </div>
  );
}

// Add-info popup: operator-authored host intel by category. A CVE folds into shodan.vulns/
// cve_meta (and becomes a promotable finding); Technology / Server / Title reuse the inline-field
// override endpoint. Notes have their OWN ✎ button (note-only mode), so Note isn't a category here.
const INFO_KINDS = [
  { id: 'title', label: 'Title' }, { id: 'server', label: 'Server' }, { id: 'status', label: 'Scheme/Status' },
  { id: 'type', label: 'Site type' }, { id: 'tech', label: 'Technology' }, { id: 'cve', label: 'CVE' },
  { id: 'finding', label: 'Finding' }, { id: 'note', label: 'Note' },
] as const;
const SEVERITIES = ['', 'critical', 'high', 'medium', 'low', 'info'];

function NodeInfoModal({ engId, node, initialKind, onClose, onSaved }: {
  engId: string; node: FunnelNode; initialKind: string; onClose: () => void; onSaved: () => void;
}) {
  const noteOnly = initialKind === 'note';   // launched from the ✎ button → notes only, no picker
  const [kind, setKind] = useState(noteOnly ? 'note'
    : (INFO_KINDS.some(k => k.id === initialKind) ? initialKind : 'cve'));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [cveId, setCveId] = useState('');
  const [cvss, setCvss] = useState('');
  const [sev, setSev] = useState('');
  const [kev, setKev] = useState(false);
  const [text, setText] = useState(node.notes ?? '');
  const [val, setVal] = useState('');
  const [find, setFind] = useState({ title: '', severity: 'medium', description: '' });
  const [typeVal, setTypeVal] = useState(node.operator_type ?? '');
  const [scheme, setScheme] = useState<'http' | 'https'>(node.scheme === 'http' ? 'http' : 'https');
  const [statusVal, setStatusVal] = useState(node.http_status != null ? String(node.http_status) : '');

  async function save() {
    setBusy(true); setErr('');
    try {
      if (kind === 'finding') {
        await addManualFinding(engId, { title: find.title.trim(), severity: find.severity,
          asset: node.value, description: find.description, promoted: true });
      } else if (kind === 'cve') {
        await enrichFunnelNode(engId, node.value, { kind: 'cve', cve_id: cveId.trim(),
          cvss: cvss === '' ? null : Number(cvss), severity: sev || undefined, kev });
      } else if (kind === 'note') {
        await enrichFunnelNode(engId, node.value, { kind: 'note', text });
      } else if (kind === 'tech') {
        await setFunnelNodeFields(engId, node.value, { technologies: [...(node.technologies ?? []), val.trim()].filter(Boolean) });
      } else if (kind === 'server') {
        await setFunnelNodeFields(engId, node.value, { server: val.trim() });
      } else if (kind === 'title') {
        await setFunnelNodeFields(engId, node.value, { title: val.trim() });
      } else if (kind === 'type') {
        await setFunnelNodeType(engId, node.value, typeVal.trim());
      } else if (kind === 'status') {
        await setFunnelNodeFields(engId, node.value, { scheme, http_status: statusVal === '' ? null : Number(statusVal) });
      }
      onSaved();
    } catch (e) { setErr(String(e)); setBusy(false); }
  }

  const canSave = kind === 'cve' ? /^CVE-\d{4}-\d{4,7}$/i.test(cveId.trim())
    : kind === 'finding' ? find.title.trim().length > 0
    : (kind === 'note' || kind === 'type' || kind === 'status') ? true
    : val.trim().length > 0;
  const inp: CSSProperties = { width: '100%', padding: '7px 9px', fontSize: 'var(--text-base)', fontFamily: MONO, boxSizing: 'border-box' };
  const lab: CSSProperties = { fontSize: 'var(--text-sm)', color: 'var(--text-muted)', margin: '8px 0 3px' };

  return (
    <Modal onClose={onClose} ariaLabel={noteOnly ? 'Host note' : 'Add info'}>
      <div style={{ fontFamily: MONO, fontSize: 'var(--text-base)', fontWeight: 600, marginBottom: 2 }}>{noteOnly ? 'Host note' : 'Add info'}</div>
        <div data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginBottom: 12 }}>{node.value}</div>

        {!noteOnly && (
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
            {INFO_KINDS.map(k => (
              <button key={k.id} onClick={() => setKind(k.id)}
                style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '3px 11px', borderRadius: 4, cursor: 'pointer',
                  color: kind === k.id ? 'var(--bg-panel)' : 'var(--text-secondary)',
                  background: kind === k.id ? 'var(--bronze-bright)' : 'var(--bg-surface)',
                  border: `1px solid ${kind === k.id ? 'var(--bronze-bright)' : 'var(--border)'}` }}>
                {k.label}
              </button>
            ))}
          </div>
        )}

        {kind === 'finding' && (
          <>
            <div style={lab}>Finding title</div>
            <input style={inp} autoFocus placeholder="e.g. Exposed admin panel" value={find.title}
              onChange={e => setFind({ ...find, title: e.target.value })} />
            <div style={lab}>Severity</div>
            <select style={inp} value={find.severity} onChange={e => setFind({ ...find, severity: e.target.value })}>
              {SEVERITIES.filter(Boolean).map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <div style={lab}>Description (optional)</div>
            <textarea style={{ ...inp, minHeight: 80, resize: 'vertical' }} value={find.description}
              onChange={e => setFind({ ...find, description: e.target.value })}
              placeholder="What it is, impact, evidence…" />
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 6 }}>
              Added to {node.value} and promoted to the reports.
            </div>
          </>
        )}
        {kind === 'cve' && (
          <>
            <div style={lab}>CVE ID</div>
            <input style={inp} autoFocus placeholder="CVE-2021-26855" value={cveId} onChange={e => setCveId(e.target.value)} />
            <div style={{ display: 'flex', gap: 10 }}>
              <div style={{ flex: 1 }}>
                <div style={lab}>CVSS (0-10)</div>
                <input style={inp} type="number" min="0" max="10" step="0.1" placeholder="9.8" value={cvss} onChange={e => setCvss(e.target.value)} />
              </div>
              <div style={{ flex: 1 }}>
                <div style={lab}>Severity</div>
                <select style={inp} value={sev} onChange={e => setSev(e.target.value)}>
                  {SEVERITIES.map(s => <option key={s} value={s}>{s || 'auto (from CVSS)'}</option>)}
                </select>
              </div>
            </div>
            <Toggle checked={kev} onChange={setKev} label={<><span data-nogreek>CISA</span> Known-Exploited (KEV)</>} style={{ marginTop: 10 }} />
          </>
        )}
        {kind === 'note' && (
          <>
            <div style={lab}>Note about this host</div>
            <textarea style={{ ...inp, minHeight: 120, resize: 'vertical' }} autoFocus value={text} onChange={e => setText(e.target.value)}
              placeholder="Observations, context, next steps…" />
          </>
        )}
        {(kind === 'tech' || kind === 'server' || kind === 'title') && (
          <>
            <div style={lab}>{kind === 'tech' ? 'Technology to add' : kind === 'server' ? 'Server banner' : 'Page title'}</div>
            <input style={inp} autoFocus value={val} onChange={e => setVal(e.target.value)}
              placeholder={kind === 'tech' ? 'e.g. WordPress' : kind === 'server' ? 'e.g. nginx/1.18' : 'e.g. Admin Login'} />
            {kind === 'title' && node.title && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 6 }}>Current: {node.title}</div>}
            {kind === 'server' && node.server && <div data-nogreek style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 6 }}>Current: {node.server}</div>}
          </>
        )}
        {kind === 'type' && (
          <>
            <div style={lab}>Site type (blank to clear)</div>
            <input style={inp} autoFocus list="dossier-site-types" value={typeVal} onChange={e => setTypeVal(e.target.value)}
              placeholder="e.g. Login Portal" />
            <datalist id="dossier-site-types">{SITE_TYPES.map(t => <option key={t} value={t} />)}</datalist>
          </>
        )}
        {kind === 'status' && (
          <div style={{ display: 'flex', gap: 10 }}>
            <div style={{ flex: 1 }}>
              <div style={lab}>Scheme</div>
              <select style={inp} value={scheme} onChange={e => setScheme(e.target.value === 'http' ? 'http' : 'https')}>
                <option value="https">https</option><option value="http">http</option>
              </select>
            </div>
            <div style={{ flex: 1 }}>
              <div style={lab}>HTTP status (blank to clear)</div>
              <input style={inp} type="number" placeholder="200" value={statusVal} onChange={e => setStatusVal(e.target.value)} />
            </div>
          </div>
        )}

        {err && <div style={{ color: 'var(--red)', fontSize: 'var(--text-sm)', marginTop: 8 }}>{err}</div>}
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 16 }}>
          <Button variant="secondary" size="sm" onClick={onClose}>Cancel</Button>
          <Button variant="primary" size="sm" disabled={busy || !canSave} onClick={save}>{busy ? 'Saving…' : 'Save'}</Button>
        </div>
    </Modal>
  );
}

// Per-finding severity colour comes from the shared severity module (single source of truth).

// One folded finding, rendered as a leading kind/severity chip + the finding text. The
// backend emits three shapes: "[sev] name" (nuclei/nikto), "path: /x" (exposed paths) and
// "content: /x" (ffuf/ferox hits). The chip is a single compact glyph (C/H/M/L/I for
// severities, P/W for path/web hits) so it barely eats horizontal space — the finding text
// gets the room it needs instead of wrapping a few characters per line.
const SEV_GLYPH: Record<string, string> = {
  critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I',
};
function FindingLine({ text }: { text: string }) {
  const sev = text.match(/^\[(critical|high|medium|low|info)\]\s*(.*)$/i);
  const kind = text.match(/^(path|content):\s*(.*)$/i);
  let label: string, glyph: string, color: string, body: ReactNode, bodyMono = false;
  if (sev) {
    label = sev[1].toLowerCase();
    glyph = SEV_GLYPH[label] ?? '•';
    color = severityColor(label);
    body = sev[2] || '—';
  } else if (kind) {
    const isPath = kind[1].toLowerCase() === 'path';
    label = isPath ? 'path' : 'web';
    glyph = isPath ? 'P' : 'W';
    color = 'var(--bronze-bright)';
    body = kind[2]; bodyMono = true;
  } else {
    label = 'note';
    glyph = '•';
    color = 'var(--text-muted)';
    body = text;
  }
  return (
    <div data-nogreek style={{ display: 'flex', alignItems: 'baseline', gap: 7 }}>
      <span title={label} style={{
        flexShrink: 0, boxSizing: 'border-box', width: 17, height: 17, textAlign: 'center',
        fontFamily: MONO, fontSize: 'var(--text-xs)', fontWeight: 700, lineHeight: '16px',
        letterSpacing: 0, borderRadius: 3, color,
        background: `color-mix(in srgb, ${color} 12%, transparent)`,
        border: `1px solid color-mix(in srgb, ${color} 38%, transparent)`,
      }}>{glyph}</span>
      <span style={{
        fontFamily: bodyMono ? MONO : undefined, fontSize: 'var(--text-sm)', lineHeight: 1.4,
        color: 'var(--text-secondary)', wordBreak: 'break-word', minWidth: 0,
      }}>{body}</span>
    </div>
  );
}

// Full pop-out of a host's findings, mirroring the Codex modal (shared <Modal>, portal, Esc /
// click-outside close). Groups findings_list by category — CVEs and other vulns (severity-sorted),
// exposed paths, content hits, notes — instead of the old inline tooltip/expander.
const _SEV_RANK = ['critical', 'high', 'medium', 'low', 'info'];
function FindingsModal({ node, onClose }: { node: FunnelNode; onClose: () => void }) {
  const list = node.findings_list ?? [];
  const cves: string[] = [], vulns: string[] = [], paths: string[] = [], content: string[] = [], notes: string[] = [];
  for (const t of list) {
    // Any bracketed severity token counts as a vuln/CVE — the backend can emit '[unknown]' (nuclei)
    // alongside the canonical five, so don't hard-code the list here or those land in Notes.
    const sev = t.match(/^\[([a-z]+)\]\s*(.*)$/i);
    const kind = t.match(/^(path|content):\s*(.*)$/i);
    if (sev) (/CVE-\d{4}-\d+/i.test(sev[2]) ? cves : vulns).push(t);
    else if (kind) (kind[1].toLowerCase() === 'path' ? paths : content).push(t);
    else notes.push(t);
  }
  // Rank by severity; an unrecognized token (e.g. 'unknown') sorts to the BOTTOM, not the top.
  const rank = (s: string) => { const i = _SEV_RANK.indexOf(s.toLowerCase()); return i < 0 ? _SEV_RANK.length : i; };
  const bySev = (a: string, b: string) =>
    rank(a.match(/^\[(\w+)\]/)?.[1] || 'info') - rank(b.match(/^\[(\w+)\]/)?.[1] || 'info');
  cves.sort(bySev); vulns.sort(bySev);
  const groups: [string, string[]][] = ([
    ['CVEs', cves], ['Vulnerabilities', vulns], ['Exposed paths', paths],
    ['Content hits', content], ['Notes', notes],
  ] as [string, string[]][]).filter(([, items]) => items.length);
  return (
    <Modal onClose={onClose} ariaLabel={`Findings for ${node.value}`} maxWidth={720}
      scroll padding="22px 26px 26px">
      <h3 data-nogreek style={{ margin: '0 0 4px', fontSize: 16, color: 'var(--red)', letterSpacing: '0.04em' }}>
        ◆ Findings: {node.value}
      </h3>
      <p data-nogreek style={{ margin: '0 0 16px', fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
        {list.length} finding{list.length === 1 ? '' : 's'} from Deep, per-host scans, Shodan &amp; version→CVE correlation.
      </p>
      {list.length === 0 ? (
        <p style={{ color: 'var(--text-muted)' }}>No finding detail recorded for this host.</p>
      ) : (
        <div style={{ display: 'grid', gap: 16 }}>
          {groups.map(([title, items]) => (
            <div key={title}>
              <div data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase',
                letterSpacing: '0.08em', color: 'var(--text-muted)', marginBottom: 7 }}>
                {title} <span style={{ opacity: 0.6 }}>({items.length})</span>
              </div>
              <div style={{ display: 'grid', gap: 6 }}>
                {items.map((f, i) => <FindingLine key={i} text={f} />)}
              </div>
            </div>
          ))}
        </div>
      )}
    </Modal>
  );
}

// Per-tool boolean switches shown as toggle chips above the Scan-panel command editor. Every flag
// here is documented in skills/<tool>.md, so flipping one never trips the command linter. Toggling
// a chip adds/removes the bare flag from the editable command string (value-carrying flags like
// -rl/-t stay in the text box). Keyed by the command's `tool`.
const SCAN_SWITCHES: Record<string, { flag: string; label: string; hint: string }[]> = {
  nuclei: [
    { flag: '-silent', label: 'silent', hint: 'results only, no banner/progress' },
    { flag: '-nc', label: 'no-color', hint: 'disable ANSI colour' },
    { flag: '-duc', label: 'no-update', hint: 'skip the template update check' },
    { flag: '-jsonl', label: 'jsonl', hint: 'JSON-lines output (parseable)' },
  ],
  ffuf: [
    { flag: '-r', label: 'follow-redirects', hint: 'follow 3xx redirects' },
    { flag: '-ac', label: 'auto-calibrate', hint: 'auto-filter soft-404 noise' },
  ],
  feroxbuster: [
    { flag: '--thorough', label: 'thorough', hint: 'link extraction + heuristics (louder)' },
    { flag: '--auto-bail', label: 'auto-bail', hint: 'stop on WAF/error storms' },
    { flag: '--no-recursion', label: 'no-recursion', hint: 'single flat pass' },
    { flag: '-r', label: 'follow-redirects', hint: 'follow 3xx redirects' },
    { flag: '-k', label: 'insecure-tls', hint: 'ignore TLS cert errors' },
  ],
  nikto: [
    { flag: '-nointeractive', label: 'non-interactive', hint: 'no prompts (unattended)' },
    { flag: '-no404', label: 'no-404-guess', hint: 'fewer false positives' },
    { flag: '-ssl', label: 'force-ssl', hint: 'force HTTPS' },
  ],
  wpscan: [
    { flag: '--random-user-agent', label: 'random-UA', hint: 'rotate the User-Agent' },
  ],
};

const scanHasFlag = (cmd: string, flag: string): boolean => cmd.split(/\s+/).includes(flag);
function scanToggleFlag(cmd: string, flag: string): string {
  const toks = cmd.trim().split(/\s+/).filter(Boolean);
  const i = toks.indexOf(flag);
  if (i >= 0) toks.splice(i, 1); else toks.push(flag);   // append boolean flags (order-independent)
  return toks.join(' ');
}

interface NodeRowProps {
  n: FunnelNode; engId: string;
  clusterCount?: number; clusterOpen?: boolean; onToggleCluster?: () => void;
  scanOpen?: boolean;
  onOpenScan?: (tool: string) => void;
  stepSelected?: boolean; onStepSelect?: (v: string, checked: boolean, shift: boolean) => void;
  stepRunning?: string;   // stage currently running on this host (per-host step run) — shows a spinner
  onAct: (v: string, a: 'eliminate' | 'select' | 'deselect') => void;
  onType: (v: string, siteType: string) => void;
  onFields: (v: string, fields: NodeFields) => void;
  onShot: (s: { file: string; host: string; tech: string[] }) => void;
  onInfo: (n: FunnelNode, kind: string) => void;
  onOpenDossier?: (tab: DossierTab) => void;   // open the click-through host codex (V1)
  enterIndex?: number;   // position in the list, for the first-paint stagger delay
}

// Memoised so a change to one row (or to the parent's per-render callback identities) doesn't
// re-render every other row. The parent hands fresh closures each render, so the comparator
// ignores function props and compares only the data props — every one is reflected in the
// immutable `n` node object (ref-swapped on change) or a primitive, so this stays correct.
const NodeRow = memo(function NodeRow({ n, engId, clusterCount = 0, clusterOpen = false, onToggleCluster, scanOpen = false, onOpenScan, stepSelected = false, onStepSelect, stepRunning, onAct, onType, onFields, onShot, onInfo, onOpenDossier, enterIndex = 0 }: NodeRowProps) {
  const scored = n.score != null;
  const [showFind, setShowFind] = useState(false);
  const cves = hostCves(n);

  // Clicking a blank part of the row opens the dossier (V1). Interactive controls and the
  // inline-edit cells opt out (a button/link/input/select, .af-editable, or [data-norow]), so a
  // row click never hijacks an edit, a checkbox, or the CVE badge's own tab-targeting click.
  const rowClick = (e: ReactMouseEvent) => {
    if (!onOpenDossier) return;
    const t = e.target as HTMLElement;
    if (t.closest('button, a, input, select, textarea, label, .af-editable, [data-norow]')) return;
    // don't hijack the click that ends a text-selection drag ON this row (mouseup fires a click);
    // a lingering selection elsewhere on the page must NOT block opening.
    const sel = window.getSelection?.();
    if (sel && !sel.isCollapsed && sel.toString().length > 0 && e.currentTarget.contains(sel.anchorNode)) return;
    onOpenDossier('overview');
  };
  // The row-click that opens the dossier is a MOUSE-only convenience: the <tr> is deliberately
  // NOT role=button/tabbable, because it holds real controls (checkbox, links, selects) that must
  // keep their own semantics and tab order. Keyboard/AT users open the dossier via those controls
  // (e.g. the always-present CVE badge), and every cell control is independently reachable.

  // Priority breakdown → native multi-line tooltip (like the funnel-rail tooltips).
  const priorityTitle = !scored
    ? 'Not scored yet. Priority is computed at the Fingerprint stage.'
    : [
        `${n.value}: ${n.score}/100`,
        ...(n.score_breakdown ?? []).map(b => `+${b.points} ${b.desc}`),
        'Informational: check the host (leftmost box) to promote it.',
      ].join('\n');

  return (
    <tr id={`hostrow-${n.value}`} className="af-row-in" onClick={rowClick}
      title={onOpenDossier ? 'Open host dossier' : undefined}
      style={{ borderTop: '1px solid var(--border)', verticalAlign: 'top',
      animationDelay: `${Math.min(enterIndex, 12) * 35}ms`,
      // When the Scan panel is open, wash the whole host row with the panel's own faint tint so the
      // two read as one expanded block: the tall detail cell forces a tall row, and the dead space
      // under the short left cells now reads as intentional padding instead of a watermark-lit void.
      ...(scanOpen
        ? { background: 'color-mix(in srgb, var(--bronze-bright) 4%, transparent)' }
        : stepSelected
          ? { background: 'color-mix(in srgb, var(--bronze-bright) 6%, transparent)' }
          : {}) }}>
      <td style={{ padding: '4px 4px 4px 8px', verticalAlign: 'top' }}>
        {/* onClick carries the shift key + the post-toggle checked state (checkbox flips before
            click fires), so shift-click can select a whole range. onChange is a no-op that keeps
            React's controlled input happy and still handles keyboard (Space) toggling. */}
        <input type="checkbox" checked={stepSelected}
          onClick={e => onStepSelect?.(n.value, (e.currentTarget as HTMLInputElement).checked, e.shiftKey)}
          onChange={() => { /* state handled in onClick */ }}
          aria-label={`Select ${n.value}`}
          title="Select this host. Promotes it (counts in Selected, included in Selected-scope exports, passes the Select stage) and targets it for the run-step bar. Shift-click another row to select the range." />
      </td>
      <td style={{ padding: '4px 8px', fontFamily: MONO, whiteSpace: 'nowrap' }}>
        <a className="af-hostlink" href={hostUrl(n)} target="_blank" rel="noopener noreferrer"
          title={`Open ${hostUrl(n)} in a new tab`}>{n.value}</a>
        {n.ntype === 'ip'
          ? <span style={{ color: 'var(--text-muted)', marginLeft: 4 }}>[ip]{n.ptr ? ` ${n.ptr}` : ''}</span>
          : n.ip && <span style={{ color: 'var(--text-muted)', marginLeft: 4 }}>({n.ip})</span>}
        {n.screenshot && (
          <button title="View screenshot" aria-label="View screenshot"
            onClick={() => onShot({ file: n.screenshot!, host: n.value, tech: n.technologies ?? [] })}
            style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
              width: 22, height: 20, marginLeft: 8, verticalAlign: '-5px', padding: 0, cursor: 'pointer',
              background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text-muted)' }}>
            {PIC_ICON}
          </button>
        )}
        {onOpenDossier && (
          <button data-norow title="Open host dossier" aria-label={`Open dossier for ${n.value}`}
            onClick={() => onOpenDossier('overview')}
            style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
              width: 22, height: 20, marginLeft: 8, verticalAlign: '-5px', padding: 0, cursor: 'pointer',
              background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text-muted)' }}>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="16.5" x2="13" y2="16.5"/></svg>
          </button>
        )}
        {clusterCount > 0 && onToggleCluster && (
          <button onClick={onToggleCluster}
            title={`${clusterCount} duplicate host(s) serving the same app, scanned once. Click to ${clusterOpen ? 'hide' : 'show'}.`}
            style={{ marginLeft: 8, padding: '1px 7px', fontFamily: MONO, fontSize: 'var(--text-xs)', cursor: 'pointer',
              background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)',
              color: 'var(--text-secondary)' }}>
            <Chevron open={clusterOpen} size={12} /> ×{clusterCount + 1}
          </button>
        )}
        {(n.ports?.length ?? 0) > 1 && (
          <span title={`Answers on ${n.ports!.length} web ports: ${n.ports!.map(p => p.port).join(', ')}. Each shown as a sub-row below`}
            style={{ marginLeft: 8, padding: '1px 7px', fontFamily: MONO, fontSize: 'var(--text-xs)',
              background: 'color-mix(in srgb, var(--bronze-bright) 14%, transparent)',
              border: '1px solid color-mix(in srgb, var(--bronze-bright) 40%, transparent)',
              borderRadius: 'var(--radius-sm)', color: 'var(--bronze-bright)' }}>
            {n.ports!.length} ports
          </span>
        )}
        {(n.scanned_tools?.length ?? 0) > 0 && (
          <div style={{ display: 'flex', gap: 4, marginTop: 4, flexWrap: 'wrap' }}>
            {n.scanned_tools!.map(t => {
              const cc = 'var(--bronze-bright)';   // uniform theme accent (was per-tool toolCat)
              return (
                <button key={t} data-nogreek onClick={() => onOpenScan?.(t)}
                  title={`View the ${t} scan output for this host`}
                  style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.03em', padding: '0 6px', height: 15,
                    lineHeight: '13px', borderRadius: 'var(--radius-sm)', cursor: 'pointer', color: cc,
                    background: `color-mix(in srgb, ${cc} 14%, transparent)`,
                    border: `1px solid color-mix(in srgb, ${cc} 40%, transparent)` }}>
                  {t}
                </button>
              );
            })}
          </div>
        )}
      </td>
      <td style={{ padding: '4px 8px', color: 'var(--text-secondary)', fontFamily: MONO, whiteSpace: 'nowrap' }}>
        {STAGE_LABEL[n.stage] ?? n.stage}
        {stepRunning && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 5, marginTop: 3,
            fontSize: 'var(--text-xs)', color: 'var(--bronze-bright)' }}>
            <span className="af-pulse-dot" style={{ width: 6, height: 6, borderRadius: '50%', flex: '0 0 auto' }} />
            {STAGE_LABEL[stepRunning] ?? stepRunning}…
          </div>
        )}
      </td>
      <td style={{ padding: '4px 8px', whiteSpace: 'nowrap' }}>
        <StatusCell n={n} onFields={onFields} />
      </td>
      <td data-nogreek style={{ padding: '4px 8px', color: 'var(--text-secondary)' }}>
        {/* Just the title / server line — the Shodan chips and per-row "+ add info" moved off the
            row to keep it clean; the Shodan data still shows in the host dossier (Ports / CVEs). */}
        <TitleServerTech n={n} onFields={onFields} />
      </td>
      <td style={{ padding: '4px 8px', whiteSpace: 'nowrap' }}>
        <SiteTypeSelect value={n.operator_type ?? ''} onChange={v => onType(n.value, v)} />
        {n.ai_type && !(n.operator_type ?? '').trim() && (
          <div title={`Hannibal's auto-classification: ${Math.round(n.ai_type.confidence * 100)}% confident.`
            + (n.ai_type.applied ? ' Applied: nudges Priority.' : ' Below the confidence bar, a suggestion only.')
            + ' Pick a type above to override.'}
            style={{ marginTop: 4, fontFamily: MONO, fontSize: 'var(--text-xs)', display: 'flex', alignItems: 'center',
              gap: 5, cursor: 'default', color: n.ai_type.applied ? 'var(--bronze-bright)' : 'var(--text-muted)' }}>
            <span style={{ letterSpacing: '0.04em' }}>✦ {n.ai_type.type}</span>
            <span style={{ color: 'var(--text-muted)' }}>
              {Math.round(n.ai_type.confidence * 100)}%{n.ai_type.applied ? '' : ' · low'}
            </span>
          </div>
        )}
      </td>
      <td style={{ padding: '4px 8px', whiteSpace: 'nowrap', verticalAlign: 'top' }} title={priorityTitle}>
        <MetricBox value={scored ? n.score : '—'} label="PRI"
          color={scored ? scoreColor(n.score!) : 'var(--text-muted)'} active={scored}
          fill={scored ? n.score! / 100 : undefined} />
      </td>
      <td style={{ padding: '4px 8px', verticalAlign: 'top' }}>
        <MetricBox value={n.findings ?? 0} label="FIND" color="var(--red)" active={!!n.findings}
          title={n.findings ? 'Open the full findings for this host' : 'No findings yet'}
          onClick={n.findings ? () => setShowFind(true) : undefined} />
        {showFind && <FindingsModal node={n} onClose={() => setShowFind(false)} />}
      </td>
      <td style={{ padding: '4px 8px', whiteSpace: 'nowrap', verticalAlign: 'top' }}>
        <CveBadge cves={cves} onOpen={() => onOpenDossier?.('cves')} />
      </td>
    </tr>
  );
}, (a, b) =>
  a.n === b.n && a.engId === b.engId
  && a.clusterCount === b.clusterCount && a.clusterOpen === b.clusterOpen
  && a.scanOpen === b.scanOpen && a.stepSelected === b.stepSelected
  && a.stepRunning === b.stepRunning && a.enterIndex === b.enterIndex);

// Streaming output for one scan command: appended chunks + a running flag. `blocked`
// marks a scope/authorization refusal so the pre reads as a stopped state, not a run.
interface ScanOutput { lines: string[]; running: boolean; blocked?: boolean; }

// Per-host Scan panel — the expanded detail row under a host. Loads template-filled scan
// command lines (nuclei / ffuf / feroxbuster / nikto / nmap + a tech-based one), each editable
// and runnable inline (streamed via runCommandStream, same executor as the Command tab). The
// AI Regenerate button re-tailors the whole set to this host. Independent of the funnel run-lock.
// The Select box's per-tool scan tallies: 6 rows (5 named tools + "other"), each a live count of
// alive hosts scanned; click a row to list those hosts, click a host to jump to its table row.
function ScanSummary({ summary, onJump }: { summary: Record<string, string[]>; onJump: (v: string) => void }) {
  const [open, setOpen] = useState('');
  const TILES: { id: string; label: string }[] = [
    { id: 'nuclei', label: 'nuclei' }, { id: 'ffuf', label: 'ffuf' },
    { id: 'feroxbuster', label: 'ferox' }, { id: 'nikto', label: 'nikto' },
    { id: 'nmap', label: 'nmap' }, { id: 'other', label: 'other' },
  ];
  const openHosts = open ? (summary[open] ?? []) : [];
  return (
    <div style={{ marginTop: 6, minWidth: 174 }}>
      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: MONO, letterSpacing: '0.08em', marginBottom: 4 }}>SCANS</div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 5 }}>
        {TILES.map(({ id, label }) => {
          const hosts = summary[id] ?? [];
          const cc = 'var(--bronze-bright)';   // uniform accent across all scan tiles (was per-tool toolCat)
          const has = hosts.length > 0;
          const isOpen = open === id;
          return (
            <button key={id} onClick={() => setOpen(isOpen ? '' : (has ? id : ''))} disabled={!has}
              title={has ? `${hosts.length} host(s) scanned with ${label}. Click for the list` : `no ${label} scans yet`}
              style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2,
                padding: '8px 4px', borderRadius: 7, cursor: has ? 'pointer' : 'default',
                background: isOpen ? `color-mix(in srgb, ${cc} 12%, var(--bg-surface))` : 'var(--bg-surface)',
                border: `1px solid ${isOpen ? cc : 'var(--border)'}`,
                opacity: has ? 1 : 0.45 }}>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 16, lineHeight: 1.1,
                color: has ? cc : 'var(--text-muted)', fontVariantNumeric: 'tabular-nums' }}>{hosts.length}</span>
              <span style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase', letterSpacing: '0.03em',
                color: 'var(--text-muted)' }}>{label}</span>
            </button>
          );
        })}
      </div>
      {open && openHosts.length > 0 && (
        <div style={{ display: 'grid', gap: 1, marginTop: 5, padding: '4px 5px', borderRadius: 5,
          background: 'var(--bg-black)', border: '1px solid var(--border)' }}>
          {openHosts.map(h => (
            <button key={h} data-nogreek onClick={() => onJump(h)} title={`Jump to ${h}`}
              style={{ textAlign: 'left', fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '1px 4px', borderRadius: 3,
                background: 'transparent', border: 'none', cursor: 'pointer', color: 'var(--text-secondary)',
                whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {h}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function ScanPanel({ n, engId, onChanged, initialTool, onShot }: {
  n: FunnelNode; engId: string; onChanged?: () => void; initialTool?: string;
  onShot?: (s: { file: string; host: string; tech: string[]; status?: number | null }) => void;
}) {
  const [cmds, setCmds] = useState<HostScanCommand[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState('');
  const [regenIds, setRegenIds] = useState<Set<string>>(new Set());   // command ids currently AI-tailoring
  // Edited command text + streaming output, both keyed by `${n.value}-${cmd.id}`.
  const [values, setValues] = useState<Map<string, string>>(new Map());
  const [outputs, setOutputs] = useState<Map<string, ScanOutput>>(new Map());
  const [sudoReq, setSudoReq] = useState<{ key: string; command: string; tool?: string; nmap?: boolean } | null>(null);
  const abortsRef = useRef<Map<string, { abort: () => void }>>(new Map());
  const [selected, setSelected] = useState<string>(initialTool ?? '');   // focused tool id (rail selection)
  // "Screenshot discovered pages" (ffuf/feroxbuster): which response codes to shoot + in-flight flag.
  const [shotCodes, setShotCodes] = useState<Set<number>>(new Set([200, 301, 302]));
  const [shotting, setShotting] = useState(false);
  const [fuzzShots, setFuzzShots] = useState<FuzzShot[]>(n.fuzz_shots ?? []);
  useEffect(() => { setFuzzShots(n.fuzz_shots ?? []); }, [n.value, n.fuzz_shots]);

  const keyOf = (id: string) => `${n.value}-${id}`;

  // Seed edited-command values from a freshly loaded/regenerated command set.
  const seedValues = useCallback((list: HostScanCommand[]) => {
    setValues(prev => {
      const next = new Map(prev);
      for (const c of list) next.set(keyOf(c.id), c.command);
      return next;
    });
  }, [n.value]);

  // Load templates on first expand (this component only mounts once expanded).
  useEffect(() => {
    let live = true;
    setLoading(true); setErr('');
    getHostScanCommands(engId, n.value)
      .then(res => { if (!live) return; setCmds(res.commands); seedValues(res.commands); })
      .catch(e => { if (live) setErr(e instanceof Error ? e.message : String(e)); })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [engId, n.value, seedValues]);

  // Abort any in-flight runs when the panel collapses (unmounts).
  useEffect(() => () => { abortsRef.current.forEach(c => c.abort()); abortsRef.current.clear(); }, []);

  // Opened from a host-row tag: focus that tool and load its stored output into the console.
  useEffect(() => {
    if (!initialTool) return;
    setSelected(initialTool);
    getScanResult(engId, n.value, initialTool)
      .then(r => setOutputs(prev => new Map(prev).set(`${n.value}-${initialTool}`, { lines: [r.output], running: false })))
      .catch(() => { /* no stored output */ });
  }, [initialTool, engId, n.value]);

  async function runCmd(key: string, command: string, sudoPassword?: string, tool?: string) {
    const cmd = command.trim();
    if (!cmd) return;
    abortsRef.current.get(key)?.abort();
    const abort = new AbortController();
    abortsRef.current.set(key, abort);
    setOutputs(prev => new Map(prev).set(key, { lines: [], running: true }));

    const acc: string[] = [];
    let completed = false;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    try {
      const res = await runCommandStream(engId, cmd, 'active-panel', '', abort.signal, sudoPassword);
      if (!res.body) return;
      reader = res.body.getReader();
      const dec = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done) { completed = true; break; }
        if (abort.signal.aborted) break;
        const text = dec.decode(value);
        // Privileged command — pop the sudo modal, then re-run this same block with the password.
        if (text.includes('[SUDO_REQUIRED]')) {
          setOutputs(prev => {
            const cur = prev.get(key) ?? { lines: [], running: true };
            return new Map(prev).set(key, { ...cur, lines: [...cur.lines, '▲ awaiting sudo password…\n'] });
          });
          setSudoReq({ key, command: cmd, tool });
          break;
        }
        if (text.includes('[BLOCKED]')) {
          setOutputs(prev => new Map(prev).set(key, { lines: [text], running: false, blocked: true }));
          break;
        }
        acc.push(text);
        setOutputs(prev => {
          const cur = prev.get(key) ?? { lines: [], running: true };
          return new Map(prev).set(key, { ...cur, lines: [...cur.lines, text] });
        });
      }
    } catch (e) {
      if ((e as Error).name === 'AbortError') return;
      setOutputs(prev => {
        const cur = prev.get(key) ?? { lines: [], running: false };
        return new Map(prev).set(key, { ...cur, lines: [...cur.lines, `[ERROR] ${e}`] });
      });
    } finally {
      try { reader?.releaseLock(); } catch { /* already released */ }
      setOutputs(prev => {
        const cur = prev.get(key);
        if (!cur) return prev;
        return new Map(prev).set(key, { ...cur, running: false });
      });
    }
    // A normally-finished run (EOF, not aborted/sudo/blocked) is recorded on the host so the
    // row tags + Select-box counters pick it up.
    if (completed && tool) {
      const output = acc.join('');
      const m = output.match(/\[exit code:\s*(-?\d+)\]/);
      try {
        await recordScanResult(engId, n.value, {
          tool: tool.toLowerCase(), command: cmd, output, exit_code: m ? parseInt(m[1], 10) : null,
        });
        onChanged?.();
      } catch { /* non-fatal */ }
    }
  }

  // nmap is special: the two-phase privileged scan (nmap_deep_scan) via its own SSE endpoint,
  // which persists structured results + records the run server-side. Not an editable command.
  function runNmap(key: string, sudoPassword?: string, protocols = 'tcp') {
    abortsRef.current.get(key)?.abort();
    setOutputs(prev => new Map(prev).set(key, { lines: [], running: true }));
    const abort = nmapScanHost(engId, n.value, ev => {
      const t = ev.type as string;
      if (t === 'sudo_required') {
        setOutputs(prev => {
          const cur = prev.get(key) ?? { lines: [], running: true };
          return new Map(prev).set(key, { ...cur, lines: [...cur.lines, `▲ ${(ev.message as string) ?? 'sudo password required'}\n`] });
        });
        setSudoReq({ key, command: 'nmap (two-phase privileged scan)', nmap: true });
      } else if (t === 'output') {
        setOutputs(prev => {
          const cur = prev.get(key) ?? { lines: [], running: true };
          return new Map(prev).set(key, { ...cur, lines: [...cur.lines, String(ev.text ?? '')] });
        });
      } else if (t === 'error') {
        setOutputs(prev => {
          const cur = prev.get(key) ?? { lines: [], running: false };
          return new Map(prev).set(key, { ...cur, lines: [...cur.lines, `[ERROR] ${ev.error}\n`], running: false });
        });
      } else if (t === 'done') {
        setOutputs(prev => {
          const cur = prev.get(key);
          return cur ? new Map(prev).set(key, { ...cur, running: false }) : prev;
        });
        onChanged?.();
      }
    }, { protocols, sudoPassword });
    abortsRef.current.set(key, { abort });
  }

  function cancelCmd(key: string) {
    abortsRef.current.get(key)?.abort();
    abortsRef.current.delete(key);
    setOutputs(prev => {
      const cur = prev.get(key);
      if (!cur) return prev;
      return new Map(prev).set(key, { ...cur, running: false, lines: [...cur.lines, '\n■ Halted.\n'] });
    });
  }

  // Per-row ✦: AI-tailor ONE command, seeded with the operator's current text, and swap just
  // that row in place. Regenerating a single command is far faster than the whole set.
  async function regenerateOne(id: string) {
    const cur = values.get(keyOf(id)) ?? cmds?.find(c => c.id === id)?.command ?? '';
    setRegenIds(prev => new Set(prev).add(id)); setErr('');
    try {
      const res = await regenerateHostScanCommands(engId, n.value, id, cur);
      const fresh = res.commands.find(c => c.id === id) ?? res.commands[0];
      if (fresh) {
        setCmds(prev => (prev ? prev.map(c => (c.id === id ? fresh : c)) : prev));
        setValues(prev => new Map(prev).set(keyOf(id), fresh.command));
      }
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setRegenIds(prev => { const nx = new Set(prev); nx.delete(id); return nx; }); }
  }

  // The focused tool: the rail's selection, falling back to the first command.
  const active = cmds?.find(c => c.id === selected) ?? cmds?.[0] ?? null;
  const aKey = active ? keyOf(active.id) : '';
  const aVal = active ? (values.get(aKey) ?? active.command) : '';
  const aOut = active ? outputs.get(aKey) : undefined;
  const aRunning = aOut?.running ?? false;
  const aRegen = active ? regenIds.has(active.id) : false;
  const cat = 'var(--bronze-bright)';   // uniform theme accent for the scan panel (was per-tool catOf)
  const isNmap = active?.id === 'nmap';   // the two-phase privileged scan — not an editable command
  const isFuzz = active?.id === 'ffuf' || active?.id === 'feroxbuster';   // content discovery → screenshottable

  const captureHits = useCallback(async () => {
    if (!active || !isFuzz || shotting) return;
    const codes = [...shotCodes];
    if (!codes.length) { toast.error('Pick at least one response code to screenshot.'); return; }
    setShotting(true);
    const t = toast.info(`Screenshotting ${active.id} pages (${codes.join('/')})…`, { ttl: 0 });
    try {
      const res = await screenshotHits(engId, n.value, active.id as 'ffuf' | 'feroxbuster', codes);
      setFuzzShots(res.fuzz_shots ?? []);
      onChanged?.();
      if (!res.installed) updateToast(t, { kind: 'error', msg: 'gowitness is not installed on this host.', ttl: 7000 });
      else if (res.captured === 0) updateToast(t, { kind: 'info', msg: res.message ?? 'No pages matched those codes.', ttl: 7000 });
      else updateToast(t, { kind: 'success', msg: `Captured ${res.captured}${res.requested > res.captured ? ` of ${res.requested}` : ''} page screenshot(s).`, ttl: 7000 });
    } catch (e) {
      updateToast(t, { kind: 'error', msg: `Screenshot failed: ${e instanceof Error ? e.message : String(e)}`, ttl: 8000 });
    } finally { setShotting(false); }
  }, [active, isFuzz, shotting, shotCodes, engId, n.value, onChanged]);

  return (
    <div style={{ background: 'color-mix(in srgb, var(--bronze-bright) 4%, transparent)',
      borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)',
      padding: '10px 16px 14px 26px', display: 'flex', flexDirection: 'column', gap: 10,
      // Pin the panel to the left edge so it stays in view while the wide host table scrolls
      // horizontally, and cap it to the visible area so its content never drifts off-screen.
      position: 'sticky', left: 0, maxWidth: '100vw', boxSizing: 'border-box' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
          Scan <b style={{ color: 'var(--text-primary)' }}>{n.value}</b>
        </span>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
          · pick a tool · ✦ AI tailors it to this host
        </span>
      </div>

      {loading && <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>Loading commands…</div>}
      {err && <div className="notif info" style={{ margin: 0 }}>Scan commands: {err}</div>}
      {!loading && !err && cmds && cmds.length === 0 && (
        <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>No scan commands available for this host.</div>
      )}

      {active && (
        <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)',
          background: 'var(--bg-black)', overflow: 'hidden' }}>

          {/* Tool rail — one tab per command, category-tinted; click to focus. */}
          <div style={{ display: 'flex', gap: 6, padding: '8px 10px', overflowX: 'auto',
            borderBottom: '1px solid var(--border)' }}>
            {cmds!.map(c => {
              const cc = 'var(--bronze-bright)';   // uniform theme accent (was per-tool catOf)
              const on = c.id === active.id;
              const cRun = outputs.get(keyOf(c.id))?.running ?? false;
              const cWarn = (c.warnings?.length ?? 0) > 0;
              return (
                <button key={c.id} onClick={() => setSelected(c.id)} title={c.note}
                  style={{ flex: 'none', display: 'flex', alignItems: 'center', gap: 7,
                    fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.06em', textTransform: 'uppercase',
                    padding: '5px 11px', borderRadius: 7, cursor: 'pointer',
                    color: on ? 'var(--text-primary)' : 'var(--text-secondary)',
                    background: on ? `color-mix(in srgb, ${cc} 15%, transparent)` : 'var(--bg-surface)',
                    border: `1px solid ${on ? `color-mix(in srgb, ${cc} 50%, transparent)` : 'var(--border)'}` }}>
                  <span style={{ width: 7, height: 7, borderRadius: '50%', flex: 'none', background: cc,
                    boxShadow: cRun ? `0 0 0 3px color-mix(in srgb, ${cc} 30%, transparent)` : 'none' }} />
                  {c.tool}
                  {c.id === 'tech' && <span data-nogreek style={{ fontSize: 'var(--text-xs)', color: cc, letterSpacing: 0,
                    background: `color-mix(in srgb, ${cc} 16%, transparent)`, borderRadius: 'var(--radius-sm)', padding: '0 5px' }}>tech</span>}
                  {cWarn && <span style={{ color: 'var(--yellow)' }}>⚠</span>}
                </button>
              );
            })}
          </div>

          {/* Focused editor + console for the selected tool. */}
          <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', letterSpacing: '0.08em',
                textTransform: 'uppercase', color: cat, fontWeight: 600 }}>{active.tool}</span>
              {active.note && <span data-nogreek style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>{active.note}</span>}
              <div style={{ marginLeft: 'auto', display: 'flex', gap: 6, flex: 'none' }}>
                {!isNmap && (
                  <button onClick={() => regenerateOne(active.id)} disabled={aRegen || aRunning}
                    title="AI-tailor this command to the host's stack, ports and site type"
                    style={{ background: 'transparent',
                      border: `1px solid ${aRegen ? 'var(--border)' : 'rgba(var(--bronze-rgb),0.4)'}`,
                      color: aRegen ? 'var(--text-muted)' : 'var(--bronze-bright)', borderRadius: 5,
                      padding: '3px 11px', display: 'inline-flex', alignItems: 'center', gap: 6,
                      cursor: aRegen ? 'progress' : (aRunning ? 'not-allowed' : 'pointer'),
                      opacity: aRunning && !aRegen ? 0.6 : 1,
                      fontSize: 'var(--text-sm)', fontFamily: MONO, letterSpacing: '0.04em' }}>
                    {aRegen
                      ? <>Tailoring<span className="thinking-dots thinking-dots--sm"><span className="dot" /><span className="dot" /><span className="dot" /></span></>
                      : '✦ AI tailor'}
                  </button>
                )}
                {aRunning
                  ? <button onClick={() => cancelCmd(aKey)}
                      style={{ background: 'color-mix(in srgb, var(--red) 15%, transparent)',
                        border: '1px solid color-mix(in srgb, var(--red) 50%, transparent)', color: 'var(--red)',
                        borderRadius: 5, padding: '3px 12px', cursor: 'pointer', fontSize: 'var(--text-sm)', fontFamily: MONO,
                        letterSpacing: '0.04em' }}>■ Halt</button>
                  : <button onClick={() => (isNmap ? runNmap(aKey) : runCmd(aKey, aVal, undefined, active.tool))} disabled={aRegen}
                      style={{ background: 'rgba(var(--bronze-rgb),0.2)',
                        border: '1px solid rgba(var(--bronze-rgb),0.5)', color: 'var(--bronze-bright)',
                        borderRadius: 5, padding: '3px 14px', cursor: aRegen ? 'not-allowed' : 'pointer',
                        fontSize: 'var(--text-sm)', fontFamily: MONO, letterSpacing: '0.04em' }}>▶ Run</button>}
              </div>
            </div>

            {isNmap ? (
              <div data-nogreek style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', lineHeight: 1.6, padding: '10px 12px',
                color: 'var(--text-secondary)', background: 'rgba(0,0,0,0.28)', border: '1px solid var(--border)',
                borderRadius: 6, display: 'flex', flexDirection: 'column', gap: 9 }}>
                <span>Two-phase privileged nmap. Ports and pacing are chosen per host from the stealth profile; requires sudo.</span>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', gap: 8, whiteSpace: 'pre-wrap' }}>
                    <span style={{ color: 'var(--text-muted)', flex: 'none' }}>① discover</span>
                    <span style={{ color: 'var(--text-primary)' }}>nmap -sS -n -Pn --open -p &lt;curated ports&gt; {n.value} -oX -</span>
                  </div>
                  <div style={{ display: 'flex', gap: 8, whiteSpace: 'pre-wrap' }}>
                    <span style={{ color: 'var(--text-muted)', flex: 'none' }}>② deep&nbsp;&nbsp;&nbsp;&nbsp;</span>
                    <span style={{ color: 'var(--text-primary)' }}>nmap -sS -sV -O -n -Pn --script "default or (safe and vuln)" -p &lt;open ports&gt; {n.value} -oX -</span>
                  </div>
                </div>
                <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}>
                  Phase 2 runs -sV -O + NSE on only the ports phase 1 found open (adds -sU when UDP is selected). Structured results (open ports, OS) fold straight into the row.
                </span>
              </div>
            ) : (
              <>
                {(SCAN_SWITCHES[active.tool]?.length ?? 0) > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                    <span data-nogreek title="Toggle a flag on/off. It's added to or removed from the command below"
                      style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', textTransform: 'uppercase',
                        letterSpacing: '0.07em', color: 'var(--text-muted)', marginRight: 2 }}>switches</span>
                    {SCAN_SWITCHES[active.tool].map(sw => {
                      const on = scanHasFlag(aVal, sw.flag);
                      return (
                        <button key={sw.flag} data-nogreek disabled={aRunning}
                          onClick={() => setValues(prev => new Map(prev).set(aKey, scanToggleFlag(aVal, sw.flag)))}
                          title={`${sw.flag}: ${sw.hint}`}
                          style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.02em',
                            cursor: aRunning ? 'not-allowed' : 'pointer', padding: '2px 9px', borderRadius: 'var(--radius-sm)',
                            color: on ? 'var(--bronze-bright)' : 'var(--text-secondary)',
                            background: on ? 'color-mix(in srgb, var(--bronze-bright) 16%, transparent)' : 'transparent',
                            border: `1px solid ${on ? 'color-mix(in srgb, var(--bronze-bright) 55%, transparent)' : 'var(--border)'}` }}>
                          {on ? '● ' : '○ '}{sw.label}
                        </button>
                      );
                    })}
                  </div>
                )}
                <textarea data-nogreek value={aVal}
                  onChange={e => setValues(prev => new Map(prev).set(aKey, e.target.value))}
                  rows={Math.max(2, aVal.split('\n').length)} spellCheck={false}
                  style={{ display: 'block', width: '100%', margin: 0, fontSize: 'var(--text-base)', lineHeight: 1.6,
                    fontFamily: MONO, padding: '10px 12px', color: 'var(--text-primary)',
                    background: 'rgba(0,0,0,0.28)', border: '1px solid var(--border)', borderRadius: 6,
                    resize: 'vertical', outline: 'none', boxSizing: 'border-box' }} />
              </>
            )}

            {(active.warnings?.length ?? 0) > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2,
                fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--yellow)' }}>
                {active.warnings!.map((w, j) => <div key={j} data-nogreek>⚠ {w}</div>)}
              </div>
            )}

            {aOut && (
              <div style={{ border: '1px solid var(--border)', borderRadius: 6, overflow: 'hidden' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '5px 12px',
                  background: 'var(--bg-surface)', borderBottom: '1px solid var(--border)',
                  fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.06em', textTransform: 'uppercase',
                  color: 'var(--text-muted)' }}>
                  <span style={{ width: 6, height: 6, borderRadius: '50%',
                    background: aRunning ? 'var(--green)' : 'var(--text-muted)' }} />
                  output · <span data-nogreek style={{ letterSpacing: 0 }}>{active.tool}</span>
                </div>
                <pre data-nogreek className={`terminal-output ${aOut.blocked ? 'output-blocked' : ''}`}
                  style={{ margin: 0, maxHeight: 260, overflowY: 'auto', whiteSpace: 'pre-wrap',
                    fontSize: 'var(--text-sm)', padding: '8px 12px', background: 'rgba(0,0,0,0.3)' }}>
                  {aRunning && !aOut.lines.length && '↻ Starting…\n'}
                  {aOut.lines.join('')}
                  {aRunning && aOut.lines.length > 0 && ' ↻'}
                </pre>
              </div>
            )}

            {isFuzz && active && (() => {
              const hits = (active.id === 'ffuf' ? n.fuzz : n.ferox) ?? [];
              const codeCount = (c: number) => hits.filter(h => h.status === c).length;
              const selCount = hits.filter(h => h.status != null && shotCodes.has(h.status)).length;
              return (
                <div style={{ marginTop: 12, border: '1px solid color-mix(in srgb, var(--accent) 45%, var(--border))',
                  borderRadius: 6, background: 'color-mix(in srgb, var(--accent) 7%, transparent)', padding: '10px 12px' }}>
                  <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.12em', textTransform: 'uppercase',
                    color: 'var(--accent)', marginBottom: 8 }}>◉ Screenshot discovered pages</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                    {[200, 301, 302, 401, 403].map(code => {
                      const on = shotCodes.has(code);
                      const cnt = codeCount(code);
                      return (
                        <button key={code} type="button" aria-pressed={on} data-nogreek
                          onClick={() => setShotCodes(s => { const x = new Set(s); x.has(code) ? x.delete(code) : x.add(code); return x; })}
                          title={`${cnt} hit(s) returned ${code}`}
                          style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', padding: '4px 10px', borderRadius: 5, cursor: 'pointer',
                            border: `1px solid ${on ? 'var(--accent)' : 'var(--border)'}`,
                            background: on ? 'color-mix(in srgb, var(--accent) 14%, transparent)' : 'var(--bg-surface)',
                            color: on ? 'var(--text-primary)' : 'var(--text-muted)' }}>
                          {on ? '✓ ' : ''}{code}<span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}> ·{cnt}</span>
                        </button>
                      );
                    })}
                    <Button onClick={captureHits} disabled={shotting || !selCount} style={{ marginLeft: 'auto' }}
                      title={selCount ? `Screenshot ${selCount} discovered page(s)` : 'No discovered pages match the selected codes'}>
                      {shotting ? '◉ Capturing…' : `◉ Capture ${selCount} page${selCount === 1 ? '' : 's'}`}
                    </Button>
                  </div>
                  {fuzzShots.length > 0 && (
                    <div style={{ marginTop: 10, display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(140px, 1fr))', gap: 8 }}>
                      {fuzzShots.map((s, i) => (
                        <button key={s.file + i} type="button" data-nogreek
                          onClick={() => onShot?.({ file: s.file, host: s.url || s.file, tech: [], status: s.status })}
                          title={`Open ${s.url || s.file}${s.status ? ` (${s.status})` : ''}`}
                          style={{ display: 'block', textAlign: 'left', padding: 0, cursor: 'zoom-in',
                            border: '1px solid var(--border)', borderRadius: 6, overflow: 'hidden', background: 'var(--bg-black)' }}>
                          <img src={screenshotUrl(engId, s.file)} alt={s.url || s.file} loading="lazy"
                            style={{ width: '100%', height: 90, objectFit: 'cover', objectPosition: 'top', display: 'block', background: 'var(--bg-black)' }} />
                          <div style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', padding: '4px 6px',
                            whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {s.status ? `${s.status} ` : ''}{(s.url || '').replace(/^https?:\/\/[^/]+/, '') || s.file}
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })()}
          </div>
        </div>
      )}

      {sudoReq && (
        <SudoModal
          command={sudoReq.command}
          onSubmit={pw => { const s = sudoReq; setSudoReq(null); if (s.nmap) runNmap(s.key, pw); else runCmd(s.key, s.command, pw, s.tool); }}
          onCancel={() => setSudoReq(null)} />
      )}
    </div>
  );
}
