import { useState, useRef, useEffect, useSyncExternalStore, Fragment, type CSSProperties } from 'react';
import type { Engagement } from '../types';
import { toast } from '../toast';
import { copyText } from '../clipboard';
import { bumpBadge } from '../tabBadges';
import { chime } from '../chime';
import {
  subscribeScans, getSlot, beginScan, updateSlot, appendLog, setStop, stopScan as mgrStopScan,
  type OsintMode, type LogLine, type NextStep, type FindingEvent, type ScanParams,
} from '../scanManager';
import DnsMap, { type DnsGraph } from './DnsMap';
import SubtabIcon, { type SubIconName } from './SubtabIcon';
import { safeHref } from '../safeUrl';
import {
  streamOsint, fetchDorks, runDorks, type DorkRun, type DorkEngine, verifyDorks, type DorkVerifyResult,
  breachLookup, fetchOsintDiff, type OsintDiff,
  captureScreenshots, fetchScreenshots, screenshotUrl, type Screenshot,
  saveOsintFinding, runCommandStream,
  fetchTheHarvesterSources, type TheHarvesterSource,
  mitreUrl, fetchOsintApiStatus, runBreachCheck, type BreachCheckResult,
} from '../api';
import { SudoModal } from './SudoModal';
import { mergeBreachEmailSelection, type BreachEmailSeed } from '../breachSelection';
import { Alert, Button, Card, Modal, Toggle } from './ui';
import { AttributionPanel } from './AttributionPanel';
import { AsnExpandPanel } from './AsnExpandPanel';
import { useAppEvent } from '../appEvents';

interface Props { engagement: Engagement | null; }
type Tab = 'recon' | 'attrib' | 'asn' | 'screens' | 'dorks' | 'breach';
interface Dork { category: string; query: string; description: string; search_url: string; }

// Data-dense checks that render as structured blocks instead of a text dump.
const STRUCTURED_CHECKS = new Set(['cert_transparency', 'port_scan', 'dns_graph']);

const SECTION: CSSProperties = { background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', padding: 'var(--space-3)' };
const LABEL: CSSProperties = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple)', marginBottom: 'var(--space-2)', letterSpacing: '0.08em' };
// Screenshot thumbnail sizes — column min-width + image height per option.
type ShotSize = 'S' | 'M' | 'L';
const SHOT_SIZES: Record<ShotSize, { col: number; h: number }> = {
  S: { col: 132, h: 94 }, M: { col: 210, h: 150 }, L: { col: 340, h: 250 },
};
const CHIP: CSSProperties = { background: 'rgba(var(--purple-rgb),0.08)', border: '1px solid var(--purple-dim)', color: 'var(--purple-bright)', fontSize: 'var(--text-sm)', padding: 'var(--space-1) var(--space-2)', borderRadius: 'var(--radius-xs)', cursor: 'pointer', fontFamily: 'var(--font-mono)', textDecoration: 'none', display: 'inline-block' };
const CARD: CSSProperties = { background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)', padding: 'var(--space-2) var(--space-2-5)' };
const DEFAULT_DORK_CATS: Record<string, string> = {
  documents: 'Document Discovery', classified: 'Confidential / Classified Markings',
  pii_markings: 'PII / HR-Sensitive Data',
  files: 'Config & Secret Files', admin: 'Admin & Login Pages', config: 'Config & Exposed Files',
  cameras: 'Exposed Cameras', databases: 'Exposed Databases', email_harvest: 'Email Harvesting',
  subdomains: 'Subdomain Discovery', vulnerabilities: 'Error & Debug Pages', social: 'Social Media Presence',
  php_params: 'PHP Endpoints (params)', api: 'API Endpoints', api_docs: 'API Docs & Swagger',
  inurl_keywords: 'High-Signal Path Keywords', test_envs: 'Test / Staging Environments',
  file_upload: 'File Upload Endpoints',
  params_sqli: 'SQLi-Prone Parameters', params_xss: 'XSS-Prone Parameters',
  params_redirect: 'Open-Redirect Parameters', params_ssrf: 'SSRF-Prone Parameters',
  params_lfi: 'LFI-Prone Parameters', params_rce: 'RCE-Prone Parameters',
  params_sensitive: 'Sensitive Parameters (PII)', aem: 'Adobe Experience Manager',
  code_leaks: 'Code & Paste Leaks', cloud_storage: 'Cloud Storage Buckets',
  artifacts: 'Artifact & Backend Services', disclosures: 'Public Disclosures & Bounty',
};
const LOG_COLOR: Record<string, string> = { progress: 'var(--text-muted)', finding: 'var(--purple-bright)', error: 'var(--red)', info: 'var(--green)' };

const LinkChip = ({ href, label }: { href: string; label: string }) =>
  <a href={safeHref(href)} target="_blank" rel="noopener noreferrer" style={CHIP}>{label}</a>;
const str = (v: unknown) => (v == null ? '' : String(v));
const toggle = <T,>(prev: Set<T>, v: T) => { const s = new Set(prev); s.has(v) ? s.delete(v) : s.add(v); return s; };

// Best-effort hash-type identification from a hash string's shape.
function identifyHash(raw: string): string {
  const h = (raw || '').trim();
  if (!h) return '';
  if (/^\$2[aby]\$/.test(h)) return 'bcrypt';
  if (/^\$1\$/.test(h)) return 'md5crypt';
  if (/^\$5\$/.test(h)) return 'sha256crypt';
  if (/^\$6\$/.test(h)) return 'sha512crypt';
  if (/^\$argon2/i.test(h)) return 'argon2';
  if (/^\{SSHA\}/i.test(h)) return 'SSHA (LDAP)';
  if (/^[0-9a-f]{32}:[0-9a-f]{32}$/i.test(h)) return 'NTLM (LM:NT)';
  if (/^\*[0-9A-F]{40}$/i.test(h)) return 'MySQL4.1+';
  if (/^[0-9a-f]{32}$/i.test(h)) return 'MD5 / NTLM (32 hex)';
  if (/^[0-9a-f]{40}$/i.test(h)) return 'SHA-1';
  if (/^[0-9a-f]{56}$/i.test(h)) return 'SHA-224';
  if (/^[0-9a-f]{64}$/i.test(h)) return 'SHA-256';
  if (/^[0-9a-f]{96}$/i.test(h)) return 'SHA-384';
  if (/^[0-9a-f]{128}$/i.test(h)) return 'SHA-512';
  if (/^[0-9a-f]{16}$/i.test(h)) return 'MySQL323 / LM (16 hex)';
  return 'unknown';
}

function pill(active: boolean): CSSProperties {
  // Active state mirrors the tokenised `.palette-item.active` selection idiom (accent tint +
  // primary text + accent border) so pills rebind cleanly in light/beige — no hardcoded hex.
  return { background: active ? 'var(--purple-bg)' : 'var(--bg-black)', color: active ? 'var(--text-primary)' : 'var(--text-muted)', border: `1px solid ${active ? 'var(--purple)' : 'var(--border)'}`, borderRadius: 'var(--radius-xs)', cursor: 'pointer', fontFamily: 'var(--font-mono)' };
}

export function OSINTPanel({ engagement }: Props) {
  const [tab, setTab] = useState<Tab>('recon');
  const [codexOpen, setCodexOpen] = useState(false);   // passive-scan command reference modal
  const [target, setTarget] = useState('');
  // Hide the faint brand watermark while on the Screens tab so it never shows behind a
  // screenshot thumbnail (mirrors the scribe/lightbox suppression).
  useEffect(() => {
    document.body.classList.toggle('osint-screens-open', tab === 'screens');
    return () => document.body.classList.remove('osint-screens-open');
  }, [tab]);
  // Recon
  const [mode] = useState<OsintMode>('passive');   // recon is passive-only; active recon is the ACTIVE funnel tab
  // Opt-in dark-web (Ahmia) mentions search; persisted per browser.
  const [darkweb, setDarkweb] = useState<boolean>(() => {
    try { return localStorage.getItem('redteam.osint.darkweb') === '1'; } catch { return false; }
  });
  // amass subdomain enum — thorough but slow / can hang; opt-in, off by default, persisted.
  const [amass, setAmass] = useState<boolean>(() => {
    try { return localStorage.getItem('redteam.osint.amass') === '1'; } catch { return false; }
  });
  // AI-Recon — LLM web-search for subs/creds/people; on by default, persisted.
  const [aiRecon, setAiRecon] = useState<boolean>(() => {
    try { return localStorage.getItem('redteam.osint.aiRecon') !== '0'; } catch { return true; }
  });
  // SerpAPI preference — use SerpAPI when available, or force DDG. Persisted.
  const [useSerpapi, setUseSerpapi] = useState<boolean>(() => {
    try { return localStorage.getItem('redteam.osint.useSerpapi') !== '0'; } catch { return true; }
  });
  // Optional org/brand name for AI-Recon people & job-board searches. Blank = derived
  // from the domain. LinkedIn/Indeed index the brand name, not the domain. Persisted.
  const [companyName, setCompanyName] = useState<string>(() => {
    try { return localStorage.getItem('redteam.osint.companyName') || ''; } catch { return ''; }
  });
  // theHarvester source picker — which `-b` sources run this scan.
  const [thSources, setThSources] = useState<TheHarvesterSource[] | null>(null);
  const [thSelected, setThSelected] = useState<Set<string>>(new Set());
  const [thOpen, setThOpen] = useState(false);
  // Post-scan breach check — pick which discovered emails to query + match mode.
  const [apiStatus, setApiStatus] = useState<Record<string, boolean>>({});
  useEffect(() => { fetchOsintApiStatus().then(setApiStatus).catch(() => setApiStatus({})); }, []);

  // A key saved in Settings or the Tools panel un-greys the gated sources here — live,
  // no browser refresh. Refresh the configured flags only; never touch the user's selection.
  useAppEvent('osint-credentials-changed', () => {
    fetchOsintApiStatus().then(setApiStatus).catch(() => {});
    fetchTheHarvesterSources().then(d => setThSources(d.sources)).catch(() => {});
  });

  const [breachEmailSel, setBreachEmailSel] = useState<Set<string>>(new Set());
  const [breachMatch, setBreachMatch] = useState<'exact' | 'name'>('exact');
  const [breachProviders, setBreachProviders] = useState<Set<string>>(new Set());
  const [breachCk, setBreachCk] = useState<BreachCheckResult | null>(null);
  const [breachRunning, setBreachRunning] = useState(false);
  const [breachErr, setBreachErr] = useState<string | null>(null);
  // Scan output state lives in the global per-engagement store so it survives
  // engagement switches and concurrent scans. This panel renders the active one.
  const engId = engagement?.id ?? null;
  const slot = useSyncExternalStore(subscribeScans, () => getSlot(engId), () => getSlot(engId));
  const { running, completed, log, nextSteps, diff, runId, foundEmails } = slot;
  // Default-select every discovered email, and default provider to a configured one.
  // Seed the selection once per engagement, then UNION newly-arrived emails into it —
  // re-seeding on every scan update would wipe the operator's picks mid-scan (bug C3).
  // breachSelRef mirrors the live selection (incl. operator toggles) so the merge below
  // reads current state without an impure ref-write inside a state updater (StrictMode).
  const breachSeedRef = useRef<BreachEmailSeed>({ engId: null, seen: new Set() });
  const breachSelRef = useRef<Set<string>>(breachEmailSel);
  useEffect(() => { breachSelRef.current = breachEmailSel; }, [breachEmailSel]);
  useEffect(() => {
    const { sel, seed, changed } = mergeBreachEmailSelection(breachSelRef.current, breachSeedRef.current, engId, foundEmails);
    breachSeedRef.current = seed;
    if (changed) { breachSelRef.current = sel; setBreachEmailSel(sel); }
  }, [foundEmails, engId]);
  useEffect(() => {
    setBreachProviders(p => p.size ? p : new Set(apiStatus.dehashed ? ['dehashed'] : apiStatus.hibp ? ['hibp'] : []));
  }, [apiStatus.dehashed, apiStatus.hibp]);
  // Screenshots
  const [shots, setShots] = useState<Screenshot[]>([]);
  const [shotsLoading, setShotsLoading] = useState(false);
  const [shotsError, setShotsError] = useState<string | null>(null);
  const [lightbox, setLightbox] = useState<string | null>(null);
  // Lightbox a11y: Esc closes it and background scroll is locked while it's open
  // (the shared <Modal> is card-shaped and intentionally not used for a full-bleed image).
  useEffect(() => {
    if (!lightbox) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setLightbox(null); };
    document.addEventListener('keydown', onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => { document.removeEventListener('keydown', onKey); document.body.style.overflow = prev; };
  }, [lightbox]);
  // Thumbnail size — small / medium / large, persisted so it sticks between visits.
  const [shotSize, setShotSize] = useState<ShotSize>(() => {
    try { const s = localStorage.getItem('osint.shotSize'); if (s === 'S' || s === 'M' || s === 'L') return s; } catch { /* ignore */ }
    return 'M';
  });
  useEffect(() => { try { localStorage.setItem('osint.shotSize', shotSize); } catch { /* ignore */ } }, [shotSize]);
  const [shotCat, setShotCat] = useState<string>('');   // screenshot category filter ('' = all)
  // Inline command runner
  const [inlineCmd, setInlineCmd] = useState<string | null>(null);
  const [inlineCmdOutput, setInlineCmdOutput] = useState<string[]>([]);
  const [inlineCmdRunning, setInlineCmdRunning] = useState(false);
  // Sudo popup for a privileged OSINT follow-up command ([SUDO_REQUIRED]).
  const [sudoReq, setSudoReq] = useState<{ command: string; retry: (pw: string) => void } | null>(null);
  const mountedRef = useRef(true);
  // Live engagement id — async loaders compare their captured id against this so a late
  // response from a previous engagement can't paint stale data onto the current one.
  const engIdRef = useRef<string | undefined>(engagement?.id);
  useEffect(() => { engIdRef.current = engagement?.id; }, [engagement?.id]);
  const inlineCmdAbortRef = useRef<AbortController | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const logScrollRef = useRef<HTMLDivElement>(null);
  // Whether the log is pinned to the bottom — true unless the operator has scrolled up.
  // Auto-scroll only when pinned so a new line never yanks the viewport out from under them.
  const logPinnedRef = useRef(true);
  // Dorks
  const [dorkCats, setDorkCats] = useState<Record<string, string>>(DEFAULT_DORK_CATS);
  const [dorkSelected, setDorkSelected] = useState<Set<string>>(new Set());   // default: none selected
  const [dorkPicked, setDorkPicked] = useState<Set<string>>(new Set());  // individual dork queries chosen for auto-run
  const [dorkEditing, setDorkEditing] = useState<string | null>(null);   // query currently being edited
  const [dorkEditText, setDorkEditText] = useState('');
  const [dorks, setDorks] = useState<Dork[]>([]);
  const [dorksLoading, setDorksLoading] = useState(false);
  const [dorksError, setDorksError] = useState<string | null>(null);
  const [dorkAuto, setDorkAuto] = useState(false);            // opt-in auto-run
  const [dorkEngine, setDorkEngine] = useState<DorkEngine>('serpapi'); // serpapi | claude_code (AI-only)
  const [dorkRuns, setDorkRuns] = useState<DorkRun[]>([]);
  const [dorkRunLoading, setDorkRunLoading] = useState(false);
  const [dorkRunError, setDorkRunError] = useState<string | null>(null);
  // Claude Code agentic verification of confident dork hits (opt-in, phase 2)
  const [verifyResult, setVerifyResult] = useState<DorkVerifyResult | null>(null);
  const [verifyLoading, setVerifyLoading] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifyActive, setVerifyActive] = useState(false);   // also fetch target's OWN domain
  // Manual dork finding entry (operator-logged file/dork/link/severity)
  const [mdFile, setMdFile] = useState('');
  const [mdDork, setMdDork] = useState('');
  const [mdLink, setMdLink] = useState('');
  const [mdSeverity, setMdSeverity] = useState('medium');
  const [mdSaved, setMdSaved] = useState<{ file: string; severity: string }[]>([]);
  // Breach
  const [breachQuery, setBreachQuery] = useState('');
  const [breachType, setBreachType] = useState('domain');
  const [breachSources, setBreachSources] = useState<Set<string>>(new Set(['dehashed', 'hibp']));
  const [breachLoading, setBreachLoading] = useState(false);
  const [breachResult, setBreachResult] = useState<Awaited<ReturnType<typeof breachLookup>> | null>(null);
  const [breachError, setBreachError] = useState<string | null>(null);
  // Plaintext breach passwords are masked by default; this holds the row indices the
  // operator has explicitly revealed, so a screen-share/shoulder-surf never leaks creds.
  const [pwRevealed, setPwRevealed] = useState<Set<number>>(new Set());

  // Abort the inline command when the component unmounts. OSINT scans are owned by
  // the global scanManager and intentionally keep running across engagement switches.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      inlineCmdAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!engagement) { setTarget(''); return; }
    const s = engagement.scope;
    const first = (s.domains?.[0] || s.ips?.[0] || s.cidrs?.[0] || '').replace(/^\*\./, '');
    setTarget(first); setBreachQuery(first); setBreachType('domain');
    setBreachResult(null); setBreachError(null); setPwRevealed(new Set());
  }, [engagement?.id]);
  useEffect(() => { if (logPinnedRef.current) bottomRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [log]);
  useEffect(() => {
    if (tab === 'screens' && engagement) {
      const eid = engagement.id;
      fetchScreenshots(eid).then(r => { if (mountedRef.current && engIdRef.current === eid) setShots(r.shots); }).catch(() => {});
    }
  }, [tab, engagement?.id]);

  async function captureShots() {
    if (!engagement || !target.trim() || shotsLoading) return;
    setShotsLoading(true); setShotsError(null);
    try {
      const r = await captureScreenshots(engagement.id, target.trim());
      if (!r.installed) setShotsError('gowitness not installed — run: sudo apt install gowitness');
      else if (r.error) setShotsError(r.error);
      else if (!r.count) setShotsError('No screenshots captured (no reachable web endpoints?).');
      const list = await fetchScreenshots(engagement.id);
      if (mountedRef.current) setShots(list.shots);
    } catch (err) {
      setShotsError(String(err));
    } finally {
      if (mountedRef.current) setShotsLoading(false);
    }
  }

  // Load theHarvester sources once; seed selection from saved choice or defaults.
  useEffect(() => {
    fetchTheHarvesterSources().then(d => {
      setThSources(d.sources);
      let stored: unknown = null;
      try { stored = JSON.parse(localStorage.getItem('redteam.osint.thsources') || 'null'); } catch { /* ignore */ }
      const usingStored = Array.isArray(stored);
      const base = usingStored ? (stored as string[]) : d.default_selected;
      // A stored selection predates the "Other" section — union in the recommended
      // Other-section defaults so new scan checks (abuseipdb) don't silently stay off.
      const otherDefaults = usingStored
        ? d.sources.filter(s => s.section === 'other' && d.default_selected.includes(s.id)).map(s => s.id)
        : [];
      setThSelected(new Set([...base, ...otherDefaults]));
    }).catch(() => setThSources([]));
  }, []);

  function toggleTh(id: string, on: boolean) {
    setThSelected(prev => {
      const next = new Set(prev);
      on ? next.add(id) : next.delete(id);
      try { localStorage.setItem('redteam.osint.thsources', JSON.stringify([...next])); } catch { /* ignore */ }
      return next;
    });
  }

  const addLog = (line: LogLine) => { if (engId) appendLog(engId, line); };

  function start(override?: ScanParams) {
    if (!engagement || running) return;
    const sid = engagement.id;  // bind the scan to THIS engagement, not whichever is active later
    const tgt = (override?.target ?? target).trim();
    if (!tgt) return;
    const m = override?.mode ?? mode;
    const dw = override ? override.darkweb : (darkweb && m !== 'active');
    const th = override ? override.thSources : (m === 'active' ? null : [...thSelected]);
    const ar = override?.aiRecon ?? aiRecon;
    const sp = override?.useSerpapi ?? useSerpapi;
    const cn = (override?.companyName ?? companyName).trim();
    const am = override ? (override.amass ?? false) : amass;

    setBreachCk(null); setBreachErr(null);
    beginScan(sid, { target: tgt, mode: m, darkweb: dw, thSources: th, aiRecon: ar, useSerpapi: sp, companyName: cn, amass: am });
    appendLog(sid, { kind: 'info', text: `Starting ${m} OSINT on ${tgt}…${ar ? ' (AI-Recon on)' : ''}` });
    const stop = streamOsint(sid, tgt, m, (event) => {
      const t = (event as Record<string, unknown>).type as string;
      if (t === 'start') appendLog(sid, { kind: 'info', text: `OSINT started — mode: ${event.mode}, target: ${event.target}` });
      else if (t === 'progress') appendLog(sid, { kind: 'progress', text: event.message as string });
      else if (t === 'finding') {
        const f = event as unknown as FindingEvent; const d = buildFindingSummary(f);
        if (d || STRUCTURED_CHECKS.has(f.check)) appendLog(sid, { kind: 'finding', text: `[${f.source}] ${f.check}`, finding: f });
        // Harvest discovered emails for the post-scan breach check.
        const fd = f.data as Record<string, unknown>;
        const got: string[] = [];
        if (Array.isArray(fd?.emails)) got.push(...(fd.emails as string[]));
        if (f.check === 'people' && Array.isArray(fd?.people)) got.push(...(fd.people as Array<{ email?: string }>).map(p => p.email || '').filter(Boolean));
        if (got.length) updateSlot(sid, s => ({ foundEmails: Array.from(new Set([...s.foundEmails, ...got.map(e => String(e).toLowerCase())])).filter(e => e.includes('@')) }));
      }
      else if (t === 'next_steps') { const steps = (event.steps as NextStep[]) || []; updateSlot(sid, { nextSteps: steps }); appendLog(sid, { kind: 'info', text: `LLM generated ${steps.length} suggested next steps` }); }
      else if (t === 'done') {
        appendLog(sid, { kind: 'info', text: `Done — ${event.total_checks} checks completed` });
        updateSlot(sid, { running: false, completed: true, runId: typeof event.run_id === 'number' ? event.run_id as number : null });
        setStop(sid, null);
        chime('scan');
        toast.success(`OSINT scan complete — ${event.total_checks} checks on ${tgt}`);
        bumpBadge('osint');  // tab badge clears when the OSINT tab is viewed
        // The run's findings are persisted server-side just after 'done'; give it a beat, then diff.
        setTimeout(() => {
          fetchOsintDiff(sid, tgt).then(d => updateSlot(sid, { diff: d })).catch(() => {});
        }, 1200);
      }
      else if (t === 'error') { appendLog(sid, { kind: 'error', text: String(event.message || event.error || 'Unknown error') }); updateSlot(sid, { running: false }); setStop(sid, null); }
    }, {
      darkweb: dw,
      thSources: th,
      aiRecon: ar,
      useSerpapi: sp,
      companyName: cn,
      amass: am,
    });
    setStop(sid, stop);
  }

  function reScan() { if (slot.last) start(slot.last); }

  function stopScan() { if (engId) { mgrStopScan(engId); appendLog(engId, { kind: 'info', text: 'OSINT stopped by operator.' }); } }

  async function runInlineCmd(sudoPassword?: string) {
    if (!engagement || !inlineCmd?.trim()) return;
    const cmd = inlineCmd.trim();
    inlineCmdAbortRef.current?.abort();
    inlineCmdAbortRef.current = new AbortController();
    const { signal } = inlineCmdAbortRef.current;
    setInlineCmdOutput([]); setInlineCmdRunning(true);
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    try {
      const res = await runCommandStream(engagement.id, cmd, 'operator', 'OSINT follow-up', signal, sudoPassword);
      if (!res.body) return;
      reader = res.body.getReader();
      const dec = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done || signal.aborted) break;
        const text = dec.decode(value);
        // Privileged command needs sudo — pop the modal, then re-run with the password.
        if (text.includes('[SUDO_REQUIRED]')) {
          setInlineCmdOutput(p => [...p, '▲ awaiting sudo password…\n']);
          setSudoReq({ command: cmd, retry: (pw: string) => runInlineCmd(pw) });
          break;
        }
        setInlineCmdOutput(p => [...p, text]);
      }
    } catch (err) {
      if ((err as Error).name === 'AbortError') return;
      setInlineCmdOutput(p => [...p, `[ERROR] ${err}`]);
    } finally {
      try { reader?.releaseLock(); } catch {}
      if (mountedRef.current) setInlineCmdRunning(false);
    }
  }


  async function generateDorks() {
    if (!target.trim()) return;
    setDorksLoading(true); setDorksError(null); setDorkRuns([]); setDorkRunError(null);
    try {
      const res = await fetchDorks(target.trim(), [...dorkSelected]);
      setDorks(res.dorks);
      setDorkPicked(new Set(res.dorks.map((d: Dork) => d.query)));  // all picked by default
      if (res.categories) setDorkCats(prev => ({ ...prev, ...res.categories }));
    }
    catch (err) { setDorksError(String(err)); }
    finally { setDorksLoading(false); }
  }
  async function executeDorks() {
    if (!target.trim() || !dorks.length || dorkPicked.size === 0) return;
    setDorkRunLoading(true); setDorkRunError(null);
    setVerifyResult(null); setVerifyError(null);
    try { const res = await runDorks(target.trim(), [...dorkSelected], dorkEngine, [...dorkPicked]); setDorkRuns(res.dorks); }
    catch (err) { setDorkRunError(err instanceof Error ? err.message : String(err)); }
    finally { setDorkRunLoading(false); }
  }
  async function runVerify() {
    if (!target.trim() || !dorkRuns.length) return;
    setVerifyLoading(true); setVerifyError(null); setVerifyResult(null);
    try { setVerifyResult(await verifyDorks(target.trim(), dorkRuns, verifyActive)); }
    catch (err) { setVerifyError(err instanceof Error ? err.message : String(err)); }
    finally { setVerifyLoading(false); }
  }
  async function saveVerified() {
    if (!engagement || !verifyResult) return;
    try {
      await saveOsintFinding(engagement.id, { source: 'dork_verified', finding_type: 'high_value', title: `High-value dork findings for ${target}`, data: { target, ...verifyResult } });
      toast.success(`Saved ${verifyResult.findings.length} high-value findings to report`);
    } catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }
  async function saveDorks() {
    if (!engagement || !dorks.length) return;
    try { await saveOsintFinding(engagement.id, { source: 'dorks', finding_type: 'google_dorks', title: `Google dorks for ${target}`, data: { target, dorks } }); toast.success(`Saved ${dorks.length} dorks to report`); }
    catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }
  async function saveDorkRuns() {
    if (!engagement || !dorkRuns.length) return;
    const confident = dorkRuns.reduce((n, r) => n + r.results.filter(h => h.confident).length, 0);
    try { await saveOsintFinding(engagement.id, { source: 'dork', finding_type: 'dork_hits', title: `Dork hits for ${target}`, data: { target, saved_at: new Date().toISOString(), runs: dorkRuns } }); toast.success(`Saved dork hits to report (${confident} confident)`); }
    catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }
  // Send ONE dork to the report: its run result if it has been executed, else just the query.
  async function saveOneDork(d: Dork, run?: DorkRun) {
    if (!engagement) return;
    try {
      if (run && run.results.length) {
        await saveOsintFinding(engagement.id, { source: 'dork', finding_type: 'dork_hits', title: `Dork hit: ${d.query}`, data: { target, saved_at: new Date().toISOString(), runs: [run] } });
        toast.success(`Saved 1 dork (${run.results.length} hit${run.results.length === 1 ? '' : 's'}) to report`);
      } else {
        await saveOsintFinding(engagement.id, { source: 'dorks', finding_type: 'google_dorks', title: `Dork: ${d.query}`, data: { target, dorks: [d] } });
        toast.success('Saved 1 dork query to report');
      }
    } catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }
  // Edit a generated dork query in place (rewrites query + Search link + pick entry).
  function applyDorkEdit(oldQuery: string) {
    const next = dorkEditText.trim();
    setDorkEditing(null);
    if (!next || next === oldQuery) return;
    setDorks(prev => prev.map(d => d.query === oldQuery
      ? { ...d, query: next, search_url: `https://www.google.com/search?q=${encodeURIComponent(next)}` }
      : d));
    setDorkPicked(prev => {
      if (!prev.has(oldQuery)) return prev;
      const n = new Set(prev); n.delete(oldQuery); n.add(next); return n;
    });
    // Stale run results were keyed by the old query; drop them so nothing misattributes.
    setDorkRuns(prev => prev.filter(r => r.query !== oldQuery));
  }
  // Operator-logged dork finding: a file/resource the analyst found by hand.
  async function addManualDork() {
    if (!engagement || !mdFile.trim()) { toast.error('Enter at least the file/finding'); return; }
    try {
      await saveOsintFinding(engagement.id, { source: 'dork_manual', finding_type: 'manual_dork', title: `Manual dork finding: ${mdFile.trim()}`, data: { target, file: mdFile.trim(), dork: mdDork.trim(), link: mdLink.trim(), severity: mdSeverity } });
      setMdSaved(prev => [{ file: mdFile.trim(), severity: mdSeverity }, ...prev]);
      setMdFile(''); setMdDork(''); setMdLink('');
      toast.success('Logged dork finding to report');
    } catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }

  async function searchBreaches() {
    if (!engagement || !breachQuery.trim()) return;
    setBreachLoading(true); setBreachError(null);
    setPwRevealed(new Set());
    try { setBreachResult(await breachLookup(engagement.id, breachQuery.trim(), breachType, [...breachSources])); }
    catch (err) { setBreachError(String(err)); }
    finally { setBreachLoading(false); }
  }
  async function saveBreach() {
    if (!engagement || !breachResult) return;
    try {
      await saveOsintFinding(engagement.id, { source: 'breach', finding_type: 'breach_lookup', title: `Breach lookup: ${breachQuery} (${breachType})`, data: {
        query: breachQuery,
        query_type: breachType,
        dehashed_total: breachResult.dehashed?.total ?? breachResult.dehashed?.results?.length ?? 0,
        hibp_breaches: breachResult.hibp?.breaches?.length ?? 0,
        // Persist the full output so the report can render every row, not just counts.
        dehashed_results: breachResult.dehashed?.results ?? [],
        hibp_results: breachResult.hibp?.breaches ?? [],
      } });
      toast.success('Saved breach results to report');
    } catch (err) { toast.error(`Save failed: ${err instanceof Error ? err.message : String(err)}`); }
  }

  const enc = encodeURIComponent(target);
  const manualLinks = [
    { label: 'Shodan', url: `https://www.shodan.io/search?query=${enc}` },
    { label: 'VirusTotal', url: `https://www.virustotal.com/gui/domain/${enc}` },
    { label: 'Censys', url: `https://search.censys.io/hosts?q=${enc}` },
    { label: 'SecurityTrails', url: `https://securitytrails.com/domain/${enc}/dns` },
    { label: 'Threatcrowd', url: `https://www.threatcrowd.org/domain.php?domain=${enc}` },
    { label: 'URLScan', url: `https://urlscan.io/search/#domain:${enc}` },
    // Infra (curated from Lee Baird's discover, MIT).
    { label: 'DNSDumpster', url: `https://dnsdumpster.com/` },
    { label: 'ViewDNS', url: `https://viewdns.info/dnsreport/?domain=${enc}` },
    { label: 'NetworksDB', url: `https://networksdb.io/search/?q=${enc}` },
    { label: 'Justia Dockets', url: `https://dockets.justia.com/search?query=${enc}` },
    // Breach portals (human-checkable, complement the keyed Dehashed/HIBP lookups).
    { label: 'IntelX', url: `https://intelx.io/?s=${enc}` },
    { label: 'Leak-Lookup', url: `https://leak-lookup.com/` },
    { label: 'LeakCheck', url: `https://leakcheck.io/` },
    { label: 'ProxyNova COMB', url: `https://www.proxynova.com/tools/comb` },
    { label: 'Snusbase', url: `https://snusbase.com/` },
  ];
  const TABS: Array<{ key: Tab; name: SubIconName; label: string }> = [
    { key: 'recon', name: 'recon', label: 'RECON' },
    { key: 'attrib', name: 'attrib', label: 'ATTRIB' },
    { key: 'asn', name: 'asn', label: 'ASN' },
    { key: 'screens', name: 'screens', label: 'SCREENS' }, { key: 'dorks', name: 'dorks', label: 'DORKS' },
    { key: 'breach', name: 'breach', label: 'BREACH' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', position: 'relative', overflow: 'hidden' }}>
      {sudoReq && (
        <SudoModal
          command={sudoReq.command}
          onSubmit={pw => { const r = sudoReq.retry; setSudoReq(null); r(pw); }}
          onCancel={() => setSudoReq(null)}
        />
      )}
      <div className="tab-bar" role="tablist" aria-label="OSINT tools" style={{ flexShrink: 0, position: 'relative', zIndex: 1, paddingTop: 'var(--space-3)', alignItems: 'center' }}>
        {TABS.map(t => <button type="button" key={t.key} role="tab" aria-selected={tab === t.key} className={`tab ${tab === t.key ? 'active' : ''}`} onClick={() => setTab(t.key)}><span className="tab-ico"><SubtabIcon name={t.name} /></span>{t.label}</button>)}
        {/* Codex — a reference, not a config step. Lives as a ghost utility at the right of the strip
            (same place Codex sits on the Active tab), shown for the passive-scan RECON view. */}
        {tab === 'recon' && (
          <Button variant="ghost" size="sm" onClick={() => setCodexOpen(true)}
            title="Codex — exactly what the passive scan runs: every tool, its command/flags and what each option does."
            style={{ marginLeft: 'auto', alignSelf: 'center' }}>
            ☰ Codex
          </Button>
        )}
      </div>
      {!engagement ? <div className="empty-state">Select an engagement first</div> : (
        <div style={{ flex: 1, overflowY: 'auto', padding: 'var(--space-4)', display: 'flex', flexDirection: 'column', gap: 'var(--space-3)', minHeight: 0, position: 'relative', zIndex: 1 }}>
          {tab === 'recon' && renderRecon()}
          {tab === 'attrib' && <AttributionPanel engagement={engagement} />}
          {tab === 'asn' && <AsnExpandPanel engagement={engagement} />}
          {tab === 'screens' && renderScreens()}
          {tab === 'dorks' && renderDorks()}
          {tab === 'breach' && renderBreach()}
        </div>
      )}
      {codexOpen && <ReconCodexModal onClose={() => setCodexOpen(false)} />}
    </div>
  );

  function renderDiff() {
    if (!diff) return null;
    if (!diff.has_previous) {
      return (
        <div style={{ ...SECTION, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
          First recorded scan of {diff.target} — re-run later to see what changed.
        </div>
      );
    }
    const chip = (c: string): React.CSSProperties => ({
      fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: 'var(--space-0-5) var(--space-2)', borderRadius: 'var(--radius-xs)',
      border: `1px solid ${c}`, color: c, background: 'transparent', whiteSpace: 'nowrap',
    });
    const groups: Array<[string, { added: string[]; removed: string[] } | undefined]> = [
      ['Subdomains', diff.subdomains], ['Open ports', diff.ports], ['Web services', diff.web],
      ['Lookalikes', diff.lookalikes], ['Emails', diff.emails],
    ];
    const totalAdded = groups.reduce((n, [, g]) => n + (g?.added.length || 0), 0);
    const totalRemoved = groups.reduce((n, [, g]) => n + (g?.removed.length || 0), 0);
    return (
      <div style={SECTION}>
        <div style={LABEL}>CHANGES SINCE LAST SCAN</div>
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-2)' }}>
          {diff.target} · {totalAdded === 0 && totalRemoved === 0
            ? 'attack surface unchanged' : `+${totalAdded} new · −${totalRemoved} gone`}
        </div>
        {groups.map(([label, g]) => {
          if (!g || (!g.added.length && !g.removed.length)) return null;
          return (
            <div key={label} style={{ marginBottom: 'var(--space-2)' }}>
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-1)' }}>{label}</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)' }}>
                {g.added.map(v => <span key={'a' + v} style={chip('var(--green)')}>+ {v}</span>)}
                {g.removed.map(v => <span key={'r' + v} style={chip('var(--red)')}>− {v}</span>)}
              </div>
            </div>
          );
        })}
      </div>
    );
  }

  function renderScreens() {
    if (!engagement) return null;
    return (
      <>
        <div style={SECTION}>
          <div style={LABEL}>WEB SERVICE SCREENSHOTS</div>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-2-5)', lineHeight: 'var(--leading-relaxed)' }}>
            Captures the target's web endpoints plus subdomains from the latest scan (gowitness, active).
            Run a Recon scan first so subdomains are available.
          </div>
          <input value={target} onChange={e => setTarget(e.target.value)} placeholder="domain.com" disabled={shotsLoading} style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2-5)' }} />
          <Button variant="primary" onClick={captureShots} disabled={!target.trim() || shotsLoading} style={{ width: '100%', fontSize: 'var(--text-base)' }}>
            {shotsLoading ? '◌ Capturing… (up to ~3 min)' : '▣ Capture screenshots'}
          </Button>
          {shotsError && <Alert tone="error" style={{ marginTop: 'var(--space-2)' }}>{shotsError}</Alert>}
        </div>

        {shots.length > 0 && (
          <>
            {(() => { const cats = Array.from(new Set(shots.map(s => s.category).filter(Boolean))) as string[];
              return cats.length > 0 && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', flexWrap: 'wrap', marginBottom: 'var(--space-2-5)' }}>
                <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>Category:</span>
                {['', ...cats].map(c => (
                  <button key={c || 'all'} onClick={() => setShotCat(c)}
                    style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: 'var(--space-0-5) var(--space-2-5)', borderRadius: 999, cursor: 'pointer',
                      color: shotCat === c ? 'var(--on-accent)' : 'var(--text-secondary)',
                      background: shotCat === c ? 'var(--purple)' : 'var(--bg-surface)',
                      border: `1px solid ${shotCat === c ? 'var(--purple)' : 'var(--border)'}` }}>
                    {c || 'All'}
                  </button>
                ))}
              </div>
            ); })()}
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-2-5)' }}>
              <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                {shots.filter(s => !shotCat || s.category === shotCat).length} shot{shots.filter(s => !shotCat || s.category === shotCat).length === 1 ? '' : 's'}
              </span>
              <div style={{ marginLeft: 'auto', display: 'inline-flex', border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)', overflow: 'hidden' }}
                title="Thumbnail size">
                {(['S', 'M', 'L'] as ShotSize[]).map(sz => (
                  <button key={sz} onClick={() => setShotSize(sz)}
                    style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', padding: 'var(--space-0-5) var(--space-2-5)', border: 'none', cursor: 'pointer',
                      background: shotSize === sz ? 'var(--purple)' : 'var(--bg-surface)',
                      color: shotSize === sz ? 'var(--on-accent)' : 'var(--text-secondary)' }}>{sz}</button>
                ))}
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: `repeat(auto-fill, minmax(${SHOT_SIZES[shotSize].col}px, 1fr))`, gap: 'var(--space-2-5)' }}>
              {shots.filter(s => !shotCat || s.category === shotCat).map(s => (
                <Card key={s.file} padding='0' onClick={() => setLightbox(screenshotUrl(engagement.id, s.file))}
                  style={{ cursor: 'zoom-in', borderRadius: 'var(--radius-sm)', overflow: 'hidden' }}>
                  <img src={screenshotUrl(engagement.id, s.file)} alt={s.url || s.file} loading="lazy"
                    style={{ width: '100%', height: SHOT_SIZES[shotSize].h, objectFit: 'cover', objectPosition: 'top', display: 'block' }} />
                  <div style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)', padding: 'var(--space-1) var(--space-1-5)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {s.url || s.file}
                  </div>
                </Card>
              ))}
            </div>
          </>
        )}
        {!shots.length && !shotsLoading && !shotsError && (
          <div className="empty-state">No screenshots yet — capture some above.</div>
        )}

        {lightbox && (
          <div onClick={() => setLightbox(null)}
            role="dialog" aria-modal="true" aria-label="Screenshot preview"
            style={{ position: 'fixed', inset: 0, zIndex: 2000, background: 'rgba(0,0,0,0.85)', display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'zoom-out', padding: 'var(--space-6)', paddingTop: 'calc(var(--space-6) + 4rem)' }}>
            <img src={lightbox} alt="screenshot" style={{ maxWidth: '95%', maxHeight: '95%', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)' }} />
          </div>
        )}
      </>
    );
  }

  async function runBreach() {
    if (!engagement) return;
    const sources = [...breachProviders].filter(p => apiStatus[p] && !(p === 'hibp' && breachMatch === 'name'));
    const emails = [...breachEmailSel];
    if (!emails.length || !sources.length) return;
    setBreachRunning(true); setBreachErr(null);
    try {
      setBreachCk(await runBreachCheck(engagement.id, runId, emails, sources, breachMatch));
    } catch (e) {
      setBreachErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBreachRunning(false);
    }
  }

  function renderRecon() {
    return (<>
      <div style={SECTION}>
        <div style={LABEL}>OSINT CONFIGURATION</div>
        <input value={target} onChange={e => setTarget(e.target.value)} placeholder="domain.com, IP, or +1 555 123 4567 (phone)" disabled={running} style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2-5)' }} />
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 'var(--space-2)' }}>
          No target contact — uses crt.sh, HackerTarget APIs, public DNS only. Active recon is the next step in the chain — run it from the ACTIVE tab.
        </div>
        {/* SCAN OPTIONS — dark-web / amass / theHarvester sources, grouped so they read as one
            "how to scan" set instead of loose rows between the target and the run button. */}
        <div style={{ position: 'relative', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)',
          padding: 'var(--space-3) var(--space-3) var(--space-2)', marginBottom: 'var(--space-3)' }}>
        <span style={{ position: 'absolute', top: -8, left: 11, background: 'var(--bg-panel)', padding: '0 5px',
          fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', letterSpacing: '0.13em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>Scan options</span>
        {/* Opt-in dark-web mentions (passive set). Disabled for active-only mode. */}
        <Toggle
          checked={darkweb}
          disabled={running || mode === 'active'}
          onChange={v => { setDarkweb(v); try { localStorage.setItem('redteam.osint.darkweb', v ? '1' : '0'); } catch { /* ignore */ } }}
          style={{ marginBottom: 'var(--space-2-5)' }}
          label={<>Dark-web mentions <span style={{ color: 'var(--text-muted)' }}>(Ahmia)</span></>}
          description="Clearnet index search · titles + onion URLs only, never fetched · may surface illicit content"
        />

        {/* amass subdomain enum — thorough but slow / can hang; opt-in, off by default. */}
        <Toggle
          checked={amass}
          disabled={running}
          onChange={v => { setAmass(v); try { localStorage.setItem('redteam.osint.amass', v ? '1' : '0'); } catch { /* ignore */ } }}
          style={{ marginBottom: 'var(--space-2-5)' }}
          label="Run amass subdomain enum"
          description={amass
            ? <span style={{ color: 'var(--yellow)' }}>Much slower — amass can add many minutes and occasionally hangs. The other subdomain sources run either way.</span>
            : 'Off by default — extra subdomain coverage at the cost of a much longer scan.'}
        />

        {/* AI-Recon toggle — LLM-driven web search for subs/creds/people */}
        {mode !== 'active' && (
          <div style={{ marginBottom: 'var(--space-2-5)' }}>
            <Toggle
              checked={aiRecon}
              disabled={running}
              onChange={v => { setAiRecon(v); try { localStorage.setItem('redteam.osint.aiRecon', v ? '1' : '0'); } catch { /* ignore */ } }}
              label={<>AI-Recon <span style={{ color: 'var(--text-muted)' }}>(LLM web search)</span></>}
              description="LLM generates targeted queries · searches for subs / leaked creds / people intel"
            />
            {aiRecon && (
              <Toggle
                checked={useSerpapi}
                disabled={running}
                onChange={v => { setUseSerpapi(v); try { localStorage.setItem('redteam.osint.useSerpapi', v ? '1' : '0'); } catch { /* ignore */ } }}
                style={{ marginTop: 'var(--space-1)', marginLeft: 'var(--space-6)', fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}
                label={<>Use SerpAPI <span style={{ opacity: 0.7 }}>(if configured — unchecked = DDG only)</span></>}
              />
            )}
            {aiRecon && (
              <label
                style={{
                  display: 'flex', flexDirection: 'column', gap: 'var(--space-1)', marginTop: 'var(--space-1-5)', marginLeft: 'var(--space-6)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
                }}
              >
                <span>Company name <span style={{ opacity: 0.7 }}>(optional — for LinkedIn / job-board people searches)</span></span>
                <input
                  type="text"
                  value={companyName}
                  disabled={running}
                  placeholder="e.g. Acme Robotics (blank = derived from domain)"
                  onChange={e => { const v = e.target.value; setCompanyName(v); try { localStorage.setItem('redteam.osint.companyName', v); } catch { /* ignore */ } }}
                  style={{
                    width: '100%', boxSizing: 'border-box', padding: 'var(--space-1) var(--space-1-5)', fontSize: 'var(--text-sm)',
                    fontFamily: 'var(--font-mono)', color: 'var(--text-primary)',
                    background: 'var(--bg-input, var(--bg-secondary))',
                    border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)',
                  }}
                />
              </label>
            )}
          </div>
        )}

        {/* theHarvester source picker — choose which sources run; keyed sources
            without configured creds are disabled. Hidden in active-only mode. */}
        {mode !== 'active' && thSources && thSources.length > 0 && (() => {
          const selCount = thSources.filter(s => thSelected.has(s.id)).length;
          return (
            <div style={{ marginBottom: 'var(--space-2-5)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', overflow: 'hidden' }}>
              <button type="button" aria-expanded={thOpen} onClick={() => setThOpen(o => !o)}
                style={{ width: '100%', textAlign: 'left', display: 'flex', alignItems: 'center', gap: 'var(--space-2)', padding: 'var(--space-2) var(--space-2-5)', cursor: 'pointer', background: 'var(--bg-elevated)' }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', flex: 1 }}>
                  theHarvester and Misc sources
                </span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple-bright)', minWidth: 38, textAlign: 'right' }}>{selCount} on</span>
                <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{thOpen ? '▾' : '▸'}</span>
              </button>
              {thOpen && (
                <div data-nogreek style={{ maxHeight: 280, overflowY: 'auto', scrollbarGutter: 'stable', padding: 'var(--space-1-5) var(--space-2)', background: 'var(--bg-black)' }}>
                  <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', lineHeight: 1.5, marginBottom: 'var(--space-1-5)' }}>
                    Keyed sources need creds (Tools → APIs). Unconfigured ones are disabled.
                  </div>
                  {(['theharvester', 'other'] as const).map(secKey => {
                    const secSources = thSources.filter(s => (s.section || 'theharvester') === secKey);
                    if (secSources.length === 0) return null;
                    const secCats = [...new Set(secSources.map(s => s.category))];
                    return (
                    <div key={secKey} style={{ marginBottom: 'var(--space-2-5)' }}>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple-bright)', textTransform: 'uppercase', letterSpacing: '0.08em', borderBottom: '1px solid var(--border)', paddingBottom: 'var(--space-1)', marginBottom: 'var(--space-1-5)' }}>{secKey === 'theharvester' ? 'theHarvester' : 'Misc'}</div>
                      {secCats.map(cat => (
                    <div key={cat} style={{ marginBottom: 'var(--space-2)' }}>
                      <div style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', margin: 'var(--space-1) 0 var(--space-1)' }}>{cat}</div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-0-5)' }}>
                        {secSources.filter(s => s.category === cat).map(s => {
                          const disabled = running || (s.key_required && !s.configured);
                          const on = thSelected.has(s.id);
                          return (
                            <label key={s.id}
                              title={s.key_required && !s.configured ? 'Add an API key in Tools → APIs to enable' : undefined}
                              style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', padding: 'var(--space-1) var(--space-1)', borderRadius: 'var(--radius-xs)',
                                       cursor: disabled ? 'not-allowed' : 'pointer', opacity: disabled ? 0.5 : 1, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
                              <input type="checkbox" checked={on} disabled={disabled}
                                onChange={e => toggleTh(s.id, e.target.checked)}
                                style={{ width: 'auto', flexShrink: 0 }} />
                              <span style={{ flex: 1, color: 'var(--text-secondary)' }}>{s.label}</span>
                              {!s.key_required ? (
                                <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>No key</span>
                              ) : s.configured ? (
                                <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--green)' }}>✓ Key</span>
                              ) : (
                                <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--yellow)' }}>Needs key</span>
                              )}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                      ))}
                    </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })()}
        </div>{/* end SCAN OPTIONS */}

        <div style={{ display: 'flex', gap: 'var(--space-1-5)' }}>
          <Button variant="primary" onClick={running ? stopScan : () => start()} disabled={!target.trim()} style={{ flex: 1, fontSize: 'var(--text-base)' }}>{running ? '⏹ Stop' : '▶ Run OSINT'}</Button>
          {!running && slot.last && (
            <Button variant="secondary" onClick={reScan} title={`Re-run last scan (${slot.last.mode} on ${slot.last.target})`} style={{ fontSize: 'var(--text-base)', flexShrink: 0 }}>↻ Re-scan</Button>
          )}
        </div>
      </div>

      {diff && renderDiff()}


      {log.length > 0 && (
        <div ref={logScrollRef}
          onScroll={e => { const el = e.currentTarget; logPinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40; }}
          data-nogreek style={{ flex: 1, background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', overflowY: 'auto', padding: 'var(--space-2) var(--space-2-5)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)', minHeight: 120 }}>
          {log.map((line, i) => (
            <div key={i}>
              <div style={{ color: LOG_COLOR[line.kind] ?? 'var(--text-primary)', display: 'flex', gap: 'var(--space-1-5)' }}>
                <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>{line.kind === 'finding' ? '⬡' : line.kind === 'error' ? '✗' : line.kind === 'progress' ? '…' : '✓'}</span>
                <span>{line.text}</span>
              </div>
              {line.finding ? <FindingBlock f={line.finding} /> : line.detail ? <pre style={DETAIL_PRE}>{line.detail}</pre> : null}
            </div>
          ))}
          <div ref={bottomRef} />
        </div>
      )}

      {completed && (
        <div style={SECTION}>
          <div style={LABEL}>MANUAL LOOKUPS</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1-5)' }}>{manualLinks.map(l => <LinkChip key={l.label} href={l.url} label={l.label} />)}</div>
        </div>
      )}

      {/* Post-scan breach check — pick which discovered emails to query + match mode */}
      {completed && foundEmails.length > 0 && (apiStatus.dehashed || apiStatus.hibp) && (
        <div style={SECTION}>
          <div style={LABEL}>⚠ BREACH CHECK — {foundEmails.length} EMAIL(S) FOUND</div>

          <div style={{ display: 'flex', gap: 'var(--space-4)', alignItems: 'center', marginBottom: 'var(--space-2)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
            <span style={{ color: 'var(--text-muted)' }}>Match:</span>
            {(['exact', 'name'] as const).map(m => (
              <label key={m} style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center', cursor: 'pointer', color: 'var(--text-secondary)' }}>
                <input type="radio" name="bmatch" checked={breachMatch === m} onChange={() => setBreachMatch(m)} style={{ width: 'auto' }} />
                {m === 'exact' ? 'Exact (full email)' : 'Name only (user@*)'}
              </label>
            ))}
          </div>

          <div style={{ display: 'flex', gap: 'var(--space-4)', marginBottom: 'var(--space-2)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
            <span style={{ color: 'var(--text-muted)' }}>Source:</span>
            {(['dehashed', 'hibp'] as const).map(p => {
              const ok = !!apiStatus[p]; const noWildcard = p === 'hibp' && breachMatch === 'name';
              return (
                <label key={p} title={!ok ? `Add a ${p} key in Settings` : (noWildcard ? 'HIBP needs a full email — use Exact' : '')}
                  style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center', color: ok && !noWildcard ? 'var(--text-secondary)' : 'var(--border)', cursor: ok && !noWildcard ? 'pointer' : 'not-allowed' }}>
                  <input type="checkbox" disabled={!ok || noWildcard} checked={breachProviders.has(p) && ok && !noWildcard}
                    onChange={e => setBreachProviders(s => { const n = new Set(s); e.target.checked ? n.add(p) : n.delete(p); return n; })} style={{ width: 'auto' }} />
                  {p === 'dehashed' ? 'Dehashed' : 'HIBP'}{ok ? '' : ' (no key)'}
                </label>
              );
            })}
          </div>

          <div style={{ display: 'flex', gap: 'var(--space-1-5)', marginBottom: 'var(--space-1-5)', alignItems: 'center' }}>
            <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)' }} onClick={() => setBreachEmailSel(new Set(foundEmails))}>All</Button>
            <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)' }} onClick={() => setBreachEmailSel(new Set())}>None</Button>
            <span style={{ marginLeft: 'auto', fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{breachEmailSel.size} selected</span>
          </div>
          <div data-nogreek style={{ maxHeight: 160, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 'var(--space-0-5)', marginBottom: 'var(--space-2)' }}>
            {foundEmails.map(em => (
              <label key={em} style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center', fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', cursor: 'pointer' }}>
                <input type="checkbox" checked={breachEmailSel.has(em)} onChange={e => setBreachEmailSel(s => { const n = new Set(s); e.target.checked ? n.add(em) : n.delete(em); return n; })} style={{ width: 'auto' }} />
                {breachMatch === 'name' ? `${em.split('@')[0]}@*` : em}
              </label>
            ))}
          </div>

          <Button variant="primary" style={{ width: '100%', fontSize: 'var(--text-base)' }}
            disabled={breachRunning || breachEmailSel.size === 0 || [...breachProviders].filter(p => apiStatus[p] && !(p === 'hibp' && breachMatch === 'name')).length === 0}
            onClick={runBreach}>{breachRunning ? 'Querying…' : `↯ Query ${breachEmailSel.size} (${breachMatch} match)`}</Button>
          {breachErr && <div style={{ color: 'var(--red)', fontSize: 'var(--text-sm)', marginTop: 'var(--space-1-5)', fontFamily: 'var(--font-mono)' }}>{breachErr}</div>}

          {breachCk && (
            <div data-nogreek style={{ marginTop: 'var(--space-2)', fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)' }}>
              <div style={{ color: breachCk.matched ? 'var(--red)' : 'var(--text-muted)' }}>
                {breachCk.matched} hit(s) · {breachCk.plaintext} plaintext · via {breachCk.sources.join('/')} ({breachCk.match}) — added to report
              </div>
              {breachCk.results.slice(0, 40).map(r => (
                <div key={r.email} style={{ marginTop: 'var(--space-1)', color: 'var(--text-primary)' }}>
                  {r.has_password ? '[pw]' : '•'} {r.email}
                  {r.years.length > 0 && <span style={{ color: 'var(--text-muted)' }}> · {r.years.join(', ')}</span>}
                  {r.databases.length > 0 && <span style={{ color: 'var(--text-muted)' }}> · {r.databases.slice(0, 4).join(', ')}</span>}
                  {r.dehashed.filter(d => d.password).slice(0, 3).map((d, i) => <span key={i} style={{ color: 'var(--red)' }}> · {d.password}</span>)}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {nextSteps.length > 0 && (
        <div style={SECTION}>
          <div style={LABEL}>SUGGESTED NEXT STEPS</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1-5)', maxHeight: 260, overflowY: 'auto', marginBottom: 'var(--space-2-5)' }}>
            {nextSteps.map((step, i) => (
              <div key={i} style={{ ...CARD, background: 'var(--bg-black)', borderColor: 'var(--border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-1)' }}>
                  <code style={{ fontSize: 'var(--text-sm)', color: 'var(--text-primary)', wordBreak: 'break-all', flex: 1 }}>{step.command}</code>
                  <button
                    onClick={e => { e.stopPropagation(); setInlineCmd(step.command); setInlineCmdOutput([]); setInlineCmdRunning(false); }}
                    style={{ ...CHIP, padding: 'var(--space-0-5) var(--space-2)', fontSize: 'var(--text-xs)', flexShrink: 0 }}
                  >▶ Run</button>
                </div>
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{step.rationale}{step.technique_id && <a href={mitreUrl(step.technique_id)} target="_blank" rel="noreferrer" style={{ marginLeft: 'var(--space-2)', color: 'var(--purple-bright)', fontSize: 'var(--text-2xs)', textDecoration: 'none' }}>{step.technique_id}</a>}</div>
              </div>
            ))}
          </div>

          {/* Inline command runner — stays on this page */}
          {inlineCmd !== null && (
            <div style={{ marginBottom: 'var(--space-2-5)', background: 'var(--bg-black)', border: '1px solid var(--purple-dim)', borderRadius: 'var(--radius-xs)', padding: 'var(--space-2-5)' }}>
              <div style={{ ...LABEL, marginBottom: 'var(--space-1-5)' }}>ADJUST & RUN</div>
              <div style={{ display: 'flex', gap: 'var(--space-1-5)', marginBottom: 'var(--space-1-5)', alignItems: 'flex-start' }}>
                <textarea value={inlineCmd} onChange={e => setInlineCmd(e.target.value)} rows={2} style={{ flex: 1, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)' }} />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
                  <Button variant="primary" size="sm" style={{ fontSize: 'var(--text-xs)' }} disabled={inlineCmdRunning || !inlineCmd.trim()} onClick={() => runInlineCmd()}>{inlineCmdRunning ? '…' : '▶ Run'}</Button>
                  <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)' }} onClick={() => { inlineCmdAbortRef.current?.abort(); setInlineCmd(null); setInlineCmdOutput([]); setInlineCmdRunning(false); }}>✕</Button>
                </div>
              </div>
              {(inlineCmdOutput.length > 0 || inlineCmdRunning) && (
                <pre style={{ margin: 0, background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)', padding: 'var(--space-1-5) var(--space-2)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', maxHeight: 180, overflowY: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: 'var(--text-secondary)' }}>
                  {inlineCmdRunning && '⟳ Running…\n'}{inlineCmdOutput.join('')}
                </pre>
              )}
            </div>
          )}

        </div>
      )}
    </>);
  }

  function renderDorks() {
    const grouped: Record<string, Dork[]> = {};
    for (const d of dorks) (grouped[d.category] ??= []).push(d);
    const runByQuery: Record<string, DorkRun> = {};
    for (const r of dorkRuns) runByQuery[r.query] = r;
    const confidentCount = dorkRuns.reduce((n, r) => n + r.results.filter(h => h.confident).length, 0);
    const sevColor = (s: string) => ({ critical: 'var(--red)', high: 'var(--red)', medium: 'var(--yellow)', low: 'var(--text-muted)' } as Record<string, string>)[(s || '').toLowerCase()] ?? 'var(--text-muted)';
    return (<>
      <div style={SECTION}>
        <div style={LABEL}>GOOGLE DORK GENERATOR</div>
        <input value={target} onChange={e => setTarget(e.target.value)} placeholder="domain.com or IP address" style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2-5)' }} />
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-1-5)' }}>
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{dorkSelected.size}/{Object.keys(dorkCats).length} selected</span>
          <div style={{ display: 'flex', gap: 'var(--space-1-5)' }}>
            <button onClick={() => setDorkSelected(new Set(Object.keys(dorkCats)))} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>All</button>
            <button onClick={() => setDorkSelected(new Set())} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>None</button>
          </div>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1-5)', marginBottom: 'var(--space-2-5)' }}>
          {Object.entries(dorkCats).map(([key, lbl]) => (
            <button key={key} onClick={() => setDorkSelected(p => toggle(p, key))} style={{ ...pill(dorkSelected.has(key)), fontSize: 'var(--text-sm)', padding: 'var(--space-1) var(--space-2)' }}>{lbl}</button>
          ))}
        </div>
        <Button variant="primary" style={{ width: '100%', fontSize: 'var(--text-base)' }} disabled={!target.trim() || dorksLoading || dorkSelected.size === 0} onClick={generateDorks}>{dorksLoading ? 'Generating…' : 'Generate Dorks'}</Button>
        <label style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', cursor: 'pointer', margin: 'var(--space-2-5) 0 0', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
          <input type="checkbox" checked={dorkAuto} onChange={e => setDorkAuto(e.target.checked)} style={{ width: 'auto' }} />
          Auto-run &amp; AI-filter results
        </label>
        {dorkAuto && (
          <div style={{ margin: 'var(--space-2) 0 0', paddingLeft: 'var(--space-5)', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--space-1-5)', cursor: 'pointer', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              <input type="radio" name="dorkEngine" checked={dorkEngine === 'serpapi'} onChange={() => setDorkEngine('serpapi')} style={{ width: 'auto', marginTop: 'var(--space-0-5)' }} />
              <span><b>SerpAPI + AI</b> — real Google SERPs (faithful operators), AI relevance filter. <span style={{ color: 'var(--text-muted)' }}>Paid per query.</span>
                {' '}{apiStatus.serpapi
                  ? <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--green)' }}>✓ Key</span>
                  : <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--yellow)' }} title="Add a SerpAPI key in Tools → APIs to enable, or use AI only">Needs key</span>}</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--space-1-5)', cursor: 'pointer', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              <input type="radio" name="dorkEngine" checked={dorkEngine === 'claude_code'} onChange={() => setDorkEngine('claude_code')} style={{ width: 'auto', marginTop: 'var(--space-0-5)' }} />
              <span><b>AI only</b> — an AI assistant searches &amp; filters. <span style={{ color: 'var(--text-muted)' }}>No API cost (uses subscription); weaker on strict operators; capped at 25 queries.</span></span>
            </label>
          </div>
        )}
        {dorksError && <div style={{ marginTop: 'var(--space-2)', fontSize: 'var(--text-sm)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{dorksError}</div>}
      </div>

      {/* Manually log a file/resource found by hand: file, dork used, link, severity */}
      <div style={SECTION}>
        <div style={LABEL}>LOG A FOUND FILE (MANUAL)</div>
        <input value={mdFile} onChange={e => setMdFile(e.target.value)} placeholder="File / finding (e.g. production.env)" style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-1-5)' }} />
        <input value={mdDork} onChange={e => setMdDork(e.target.value)} placeholder="Dork used (e.g. site:acme.com filetype:env)" style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-1-5)', fontFamily: 'var(--font-mono)' }} />
        <input value={mdLink} onChange={e => setMdLink(e.target.value)} placeholder="Link (https://…)" style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-1-5)', fontFamily: 'var(--font-mono)' }} />
        <div style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center' }}>
          <select value={mdSeverity} onChange={e => setMdSeverity(e.target.value)} style={{ fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', background: 'var(--bg-black)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)', padding: 'var(--space-1) var(--space-1-5)', flex: 1 }}>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <Button variant="primary" style={{ fontSize: 'var(--text-sm)' }} disabled={!mdFile.trim()} onClick={addManualDork}>+ Add to report</Button>
        </div>
        {mdSaved.length > 0 && (
          <div style={{ marginTop: 'var(--space-2)', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
            {mdSaved.map((m, i) => (
              <div key={i} style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                ✓ <span style={{ textTransform: 'uppercase', color: m.severity === 'critical' || m.severity === 'high' ? 'var(--red)' : 'var(--text-secondary)' }}>{m.severity}</span> · {m.file}
              </div>
            ))}
          </div>
        )}
      </div>

      {dorks.length > 0 && (<>
        <div style={{ display: 'flex', gap: 'var(--space-1-5)', flexWrap: 'wrap', alignItems: 'center' }}>
          <Button variant="secondary" style={{ fontSize: 'var(--text-sm)' }} onClick={saveDorks}>Save All as Finding ({dorks.length})</Button>
          {dorkAuto && (() => {
            const serpapiMissingKey = dorkEngine === 'serpapi' && !apiStatus.serpapi;
            return (
              <Button variant="primary" style={{ fontSize: 'var(--text-sm)' }}
                disabled={dorkRunLoading || dorkPicked.size === 0 || serpapiMissingKey}
                title={serpapiMissingKey ? 'SerpAPI key not configured — add one in Tools → APIs, or switch to "AI only".' : undefined}
                onClick={executeDorks}>
                {dorkRunLoading
                  ? (dorkEngine === 'claude_code' ? 'Searching via AI…' : 'Running…')
                  : serpapiMissingKey
                    ? '▶ Run via SerpAPI (needs key)'
                    : `▶ Run ${dorkPicked.size} ${dorkPicked.size === 1 ? 'query' : 'queries'} via ${dorkEngine === 'claude_code' ? 'AI' : 'SerpAPI'}`}
              </Button>
            );
          })()}
          {dorkRuns.length > 0 && (
            <Button variant="secondary" style={{ fontSize: 'var(--text-sm)' }} onClick={saveDorkRuns}>Save Dork Hits to Report</Button>
          )}
        </div>
        {dorkAuto && (
          <div style={{ display: 'flex', gap: 'var(--space-1-5)', flexWrap: 'wrap', alignItems: 'center' }}>
            <button onClick={() => setDorkPicked(new Set(dorks.map(d => d.query)))} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>Pick all</button>
            <button onClick={() => setDorkPicked(new Set())} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>Pick none</button>
          </div>
        )}
        {dorkAuto && (
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            {dorkPicked.size} of {dorks.length} dorks picked — tick the box on each card to choose which run.{' '}
            {dorkEngine === 'claude_code'
              ? `AI searches each (up to 25) — no API cost, shares your subscription rate limit.`
              : `SerpAPI bills per query.`}
          </div>
        )}
        {dorkRunError && <div style={{ fontSize: 'var(--text-sm)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{dorkRunError}</div>}
        {confidentCount > 0 && (
          <div style={{ ...SECTION, borderColor: 'var(--purple-dim)' }}>
            <div style={LABEL}>AI VERIFICATION</div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', marginBottom: 'var(--space-2)' }}>
              Hand the {confidentCount} confident hit{confidentCount === 1 ? '' : 's'} to an AI assistant — it fetches off-site pages, judges what's genuinely high-value, and returns a to-verify shortlist.
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', cursor: 'pointer', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', marginBottom: 'var(--space-2)' }}>
              <input type="checkbox" checked={verifyActive} onChange={e => setVerifyActive(e.target.checked)} style={{ width: 'auto' }} />
              Active: also fetch the target's OWN domain (your host touches target infra)
            </label>
            <Button variant="primary" style={{ fontSize: 'var(--text-sm)' }} disabled={verifyLoading} onClick={runVerify}>
              {verifyLoading ? 'Verifying… (agentic, may take a minute)' : `⌕ Verify ${confidentCount} hit${confidentCount === 1 ? '' : 's'} with AI`}
            </Button>
            {verifyError && <div style={{ marginTop: 'var(--space-2)', fontSize: 'var(--text-sm)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>{verifyError}</div>}
            {verifyResult && (
              <div style={{ marginTop: 'var(--space-2-5)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-2)' }}>
                  <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
                    {verifyResult.findings.length} high-value · {verifyResult.counts.fetchable} fetched · {verifyResult.active ? 'active' : 'hybrid'} mode
                  </span>
                  {verifyResult.findings.length > 0 && (
                    <Button variant="secondary" style={{ fontSize: 'var(--text-sm)' }} onClick={saveVerified}>↓ Save to Report</Button>
                  )}
                </div>
                {verifyResult.findings.length === 0 ? (
                  <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>The AI assessed none of the confident hits as high-value.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                    {verifyResult.findings.map((f, i) => (
                      <div key={i} style={CARD}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-1)' }}>
                          <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', fontWeight: 700, color: sevColor(f.severity) }}>{(f.severity || 'n/a').toUpperCase()}</span>
                          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{f.intent}{f.fetched ? ' · fetched ✓' : ' · snippet-only'}</span>
                        </div>
                        <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600 }}>{f.what_it_is}</div>
                        <a href={safeHref(f.link)} target="_blank" rel="noreferrer" style={{ fontSize: 'var(--text-sm)', color: 'var(--blue)', wordBreak: 'break-all' }}>{f.title || f.link}</a>
                        {f.evidence && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', marginTop: 'var(--space-1)' }}>Evidence: {f.evidence}</div>}
                        {f.recommend && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--space-0-5)' }}>→ {f.recommend}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
        {Object.entries(grouped).map(([cat, items]) => (
          <div key={cat} style={SECTION}>
            <div style={LABEL}>{dorkCats[cat] ?? cat}</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
              {items.map((d, i) => {
                const run = runByQuery[d.query];
                const confident = run?.results.filter(h => h.confident) ?? [];
                const unsure = run?.results.filter(h => !h.confident) ?? [];
                const picked = dorkPicked.has(d.query);
                return (
                <div key={i} style={{ ...CARD, ...(dorkAuto && !picked ? { opacity: 0.5 } : {}) }}>
                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--space-1-5)', marginBottom: 'var(--space-1)' }}>
                    {dorkAuto && (
                      <input type="checkbox" checked={picked} title="Include this dork in the auto-run"
                        onChange={() => setDorkPicked(p => toggle(p, d.query))} style={{ width: 'auto', marginTop: 'var(--space-0-5)' }} />
                    )}
                    {dorkEditing === d.query ? (
                      <input autoFocus value={dorkEditText} onChange={e => setDorkEditText(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Enter') applyDorkEdit(d.query); if (e.key === 'Escape') setDorkEditing(null); }}
                        style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', flex: 1, padding: 'var(--space-0-5) var(--space-1-5)' }} />
                    ) : (
                      <code style={{ fontSize: 'var(--text-sm)', color: 'var(--text-primary)', wordBreak: 'break-all', flex: 1 }}>{d.query}</code>
                    )}
                  </div>
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginBottom: 'var(--space-1-5)' }}>{d.description}</div>
                  <div style={{ display: 'flex', gap: 'var(--space-1-5)', flexWrap: 'wrap' }}>
                    {dorkEditing === d.query ? (
                      <>
                        <button onClick={() => applyDorkEdit(d.query)} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>Save</button>
                        <button onClick={() => setDorkEditing(null)} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>Cancel</button>
                      </>
                    ) : (
                      <button onClick={() => { setDorkEditing(d.query); setDorkEditText(d.query); }} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>✎ Edit</button>
                    )}
                    <LinkChip href={d.search_url} label="Search →" />
                    <button onClick={() => { copyText(d.query, 'Copied query'); }} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>Copy</button>
                    <button onClick={() => saveOneDork(d, run)} title={run && run.results.length ? 'Send this dork + its hits to the report' : 'Send this dork query to the report'} style={{ ...CHIP, background: 'var(--bg-elevated)' }}>⇢ Report</button>
                  </div>
                  {run && (
                    <div style={{ marginTop: 'var(--space-2)', borderTop: '1px solid var(--border)', paddingTop: 'var(--space-2)', display: 'flex', flexDirection: 'column', gap: 'var(--space-1-5)' }}>
                      {run.error ? (
                        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--red)', fontFamily: 'var(--font-mono)' }}>SerpAPI: {run.error}</div>
                      ) : run.results.length === 0 ? (
                        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>No results returned.</div>
                      ) : (<>
                        {confident.map((h, j) => (
                          <div key={`c${j}`} style={{ fontSize: 'var(--text-sm)' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)' }}>
                              {typeof h.confidence === 'number' && (
                                <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', padding: 'var(--space-0-5) var(--space-1-5)', borderRadius: 'var(--radius-xs)', background: 'var(--bg-elevated)', color: 'var(--green)' }}>{Math.round(h.confidence * 100)}%</span>
                              )}
                              <a href={safeHref(h.link)} target="_blank" rel="noreferrer" style={{ color: 'var(--blue)', wordBreak: 'break-all' }}>{h.title || h.link}</a>
                            </div>
                            {h.reason && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', fontStyle: 'italic', marginTop: 'var(--space-0-5)' }}>{h.reason}</div>}
                            {h.snippet && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--space-0-5)' }}>{h.snippet}</div>}
                          </div>
                        ))}
                        {unsure.length > 0 && (
                          <div data-nogreek style={{ marginTop: confident.length ? 6 : 0, display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
                            <div style={{ fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>Not ≥90% — shown just in case ({unsure.length})</div>
                            {unsure.map((h, j) => (
                              <div key={`u${j}`} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', opacity: 0.7 }}>
                                {typeof h.confidence === 'number' && (
                                  <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', padding: 'var(--space-0-5) var(--space-1-5)', borderRadius: 'var(--radius-xs)', background: 'var(--bg-elevated)', color: 'var(--text-muted)' }}>{Math.round(h.confidence * 100)}%</span>
                                )}
                                <a href={safeHref(h.link)} target="_blank" rel="noreferrer" style={{ fontSize: 'var(--text-xs)', color: 'var(--blue)', wordBreak: 'break-all' }}>{h.title || h.link}</a>
                              </div>
                            ))}
                          </div>
                        )}
                      </>)}
                    </div>
                  )}
                </div>
                );
              })}
            </div>
          </div>
        ))}
      </>)}
    </>);
  }

  function renderBreach() {
    const r = breachResult;
    const dh = r?.dehashed ?? null;
    const hibpData = r?.hibp ?? null;
    const dehashed = (dh?.results ?? []) as Array<Record<string, unknown>>;
    return (<>
      <div style={SECTION}>
        <div style={LABEL}>DATA BREACH LOOKUP</div>
        <input value={breachQuery} onChange={e => setBreachQuery(e.target.value)} placeholder="email / username / domain / name" style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2)' }} />
        <div style={{ display: 'flex', gap: 'var(--space-1-5)', marginBottom: 'var(--space-2)' }}>
          {['email', 'username', 'domain', 'name'].map(t => (
            <button key={t} onClick={() => setBreachType(t)} style={{ ...pill(breachType === t), flex: 1, padding: 'var(--space-1) 0', fontSize: 'var(--text-xs)', textTransform: 'uppercase' }}>{t}</button>
          ))}
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-3)', marginBottom: 'var(--space-2-5)' }}>
          {[['dehashed', 'Dehashed'], ['hibp', 'HIBP']].map(([key, lbl]) => (
            <label key={key} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', cursor: 'pointer', margin: 0 }}>
              <input type="checkbox" checked={breachSources.has(key)} onChange={() => setBreachSources(p => toggle(p, key))} style={{ width: 'auto' }} />{lbl}
            </label>
          ))}
        </div>
        <Button variant="primary" style={{ width: '100%', fontSize: 'var(--text-base)' }} disabled={!breachQuery.trim() || breachLoading || breachSources.size === 0} onClick={searchBreaches}>{breachLoading ? 'Searching…' : 'Search Breaches'}</Button>
        {breachError && <Alert tone="error" style={{ marginTop: 'var(--space-2)' }}>{breachError}</Alert>}
      </div>
      {r && (<>
        {dh && (
          !dh.configured ? <InfoBox link={dh.manual_link} text="Dehashed not configured — search manually →" />
          : dh.error ? <Alert tone="error">Dehashed error: {dh.error}</Alert>
          : (
            <div data-nogreek style={SECTION}>
              <div style={LABEL}>DEHASHED — {dh.total ?? dehashed.length} results</div>
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' }}>
                  <thead><tr style={{ color: 'var(--text-muted)', textAlign: 'left' }}>{['email', 'username', 'password', 'hash', 'type', 'phone', 'database'].map(h => <th key={h} style={{ padding: 'var(--space-1) var(--space-1-5)', borderBottom: '1px solid var(--border)' }}>{h}</th>)}</tr></thead>
                  <tbody>
                    {dehashed.map((row, i) => {
                      const hash = str(row.hashed_password) || str(row.hash);
                      const pw = str(row.password);
                      const pwShown = pwRevealed.has(i);
                      return (
                      <tr key={i} style={{ color: 'var(--text-secondary)' }}>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)' }}>{str(row.email)}</td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)' }}>{str(row.username)}</td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)', color: pw ? 'var(--red)' : 'inherit' }}>
                          {pw ? (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)' }}>
                              <span style={{ userSelect: pwShown ? 'text' : 'none', letterSpacing: pwShown ? 'normal' : '0.15em' }}>{pwShown ? pw : '••••••••'}</span>
                              <button type="button" onClick={() => setPwRevealed(p => toggle(p, i))} title={pwShown ? 'Hide password' : 'Reveal password'} aria-label={pwShown ? 'Hide password' : 'Reveal password'} aria-pressed={pwShown} style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer', color: 'var(--text-muted)', fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{pwShown ? 'hide' : 'show'}</button>
                            </span>
                          ) : '—'}
                        </td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)', wordBreak: 'break-all', color: hash ? 'var(--yellow)' : 'inherit' }}>{hash || '—'}</td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)', color: 'var(--text-muted)' }}>{hash ? identifyHash(hash) : '—'}</td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)' }}>{str(row.phone) || '—'}</td>
                        <td style={{ padding: 'var(--space-1) var(--space-1-5)' }}>{str(row.database_name) || str(row.database)}</td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )
        )}
        {hibpData && (
          !hibpData.configured ? <InfoBox link={hibpData.manual_link} text="HIBP not configured — search manually →" />
          : hibpData.error ? <Alert tone="error">HIBP error: {hibpData.error}</Alert>
          : (
            <div data-nogreek style={SECTION}>
              <div style={LABEL}>HAVE I BEEN PWNED — {hibpData.breaches.length} breaches</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1-5)' }}>
                {(hibpData.breaches as Array<Record<string, unknown> | string>).map((b, i) => {
                  const name = typeof b === 'string' ? b : (str(b.Name) || str(b.Title) || 'breach');
                  const desc = typeof b === 'string' ? '' : str(b.Description);
                  const breachDate = typeof b === 'string' ? '' : (str(b.BreachDate) || str(b.AddedDate));
                  const dataClasses = typeof b === 'string' ? [] : ((b.DataClasses as string[] | undefined) ?? []);
                  return (
                    <div key={i} style={CARD}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
                        <span style={{ ...CHIP, cursor: 'default', background: 'rgba(239,68,68,0.1)', borderColor: 'var(--red)', color: 'var(--red)' }}>{name}</span>
                        {breachDate && <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{breachDate}</span>}
                      </div>
                      {dataClasses.length > 0 && (
                        <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-secondary)', marginTop: 'var(--space-1)' }}>
                          Leaked: {dataClasses.join(', ')}
                        </div>
                      )}
                      {desc && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--space-1)' }}>{desc.replace(/<[^>]+>/g, '').slice(0, 200)}</div>}
                    </div>
                  );
                })}
              </div>
            </div>
          )
        )}
        {r.manual_links?.length > 0 && (
          <div style={SECTION}>
            <div style={LABEL}>MANUAL SOURCES</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1-5)' }}>{r.manual_links.map(l => <LinkChip key={l.label} href={l.url} label={l.label} />)}</div>
          </div>
        )}
        <Button variant="secondary" style={{ fontSize: 'var(--text-sm)' }} onClick={saveBreach}>Save Results as Finding</Button>
      </>)}
    </>);
  }
}

function InfoBox({ link, text }: { link: string; text: string }) {
  return (
    <div style={{ background: 'rgba(234,179,8,0.08)', border: '1px solid rgba(234,179,8,0.3)', borderRadius: 'var(--radius-sm)', padding: 'var(--space-3)' }}>
      <a href={safeHref(link)} target="_blank" rel="noopener noreferrer" style={{ color: 'var(--yellow)', fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', textDecoration: 'none' }}>⚠ {text}</a>
    </div>
  );
}

function buildFindingSummary(f: FindingEvent): string {
  const d = f.data;
  if (!d || f.status === 'error') return d?.error ? `error: ${d.error}` : '';
  switch (f.check) {
    case 'whois': return Object.entries((d.parsed ?? {}) as Record<string, string>).slice(0, 6).map(([k, v]) => `${k}: ${v}`).join('\n');
    case 'dns': return Object.entries((d.records ?? {}) as Record<string, string[]>).map(([t, vs]) => `${t}: ${vs.join(', ')}`).join('\n');
    case 'subdomains': {
      const subs = (d.subdomains ?? []) as Array<{ host: string; ip: string }>;
      return subs.length ? `${subs.length} found:\n` + subs.slice(0, 12).map(s => `  ${s.host}${s.ip ? ' → ' + s.ip : ''}`).join('\n') : 'none found';
    }
    case 'cert_transparency': {
      const subs = (d.unique_names ?? []) as string[];
      const total = (d.total ?? subs.length) as number;
      const lines = [`${total} subdomains (CT)`];
      const sources = d.sources as Record<string, string> | undefined;
      if (sources) lines.push('sources: ' + Object.entries(sources).map(([k, v]) => `${k}=${v}`).join(', '));
      const wild = (d.wildcards ?? []) as string[];
      if (wild.length) lines.push(`wildcards: ${wild.slice(0, 5).join(', ')}`);
      lines.push(...subs.slice(0, 14).map(n => `  ${n}`));
      return lines.join('\n');
    }
    case 'asn': return String(d.raw ?? '').split('\n').slice(0, 4).join('\n');
    case 'reverse_ip': {
      const hosts = (d.hosts ?? []) as string[];
      return hosts.length ? `${hosts.length} co-hosted:\n` + hosts.slice(0, 8).map(h => `  ${h}`).join('\n') : 'none';
    }
    case 'http_probe': {
      const best = (d.best ?? {}) as Record<string, unknown>;
      if (!best.status) return 'unreachable';
      if (best.off_scope_redirect) return `${best.url} → ${best.status}\n⚠ redirects off-scope to ${best.off_scope_redirect} (not fingerprinted)`;
      const lines = [`${best.url} → ${best.status}`, `title: ${best.title || '(none)'}`];
      const tech = best.technologies as string[] | undefined; if (tech?.length) lines.push(`tech: ${tech.join(', ')}`);
      const h = best.headers as Record<string, string> | undefined;
      if (h?.['server']) lines.push(`server: ${h['server']}`);
      if (h?.['x-powered-by']) lines.push(`x-powered-by: ${h['x-powered-by']}`);
      const sec = best.security as { grade?: string; missing?: string[]; weak?: string[] } | undefined;
      if (sec?.grade) {
        lines.push(`security headers: grade ${sec.grade}`);
        if (sec.missing?.length) lines.push(`  missing: ${sec.missing.join(', ')}`);
        (sec.weak ?? []).slice(0, 4).forEach(w => lines.push(`  ⚠ ${w}`));
      }
      return lines.join('\n');
    }
    case 'tls': {
      if (d.error) return `TLS: ${d.error}`;
      const san = (d.san_hosts ?? []) as string[];
      const issues = (d.issues ?? []) as string[];
      const lines = [
        `${d.subject_cn || '(no CN)'} — issuer ${d.issuer_cn || d.issuer_org || '?'}`,
        `${d.tls_protocol || '?'}${d.cipher ? ' · ' + d.cipher : ''}`,
        `expires: ${String(d.not_after ?? '').slice(0, 10)} (${d.days_until_expiry} days)`,
      ];
      if (issues.length) lines.push(...issues.map(i => `  ⚠ ${i}`));
      if (san.length) lines.push(`${san.length} SAN host(s):`, ...san.slice(0, 16).map(h => `  ${h}`));
      return lines.join('\n');
    }
    case 'common_paths': {
      const found = (d.found ?? []) as Array<{ path: string; status: number }>;
      return found.length ? found.map(x => `${x.path} [${x.status}]`).join('\n') : 'no interesting paths found';
    }
    case 'port_scan': {
      const open = (d.open_ports ?? []) as Array<{ port: number; banner: string }>;
      return open.length ? `Open: ${open.map(p => p.port).join(', ')}\n` + open.filter(p => p.banner).map(p => `  :${p.port} → ${p.banner}`).join('\n') : 'no open ports in common set';
    }
    case 'wayback': {
      const total = (d.total ?? 0) as number;
      const sensitive = (d.sensitive ?? []) as Array<{ url: string; timestamp: string }>;
      if (d.error) return String(d.error);
      if (!total) return 'no archived URLs';
      const lines = [`${total} archived URLs`];
      if (sensitive.length) {
        lines.push(`${sensitive.length} sensitive:`);
        lines.push(...sensitive.slice(0, 12).map(s => `  ${s.url}`));
      } else {
        lines.push('no sensitive paths flagged');
      }
      return lines.join('\n');
    }
    case 'mail_auth': {
      const lines = [
        `SPF:   ${d.spf ? String(d.spf).slice(0, 80) : '(none)'}`,
        `DMARC: ${d.dmarc_policy ? `p=${d.dmarc_policy}` : '(none)'}`,
        `DKIM:  ${((d.dkim ?? []) as unknown[]).length} selector(s)`,
        `Spoofable: ${d.spoofable ? `YES — ${d.spoof_reason ?? 'SPF weak and DMARC unenforced'}` : 'no'}`,
      ];
      const issues = (d.issues ?? []) as string[];
      if (issues.length) lines.push('issues:', ...issues.map(i => `  ⚠ ${i}`));
      return lines.join('\n');
    }
    case 'github': {
      if (d.configured === false) return '';        // no token — inert, don't clutter the log
      if (d.error) return String(d.error);
      const subs = (d.subdomains ?? []) as string[];
      const eps = (d.endpoints ?? []) as string[];
      const repos = (d.repos ?? []) as string[];
      const secrets = (d.secrets ?? []) as Array<{ detector?: string; repo?: string; file?: string }>;
      const lines = [`${subs.length} subdomains · ${eps.length} endpoints · ${repos.length} repos · ${secrets.length} leaked secret(s)`];
      if (secrets.length) { lines.push('secrets:'); lines.push(...secrets.slice(0, 12).map(s => `  [${s.detector ?? '?'}] ${s.repo ?? ''} ${s.file ?? ''}`)); }
      if (subs.length) lines.push('github subdomains:', ...subs.slice(0, 12).map(s => `  ${s}`));
      return lines.join('\n');
    }
    case 'msft': {
      if (!d.uses_m365) return '';                  // not an M365 tenant — nothing to show
      const lines = [`Microsoft 365 tenant — ${d.federation ?? d.namespace_type ?? ''}`];
      if (d.tenant_id) lines.push(`  tenant id: ${d.tenant_id}`);
      if (d.federation_brand) lines.push(`  brand: ${d.federation_brand}`);
      if (d.auth_url) lines.push(`  ADFS: ${d.auth_url}`);
      return lines.join('\n');
    }
    case 'otx_urls': {
      const urls = (d.urls ?? []) as string[];
      if (!urls.length) return '';
      const lines = [`${d.count ?? urls.length} historical URL(s) via AlienVault OTX`];
      lines.push(...urls.slice(0, 16).map(u => `  ${u}`));
      return lines.join('\n');
    }
    case 'nuclei': {
      if (d.installed === false) return 'nuclei not installed (apt install nuclei)';
      if (d.error) return String(d.error);
      const fs = (d.findings ?? []) as Array<{ severity: string; name: string; matched_at: string }>;
      if (!fs.length) return 'no nuclei findings (exposure / misconfig / default-login / takeover / cve)';
      const sc = (d.severity_counts ?? {}) as Record<string, number>;
      const lines = [Object.entries(sc).map(([s, n]) => `${n} ${s}`).join(', ')];
      lines.push(...fs.slice(0, 16).map(f => `  [${f.severity}] ${f.name} → ${f.matched_at}`));
      return lines.join('\n');
    }
    case 'dnstwist': {
      if (d.installed === false) return 'dnstwist not installed';
      if (d.error) return String(d.error);
      const reg = (d.registered ?? []) as Array<{ domain: string; fuzzer: string; ips: string[]; ns: string[]; mx: string[] }>;
      if (!reg.length) return 'no registered lookalike domains found';
      const lines = [`${reg.length} registered lookalikes (${d.with_mx ?? 0} mail-capable):`];
      for (const r of reg.slice(0, 20)) {
        lines.push(`  ${r.domain}  (${r.fuzzer})`);
        if (r.ips?.length) lines.push(`     A:  ${r.ips.join(', ')}`);
        if (r.ns?.length) lines.push(`     NS: ${r.ns.join(', ')}`);
        if (r.mx?.length) lines.push(`     MX: ${r.mx.join(', ')}`);
      }
      return lines.join('\n');
    }
    case 'zone_transfer': {
      const ns = (d.nameservers ?? []) as string[];
      if (!ns.length) return 'no nameservers found';
      if (d.vulnerable) {
        const vuln = ((d.transfers ?? []) as Array<{ ns: string; ok: boolean; records: number }>).filter(t => t.ok);
        return ['⚠ VULNERABLE — zone transfer (AXFR) allowed:', ...vuln.map(t => `  ${t.ns} → ${t.records} records dumped`)].join('\n');
      }
      return `zone transfer refused by all ${ns.length} nameservers (good)`;
    }
    case 'dns_graph': {
      const nodes = (d.nodes ?? []) as Array<{ host: string; kind: string; ips: string[] }>;
      const ips = (d.ips ?? {}) as Record<string, { asn?: string; org?: string; ptr?: string }>;
      const orgs = [...new Set(Object.values(ips).map(v => v.org).filter(Boolean))];
      const lines = [`${nodes.length} hosts → ${Object.keys(ips).length} IPs across ${orgs.length} providers`];
      lines.push(...orgs.slice(0, 10).map(o => `  ${o}`));
      return lines.join('\n');
    }
    case 'theharvester': {
      if (d.installed === false) return 'theHarvester not installed (apt install theharvester)';
      if (d.error) return String(d.error);
      const hosts = (d.hosts ?? []) as Array<{ host: string; ip: string }>;
      const emails = (d.emails ?? []) as string[];
      const lines = [`${hosts.length} hosts, ${emails.length} emails`];
      if (emails.length) lines.push('emails:', ...emails.slice(0, 10).map(e => `  ${e}`));
      if (hosts.length) lines.push('hosts:', ...hosts.slice(0, 14).map(h => `  ${h.host}${h.ip ? ' → ' + h.ip : ''}`));
      return lines.join('\n');
    }
    case 'subfinder': {
      if (d.installed === false) return 'subfinder not installed (apt install subfinder)';
      if (d.error) return String(d.error);
      const subs = (d.subdomains ?? []) as Array<{ host: string }>;
      const lines = [`${subs.length} subdomains via subfinder`];
      if (subs.length) lines.push(...subs.slice(0, 16).map(s => `  ${s.host}`));
      return lines.join('\n');
    }
    case 's3scanner': {
      if (d.installed === false) return 's3scanner not installed (go install github.com/sa7mon/s3scanner@latest)';
      if (d.error) return String(d.error);
      const buckets = (d.buckets ?? []) as Array<{ name?: string; bucket?: string; provider?: string; region?: string; permissions?: string[]; perms?: string[]; open?: boolean }>;
      const scanned = (d.candidates_scanned ?? d.scanned ?? 0) as number;
      if (!buckets.length) return `no open buckets found (${scanned} candidate name(s) checked)`;
      const openCount = (d.open_count ?? buckets.filter(b => b.open || ((b.permissions ?? b.perms ?? []).length > 0)).length) as number;
      const lines = [`${buckets.length} bucket(s) exist, ${openCount} with public access (${scanned} candidates checked):`];
      for (const b of buckets.slice(0, 24)) {
        const name = b.name ?? b.bucket ?? '?';
        const perms = (b.permissions ?? b.perms ?? []) as string[];
        const loc = [b.provider, b.region].filter(Boolean).join('/');
        const flag = perms.length ? '⚠ ' : '';
        lines.push(`  ${flag}${name}${loc ? ` [${loc}]` : ''}${perms.length ? ` → ${perms.join(', ')}` : ' (exists, no public access)'}`);
      }
      return lines.join('\n');
    }
    case 'cloud_enum': {
      if (d.installed === false) return 'cloud-enum not installed (apt install cloud-enum)';
      if (d.error) return String(d.error);
      const finds = (d.findings ?? []) as Array<{ platform?: string; type?: string; url?: string; access?: string }>;
      if (!finds.length) return 'no cloud assets found (AWS/Azure/GCP)';
      const openCount = (d.open_count ?? finds.filter(f => f.access === 'public').length) as number;
      const lines = [`${finds.length} cloud asset(s) found across AWS/Azure/GCP, ${openCount} publicly accessible:`];
      for (const f of finds.slice(0, 24)) {
        const flag = f.access === 'public' ? '⚠ ' : '';
        const plat = (f.platform ?? '').toUpperCase();
        lines.push(`  ${flag}${plat}: ${f.url ?? '?'} [${f.access ?? 'protected'}]`);
      }
      return lines.join('\n');
    }
    case 'rdap': {
      if (d.error) return String(d.error);
      if (d.found === false) return String(d.note ?? 'no RDAP record');
      const reg = (d.registrant ?? {}) as { name?: string; org?: string; email?: string };
      const ev = (d.events ?? {}) as Record<string, string>;
      const emails = (d.emails ?? []) as string[];
      const lines = [`registrar: ${d.registrar || '?'}`];
      const who = reg.email || reg.org || reg.name;
      lines.push(`registrant: ${who || '(redacted)'}`);
      if (ev.registration) lines.push(`registered: ${ev.registration}`);
      if (ev.expiration) lines.push(`expires: ${ev.expiration}`);
      if (emails.length) lines.push(`contact emails: ${emails.slice(0, 6).join(', ')}`);
      return lines.join('\n');
    }
    case 'reverse_whois': {
      if (d.error) return String(d.error);
      const doms = (d.domains ?? []) as string[];
      if (!doms.length) return `no related domains for registrant '${d.term ?? ''}'`;
      return [`${d.count ?? doms.length} domains share registrant '${d.term ?? ''}':`,
        ...doms.slice(0, 20).map(x => `  ${x}`)].join('\n');
    }
    case 'people': {
      const ppl = (d.people ?? []) as Array<{ name: string; title?: string; source?: string; emails?: string[]; phones?: string[] }>;
      const srcs = (d.sources ?? {}) as Record<string, string>;
      if (!ppl.length) return `no named people found (SEC: ${srcs.sec ?? '?'}, ARIN: ${srcs.arin ?? '?'})`;
      const lines = [`${ppl.length} named people (${d.company || d.org || 'org'}):`];
      lines.push(...ppl.slice(0, 14).map(p => {
        const bits = [p.name, p.title ? `— ${p.title}` : '', `[${p.source ?? ''}]`].filter(Boolean).join(' ');
        const contact = [...(p.emails ?? []), ...(p.phones ?? [])].join(', ');
        return `  ${bits}${contact ? `\n    ${contact}` : ''}`;
      }));
      return lines.join('\n');
    }
    case 'content_harvest': {
      if (d.off_scope_redirect) return `⚠ homepage redirects off-scope to ${d.off_scope_redirect} (not harvested)`;
      const emails = (d.emails ?? []) as string[];
      const social = (d.social ?? []) as string[];
      const lines: string[] = [];
      if (emails.length) lines.push(`${emails.length} emails:`, ...emails.slice(0, 10).map(e => `  ${e}`));
      if (social.length) lines.push(`${social.length} social/contact links:`, ...social.slice(0, 8).map(s => `  ${s}`));
      if (d.generator) lines.push(`generator: ${d.generator}`);
      return lines.length ? lines.join('\n') : 'no emails, social links, or generator found';
    }
    case 'shodan': {
      if (d.error) return String(d.error);
      const ports = (d.ports ?? []) as number[];
      const vulns = (d.vulns ?? []) as string[];
      const lines = [`${d.ip ?? ''}  ${d.org ? '· ' + d.org : ''}`.trim()];
      lines.push(ports.length ? `ports: ${ports.join(', ')}` : (d.note ? String(d.note) : 'no ports'));
      if (vulns.length) lines.push(`CVEs: ${vulns.slice(0, 12).join(', ')}`);
      return lines.join('\n');
    }
    case 'censys': {
      if (d.error) return String(d.error);
      const svcs = (d.services ?? []) as Array<{ port: number; service: string }>;
      const lines = [`${d.ip ?? ''}  AS${d.asn ?? '?'} ${d.as_name ? '(' + d.as_name + ')' : ''}`.trim()];
      lines.push(svcs.length
        ? `services: ${svcs.slice(0, 14).map(s => `${s.port}/${s.service || '?'}`).join(', ')}`
        : (d.note ? String(d.note) : 'no services'));
      return lines.join('\n');
    }
    case 'abuseipdb': {
      if (d.error) return String(d.error);
      if (d.configured === false) return 'AbuseIPDB not configured';
      const score = Number(d.abuse_score ?? 0);
      const lines = [`${d.ip ?? ''}  abuse confidence ${score}%`.trim()];
      lines.push(`${d.total_reports ?? 0} reports from ${d.distinct_reporters ?? 0} sources`);
      if (d.usage_type) lines.push(`usage: ${d.usage_type}`);
      if (d.isp) lines.push(`ISP: ${d.isp}${d.country ? ' (' + d.country + ')' : ''}`);
      if (d.is_tor) lines.push('⚠ TOR exit node');
      if (d.last_reported_at) lines.push(`last reported: ${d.last_reported_at}`);
      return lines.join('\n');
    }
    case 'darkweb': {
      if (d.error) return String(d.error);
      const res = (d.results ?? []) as Array<{ title: string; url: string }>;
      if (!res.length) return `no dark-web mentions of ${d.query ?? 'target'}`;
      return [`${res.length} mention(s) of ${d.query ?? ''}:`,
        ...res.slice(0, 12).map(x => `  ${x.title}\n    ${x.url}`)].join('\n');
    }
    case 'breach_creds': {
      if (d.error) return String(d.error);
      if (d.message) return String(d.message);
      const results = (d.results ?? []) as Array<{ email: string; has_password?: boolean; databases?: string[]; years?: string[]; hibp?: Array<{ name: string }> }>;
      if (!results.length) return `checked ${d.queried ?? 0} email(s) — none found in breach data`;
      const lines = [`${d.matched ?? results.length} of ${d.queried ?? 0} in breach data via ${((d.sources as string[]) ?? []).join('/')} · ${d.plaintext ?? 0} plaintext:`];
      for (const r of results.slice(0, 20)) {
        const src = (r.databases && r.databases.length ? r.databases.slice(0, 3).join(', ') : (r.hibp ?? []).map(h => h.name).slice(0, 3).join(', '));
        const yr = (r.years && r.years.length) ? ` (${r.years.join(', ')})` : '';
        lines.push(`  ${r.has_password ? '[pw]' : '•'} ${r.email}${src ? '  [' + src + yr + ']' : ''}`);
      }
      return lines.join('\n');
    }
    case 'phone': {
      if (d.error) return String(d.error);
      if (d.valid === false) return 'invalid / unverifiable number';
      return [
        `${d.number ?? ''} — ${d.valid ? 'valid' : 'unknown'}`,
        d.country ? `country: ${d.country}${d.location ? ' / ' + d.location : ''}` : '',
        d.carrier ? `carrier: ${d.carrier}` : '',
        d.line_type ? `line: ${d.line_type}` : '',
      ].filter(Boolean).join('\n');
    }
    default: return JSON.stringify(d).slice(0, 200);
  }
}

// ── Structured finding blocks (data-dense checks) ───────────────────────────
const DETAIL_PRE: CSSProperties = { margin: 'var(--space-0-5) 0 var(--space-1) var(--space-5)', fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' };
const CHIP_SD: CSSProperties = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', color: 'var(--text-secondary)', background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)', padding: 'var(--space-0-5) var(--space-1-5)', whiteSpace: 'nowrap' };
const BLOCK: CSSProperties = { margin: 'var(--space-1) 0 var(--space-1-5) var(--space-5)', display: 'flex', flexDirection: 'column', gap: 'var(--space-1-5)' };

function srcColor(status: string): string {
  if (status === 'ok') return 'var(--green)';
  if (status.includes('rate')) return 'var(--yellow)';
  return 'var(--red)';
}

// Cert-transparency can surface thousands of subdomains; render a sane cap as DOM chips
// (the scroll box already clips them visually) and note the remainder rather than drop them.
const MAX_SUB_CHIPS = 300;

function CertBlock({ d }: { d: Record<string, unknown> }) {
  const subs = (d.unique_names ?? d.subdomains ?? []) as string[];
  const total = (d.total ?? subs.length) as number;
  const sources = (d.sources ?? {}) as Record<string, string>;
  const wild = (d.wildcards ?? []) as string[];
  const issuers = (d.issuers ?? []) as Array<{ ca: string; count: number }>;
  return (
    <div style={BLOCK}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', flexWrap: 'wrap' }}>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>{total} subdomain{total === 1 ? '' : 's'}</span>
        {Object.entries(sources).map(([k, v]) => (
          <span key={k} title={`${k}: ${v}`} style={{ fontSize: 'var(--text-2xs)', padding: 'var(--space-0-5) var(--space-1-5)', borderRadius: 999, color: srcColor(v), border: `1px solid ${srcColor(v)}` }}>
            {k} {v === 'ok' ? '✓' : v}
          </span>
        ))}
      </div>
      {wild.length > 0 && (
        <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>wildcards: {wild.slice(0, 6).join('   ')}</div>
      )}
      {subs.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)', maxHeight: 140, overflowY: 'auto' }}>
          {subs.slice(0, MAX_SUB_CHIPS).map(s => <span key={s} style={CHIP_SD}>{s}</span>)}
          {subs.length > MAX_SUB_CHIPS && (
            <span style={{ ...CHIP_SD, color: 'var(--text-muted)', borderStyle: 'dashed' }}>
              showing {MAX_SUB_CHIPS} of {subs.length}
            </span>
          )}
        </div>
      )}
      {issuers.length > 0 && (
        <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>CAs: {issuers.slice(0, 4).map(i => `${i.ca} (${i.count})`).join('   ·   ')}</div>
      )}
    </div>
  );
}

function PortBlock({ d }: { d: Record<string, unknown> }) {
  const open = (d.open_ports ?? []) as Array<{ port: number; banner: string }>;
  if (!open.length) return <div style={{ ...DETAIL_PRE }}>no open ports in common set</div>;
  return (
    <div style={{ ...BLOCK, flexDirection: 'row', flexWrap: 'wrap' }}>
      {open.map(p => (
        <span key={p.port} title={p.banner || undefined} style={{ ...CHIP_SD, color: 'var(--purple-bright)', borderColor: 'var(--purple-dim)' }}>
          {p.port}{p.banner ? ' ·' : ''}
        </span>
      ))}
    </div>
  );
}

function FindingBlock({ f }: { f: FindingEvent }) {
  const d = f.data;
  if (f.status === 'error') return <pre style={DETAIL_PRE}>{String((d as { error?: string })?.error ?? 'error')}</pre>;
  if (f.check === 'cert_transparency') return <CertBlock d={d} />;
  if (f.check === 'port_scan') return <PortBlock d={d} />;
  if (f.check === 'dns_graph') return <DnsMap data={d as DnsGraph} />;
  if (f.check === 'github') return <GithubBlock d={d as Record<string, unknown>} />;
  if (f.check === 'msft') return <MsftBlock d={d as Record<string, unknown>} />;
  if (f.check === 'people') return <PeopleBlock d={d as Record<string, unknown>} />;
  const s = buildFindingSummary(f);
  return s ? <pre style={DETAIL_PRE}>{s}</pre> : null;
}

// email_status → a small confidence badge. 'confirmed' (Hunter.io) is authoritative and
// reads as a solid green chip; 'verified' (MX/SMTP-checked) a green outline; 'candidate'
// (name-permuted, unverified) a muted orange outline. Rows with no status (SEC/ARIN POCs)
// get no badge. Label blends toward --text-primary (badge-contrast idiom) so it stays
// legible in both themes. The state word is a fixed vocabulary, not operator data.
function EmailStatusBadge({ status }: { status?: string }) {
  const s = (status || '').toLowerCase();
  if (s !== 'confirmed' && s !== 'verified' && s !== 'candidate') return null;
  const base = s === 'candidate' ? 'var(--orange)' : 'var(--green)';
  const solid = s === 'confirmed';
  const title = s === 'confirmed' ? 'Confirmed by the source (e.g. Hunter.io)'
    : s === 'verified' ? 'Verified: the email domain has valid MX (and SMTP, if probed)'
      : 'Candidate: name-permuted from the org email pattern, not yet verified';
  return (
    <span title={title} style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', textTransform: 'uppercase',
      letterSpacing: '0.06em', whiteSpace: 'nowrap', borderRadius: 'var(--radius-xs)', padding: '0 var(--space-1)',
      color: solid ? 'var(--bg-black)' : `color-mix(in srgb, ${base} 45%, var(--text-primary))`,
      background: solid ? base : `color-mix(in srgb, ${base} 12%, transparent)`,
      border: `1px solid color-mix(in srgb, ${base} ${solid ? 70 : 35}%, transparent)` }}>
      {s}
    </span>
  );
}

// Named-people OSINT results (SEC/ARIN/Hunter/LinkedIn), rendered as structured rows so each
// discovered email can carry an email_status confidence badge — the text fallback flattened
// this and dropped the status. Mirrors GithubBlock's summary-line + rows shape.
function PeopleBlock({ d }: { d: Record<string, unknown> }) {
  const ppl = (d.people ?? []) as Array<{ name: string; title?: string; source?: string; emails?: string[]; phones?: string[]; email_status?: string }>;
  const srcs = (d.sources ?? {}) as Record<string, string>;
  if (!ppl.length) return <pre style={DETAIL_PRE}>{`no named people found (SEC: ${srcs.sec ?? '?'}, ARIN: ${srcs.arin ?? '?'})`}</pre>;
  const org = String(d.company || d.org || 'org');
  return (
    <div style={BLOCK}>
      <div style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' }}>
        <span data-nogreek>{ppl.length}</span> named people (<span data-nogreek>{org}</span>)
      </div>
      {ppl.slice(0, 30).map((p, i) => (
        <div key={`${p.name}-${i}`} style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-1-5)', flexWrap: 'wrap',
          fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
          <span data-nogreek style={{ color: 'var(--text-primary)' }}>{p.name}</span>
          {p.title && <span data-nogreek style={{ color: 'var(--text-secondary)' }}>— {p.title}</span>}
          {p.source && <span data-nogreek style={{ color: 'var(--text-muted)', fontSize: 'var(--text-2xs)' }}>[{p.source}]</span>}
          {(p.emails ?? []).map(e => <span key={e} data-nogreek style={{ color: 'var(--text-secondary)', wordBreak: 'break-all' }}>{e}</span>)}
          <EmailStatusBadge status={p.email_status} />
          {(p.phones ?? []).map(ph => <span key={ph} data-nogreek style={{ color: 'var(--text-secondary)' }}>{ph}</span>)}
        </div>
      ))}
      {ppl.length > 30 && <span style={{ color: 'var(--text-muted)' }}>+{ppl.length - 30} more</span>}
    </div>
  );
}

function GithubBlock({ d }: { d: Record<string, unknown> }) {
  if (d.configured === false) return null;
  if (d.error) return <pre style={DETAIL_PRE}>{String(d.error)}</pre>;
  const subs = (d.subdomains ?? []) as string[];
  const eps = (d.endpoints ?? []) as string[];
  const repos = (d.repos ?? []) as string[];
  const secrets = (d.secrets ?? []) as Array<{ detector?: string; repo?: string; file?: string; link?: string }>;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
      <div style={{ color: 'var(--text-muted)' }}>
        {subs.length} subdomains · {eps.length} endpoints · {repos.length} repos ·{' '}
        <span style={{ color: secrets.length ? 'var(--red)' : 'var(--text-muted)', fontWeight: secrets.length ? 700 : 400 }}>
          {secrets.length} leaked secret{secrets.length === 1 ? '' : 's'}
        </span>
      </div>
      {secrets.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)', borderLeft: '2px solid var(--red)', paddingLeft: 'var(--space-2)' }}>
          {secrets.slice(0, 20).map((s, i) => (
            <div key={i} style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'baseline', flexWrap: 'wrap' }}>
              <span style={{ color: 'var(--red)', fontWeight: 700 }}>[{s.detector ?? '?'}]</span>
              {s.link
                ? <a href={safeHref(s.link)} target="_blank" rel="noopener noreferrer" style={{ color: 'var(--blue)', wordBreak: 'break-all', textDecoration: 'none' }}>{s.repo ?? ''} {s.file ?? ''}</a>
                : <span style={{ color: 'var(--text-secondary)', wordBreak: 'break-all' }}>{s.repo ?? ''} {s.file ?? ''}</span>}
            </div>
          ))}
        </div>
      )}
      {subs.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)' }}>
          {subs.slice(0, 30).map(sd => <span key={sd} style={CHIP_SD}>{sd}</span>)}
          {subs.length > 30 && <span style={{ color: 'var(--text-muted)' }}>+{subs.length - 30} more</span>}
        </div>
      )}
    </div>
  );
}

function MsftBlock({ d }: { d: Record<string, unknown> }) {
  if (!d.uses_m365) return <pre style={DETAIL_PRE}>Not a Microsoft 365 tenant ({String(d.namespace_type ?? 'unknown')}).</pre>;
  const row = (k: string, v: unknown) => v ? (
    <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
      <span style={{ color: 'var(--text-muted)', minWidth: 90 }}>{k}</span>
      <span style={{ color: 'var(--text-secondary)', wordBreak: 'break-all' }}>{String(v)}</span>
    </div>
  ) : null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
      <div style={{ color: 'var(--purple-bright)', fontWeight: 600 }}>Microsoft 365 / Entra tenant</div>
      {row('Federation', d.federation ?? d.namespace_type)}
      {row('Tenant ID', d.tenant_id)}
      {row('Brand', d.federation_brand)}
      {row('ADFS URL', d.auth_url)}
      {row('Cloud', d.cloud)}
    </div>
  );
}


// Passive-scan Codex — a static reference of exactly what the recon scan runs and what each
// command does, grouped by when it fires. Styled to match the Active tab's Codex.
const RECON_CODEX: { title: string; note?: string; rows: [string, string][] }[] = [
  { title: 'Always — every scan', rows: [
    ['whois <target>', 'Registrar, creation/expiry dates, registrant org and nameservers.'],
    ['DoH → A / AAAA / MX / NS / TXT / SOA / CAA', 'Core DNS footprint: addresses, mail exchangers, nameservers and policy records.'],
    ['crt.sh + passive sources → subdomains', 'Aggregate subdomains from certificate transparency and passive datasets.'],
    ['GET crt.sh/?q=%25.<domain>&output=json', 'Certificate transparency: every hostname ever issued a TLS cert, incl. internal/staging names.'],
    ['Team Cymru + RIPEstat', 'ASN / netblock: the AS org announcing the route (on-prem vs cloud) and its owning prefix.'],
    ['web.archive.org CDX', 'Wayback URLs: historic crawled paths, backups and leaked artifacts.'],
    ['DNS TXT → SPF / DMARC / DKIM', 'Mail-auth posture: how spoofable the domain is for phishing.'],
    ['SEC EDGAR + ARIN POCs', 'People / org: named individuals and the email pattern.'],
    ['reverse-IP lookup', 'Other hostnames sharing the resolved IP (shared-hosting neighbours).'],
  ] },
  { title: 'Domain targets only', note: 'skipped for a bare IP', rows: [
    ['theHarvester -d <domain> -b <sources>', 'Harvest emails, hostnames and IPs across many OSINT sources in one pass.'],
    ['subfinder -d <domain> -silent -all -json', 'Fast passive subdomain enumeration across dozens of sources.'],
    ['sublist3r -d <domain>', 'Search-engine + passive subdomain enumeration (corroboration).'],
    ['dnsrecon -d <domain>', 'Standard DNS enumeration: records, common subdomains, misconfigurations.'],
    ['dnstwist -r -f json --fuzzers …', 'Registered look-alike / typosquat domains usable to phish the client.'],
    ['s3scanner scan', 'Open / misconfigured cloud storage buckets guessed from the org + domain.'],
    ['cloud_enum -k <keyword>', 'Public AWS / Azure / GCP assets tied to the org keyword.'],
    ['dig AXFR @<ns> <domain>', 'Attempt a full DNS zone transfer against each nameserver.'],
    ['GET rdap.org/domain/<domain>', 'RDAP: structured registration data, the successor to WHOIS.'],
    ['GitHub code search', 'Leaked credentials, keys and internal references in public repos.'],
    ['msftrecon', 'Microsoft 365 tenant recon: tenant id, federation and tenant domains.'],
    ['OTX indicators/domain/<domain>', 'URLs AlienVault OTX has observed for the domain.'],
  ] },
  { title: 'Opt-in', note: 'off unless you enable it', rows: [
    ['amass enum -passive -d <domain>', 'Thorough passive subdomain enumeration — slow and memory-heavy.'],
    ['ahmia dark-web search', 'Clearnet index of onion mentions: titles + URLs only, never fetched.'],
  ] },
  { title: 'Key-gated', note: 'only when the API key is set', rows: [
    ['api.shodan.io host/<ip>', 'Internet-exposed ports, banners and known CVEs for the host.'],
    ['search.censys.io hosts/<ip>', 'Services, certificates and software for the host.'],
    ['api.abuseipdb.com check', 'IP reputation / abuse-report score for the resolved address.'],
  ] },
];

function ReconCodexModal({ onClose }: { onClose: () => void }) {
  const lead: CSSProperties = { color: 'var(--text-secondary)', fontSize: 'var(--text-base)', lineHeight: 1.5 };
  return (
    <Modal onClose={onClose} ariaLabel="Recon Codex — the passive scan" maxWidth={820}
      scroll padding="22px 26px 26px" card={{ position: 'relative' }}>
      <Button onClick={onClose} aria-label="Close Codex" variant="secondary" size="sm"
        style={{ position: 'absolute', top: 12, right: 14 }}>✕</Button>
        <h3 style={{ margin: '0 0 4px', fontSize: 16, color: 'var(--purple-bright)', letterSpacing: '0.06em' }}>Recon Codex</h3>
        <p style={{ margin: '0 0 4px', ...lead }}>
          Exactly what the passive scan runs, in order. Passive means no packets to the target's own
          infrastructure except plain DNS — everything else reads third-party datasets. Every command
          is audited under the engagement.
        </p>
        {RECON_CODEX.map(sec => (
          <Fragment key={sec.title}>
            <h4 style={{ margin: '18px 0 7px', fontSize: 'var(--text-xs)', letterSpacing: '0.07em', textTransform: 'uppercase',
              color: 'var(--purple-bright)', borderBottom: '1px solid var(--border)', paddingBottom: 4 }}>
              {sec.title}
              {sec.note ? <span style={{ color: 'var(--text-muted)', textTransform: 'none', letterSpacing: 0 }}> — {sec.note}</span> : null}
            </h4>
            <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '4px 16px' }}>
              {sec.rows.map(([cmd, desc]) => (
                <Fragment key={cmd}>
                  <dt data-nogreek style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--purple-bright)', whiteSpace: 'nowrap' }}>{cmd}</dt>
                  <dd style={{ margin: 0, color: 'var(--text-muted)', fontSize: 'var(--text-base)', lineHeight: 1.5 }}>{desc}</dd>
                </Fragment>
              ))}
            </dl>
          </Fragment>
        ))}
    </Modal>
  );
}
