import { useState, useRef, useMemo, useEffect, type CSSProperties, type DragEvent } from 'react';
import type { Engagement } from '../types';
import { parseAuto, openParserReport, mitreUrl, fetchOsintApiStatus, linkParserToEngagement, importParserToEngagement, rankInitialAccessFromZip, aiExtractParser, fetchLLMSettings, type ParseResult, type ParseTarget, type ImportToEngagementResult, type PentestToolsImportResult, type OsintPeopleImportResult, type InitialAccessResult, type AiExtractEvent } from '../api';
import { useAppEvent } from '../appEvents';
import { prefillChat } from '../chatPrefill';
import { PostureSection } from './PostureSection';
import { VirtualList } from './VirtualList';
import { AiParserReview } from './AiParserReview';
import { Badge, Button, IconButton } from './ui';

type SortKey = 'score' | 'name' | 'severity';
const SORT_LABELS: Record<SortKey, string> = { score: 'Score', name: 'Name', severity: 'Severity' };
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
// Above this many rows, switch the target list to windowed rendering.
const VIRTUALIZE_OVER = 100;

interface Props { engagement: Engagement | null; }

const SECTION: CSSProperties = { background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 6, padding: 12 };
const LABEL: CSSProperties = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--purple)', marginBottom: 8, letterSpacing: '0.08em' };
const CARD: CSSProperties = { background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 4, padding: '8px 10px' };
const MONO: CSSProperties = { fontFamily: 'var(--font-mono)' };

const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--yellow)', medium: 'var(--blue)', low: 'var(--text-muted)', info: 'var(--text-muted)',
};
const SEV_ORDER = ['critical', 'high', 'medium', 'low'];

function pill(active: boolean, color?: string): CSSProperties {
  return {
    background: active ? (color || 'var(--purple)') : 'var(--bg-black)',
    color: active ? 'var(--on-accent)' : 'var(--text-muted)',
    border: `1px solid ${active ? (color || 'var(--purple)') : 'var(--border)'}`,
    borderRadius: 4, cursor: 'pointer', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', padding: '3px 9px',
  };
}

// Plain-English meaning for each label the parser can emit, shown as a hover
// tooltip so the operator doesn't have to memorise the shorthand.
const TAG_DESC: Record<string, string> = {
  'kerberoastable': 'Service account with an SPN — request its Kerberos service ticket and crack it offline (no special rights needed).',
  'asrep-roastable': 'Kerberos pre-auth disabled — request the AS-REP and crack it offline; no credentials required.',
  'unconstrained-delegation': 'Unconstrained delegation — coerce a privileged target to authenticate to this host and capture its TGT → domain compromise.',
  'constrained-delegation': 'Constrained delegation configured — can impersonate users to the specific services it is trusted for.',
  'password-not-required': 'passwordNotReqd is set — the account may authenticate with an empty password; try it directly before cracking.',
  'reversible-encryption': 'AD stores a recoverable cleartext copy of the password — a DCSync or privileged read recovers the plaintext.',
  'cleartext-cred': 'A cleartext credential is stored in an LDAP attribute (often world-readable) — read it and log in directly.',
  'sid-history': 'SID history present — the account silently carries other SIDs’ rights; may hold hidden privileged access.',
  'adminCount': 'adminCount=1 — is/was in a protected group; a prime target for spraying, Kerberoasting, or lateral movement.',
  'pwd-never-expires': 'Password never expires — a cracked or leaked hash stays valid indefinitely.',
  'delegatable-admin': 'Privileged account NOT marked “sensitive / not for delegation” — coerce it to a delegation host and capture its TGT.',
  'gmsa': '(g)MSA managed service account — its auto-rotated password is readable by the principals allowed to retrieve it.',
  'stale-password': 'Password unchanged for 2+ years — likely weak, reused, or forgotten.',
  'pwd-5y+': 'Password unchanged for 5+ years — very likely weak/reused; prioritise for cracking.',
  'webdav': 'WebClient/WebDAV running — coercible to authenticate over HTTP for NTLM relay (RBCD, or ADCS web enrollment).',
  'eol-os': 'End-of-life / unsupported OS — unpatched and exploitable via known remote-service CVEs.',
  'machineaccountquota': 'MachineAccountQuota > 0 — any domain user can create computer accounts (Resource-Based Constrained Delegation / Kerberos relay).',
  'high-value-group': 'High-value group — not a flaw itself, but compromising any member inherits its privileges.',
  'tier-0': 'Tier 0 / high-value asset (DC, Domain Admin, or marked high-value) — a crown-jewel target.',
  'owned': 'Marked as owned / already compromised in BloodHound.',
  'disabled': 'Account is disabled — cannot authenticate; kept visible but de-ranked.',
  'disabled-privileged': 'Privileged but currently disabled — re-enabling it (if you gain the rights) restores its access.',
  'quick-win': 'Quick win — exploitable with no prerequisites or a single hop; a good place to start.',
  'attack-path': 'Sits on a control path (ACL / group / admin edges) to a high-value Tier-0 target — see the reason for the exact chain.',
  // ADCS
  'ADCS-ESC1': 'ADCS ESC1 — enrollee-supplied-subject auth template with no approval: request a cert as a Domain Admin and PKINIT.',
  'ADCS-ESC2': 'ADCS ESC2 — Any-Purpose / no-EKU template with no approval: use it as an enrollment agent to impersonate.',
  'ADCS-ESC3': 'ADCS ESC3 — Certificate Request Agent template: enroll on behalf of a privileged user.',
  'ADCS-ESC6': 'ADCS ESC6 — CA accepts an arbitrary SAN (EDITF_ATTRIBUTESUBJECTALTNAME2): request a cert as any user.',
  'ADCS-ESC8': 'ADCS ESC8 — HTTP web enrollment exposed: coerce a DC, relay NTLM to /certsrv, enroll a DC cert → DCSync.',
  'ADCS-ESC9': 'ADCS ESC9 — issued certs omit the SID security extension: strong-mapping bypass via a UPN swap.',
  'ADCS-ESC15': 'ADCS ESC15 (EKUwu / CVE-2024-49019) — schema-v1 enrollee-supplied subject: inject an EKU to authenticate as anyone.',
  'ADCS-ESC16': 'ADCS ESC16 — the CA omits the SID extension for ALL certs (CA-wide ESC9).',
  // Azure / Entra
  'global-admin': 'Global Administrator — full control of the Entra tenant: reset any user (including other Global Admins), grant any role, and reach every resource. The top-tier identity; treat as crown-jewels.',
  'privileged-role': 'Holds a privileged Entra/AD role — see the reason for the specific role and its attacker path.',
  'graph-app-permission': 'Service principal holds dangerous MS Graph app permissions (e.g. RoleManagement.ReadWrite) — can escalate to Global Admin.',
  'hidden-admin': 'Effective admin through ownership (owns a privileged app/SP/group) rather than a directly assigned role.',
  'sp-owner': 'Owns a high-privilege service principal — can add a secret/cert to it and authenticate as that SP.',
  'app-owner': 'Owns an app whose service principal is high-privilege — can add a credential and authenticate as that SP.',
  'group-owner': 'Owns a group that holds a privileged role — can add themselves as a member and inherit the role.',
  'group-inherited': 'Privilege is inherited via group membership, not assigned directly.',
  'federated-cred': 'External federated identity credential (non-Microsoft issuer) — an outside workload can mint tokens as this app.',
  'managed-identity': 'Azure managed identity — its credentials are reachable from the host via the IMDS endpoint.',
  'sync-account': 'Directory-sync account (MSOL_/Sync_) — high-value; can DCSync on-prem and reset cloud credentials.',
  'guest': 'Guest (external / B2B) account.',
  'guest-privileged': 'Guest account holding a privileged role — an external identity with internal power.',
  'app-creds': 'App / service principal has client secrets or certificates — add or steal one to authenticate as the app.',
  'breach-plaintext': 'Account appears in breach data WITH a plaintext password — try it directly.',
  'breach-exposed': 'Account appears in breach data (exposed in a leak) — likely password reuse / credential stuffing.',
  'unresolved-id': 'The identifier could not be resolved to a name from the collected data.',
};

// Per-target-type descriptions for the type badge.
const TYPE_DESC: Record<string, string> = {
  'user': 'On-prem Active Directory user account.',
  'computer': 'On-prem Active Directory computer / host.',
  'group': 'On-prem Active Directory security group.',
  'domain': 'Active Directory domain object.',
  'cert-template': 'ADCS certificate template.',
  'enterprise-ca': 'ADCS Enterprise Certificate Authority.',
  'az-user': 'Microsoft Entra ID (Azure AD) user.',
  'az-group': 'Microsoft Entra ID (Azure AD) group.',
  'az-app': 'Microsoft Entra ID app registration.',
  'az-sp': 'Microsoft Entra ID service principal.',
  'az-device': 'Microsoft Entra ID joined device.',
  // External-file parsers (Nmap / Nessus / Nuclei / Burp / ZAP / httpx / masscan / cloud / creds).
  'host': 'Reachable host (IP or hostname) with open ports or scan findings.',
  'web-endpoint': 'Reachable web endpoint (URL) with scanner or probe findings attached.',
  'ad-domain': 'Active Directory domain — tenant-wide health / configuration score.',
  'cloud-resource': 'Cloud resource (S3 bucket, IAM principal, security group, ...) with a misconfiguration or exposure finding.',
};

// Tooltip text for a tag, including the dynamic count variants (e.g. "98-creds").
function tagInfo(tag: string): string {
  if (TAG_DESC[tag]) return TAG_DESC[tag];
  let m = tag.match(/^(\d+)-creds$/);
  if (m) return `${m[1]} client secrets/certificates on this app or service principal — add or steal one to authenticate as it.`;
  m = tag.match(/^(\d+)-graph-perms$/);
  if (m) return `${m[1]} dangerous MS Graph app permissions held — can be abused to escalate in the tenant.`;
  return tag;
}
const typeInfo = (ty: string) => TYPE_DESC[ty] ?? ty;
// Tag badge colour: Global Admin pops red (tenant owner), owned green, rest muted.
const tagColor = (tag: string) => tag === 'global-admin' ? 'var(--red)' : tag === 'owned' ? 'var(--green)' : 'var(--text-muted)';

export function ParserPanel({ engagement }: Props) {
  const [files, setFiles] = useState<File[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ParseResult | null>(null);
  const [sevFilter, setSevFilter] = useState<Set<string>>(new Set());
  const [typeFilter, setTypeFilter] = useState<Set<string>>(new Set());
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<SortKey>('score');
  const [selected, setSelected] = useState<ParseTarget | null>(null);
  const [elapsed, setElapsed] = useState(0);   // analyze progress timer (seconds)
  const [copied, setCopied] = useState(false);
  const [linked, setLinked] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  // "Import to engagement": seed the Active funnel + write parsed vulns to Findings.
  const [imported, setImported] = useState<ImportToEngagementResult | null>(null);
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [checkBreaches, setCheckBreaches] = useState(false);
  const [dehashedOk, setDehashedOk] = useState(false);
  // AI parser: an LLM reads arbitrary files → review candidates the operator approves/edits before
  // anything is written. Distinct from the deterministic parsers (parseAuto).
  const [aiParser, setAiParser] = useState(false);
  const [llmOk, setLlmOk] = useState(false);
  const [aiResult, setAiResult] = useState<ParseResult | null>(null);
  const [aiTruncations, setAiTruncations] = useState<string[]>([]);
  const [aiInScope, setAiInScope] = useState<Record<string, boolean>>({});
  const [aiProgress, setAiProgress] = useState<{ files: number; found: number } | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const aiStopRef = useRef<(() => void) | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const lastFocusRef = useRef<HTMLElement | null>(null);

  // Pentest-Tools.com import result (routed here by the unified drop box).
  const [ptResult, setPtResult] = useState<PentestToolsImportResult | null>(null);
  const [osintResult, setOsintResult] = useState<OsintPeopleImportResult | null>(null);

  // gowitness capture .zip → initial-access ranking (persists to the engagement).
  const [gwBusy, setGwBusy] = useState(false);
  const [gwError, setGwError] = useState<string | null>(null);
  const [gwProgress, setGwProgress] = useState<{ done: number; total: number; phase: string } | null>(null);
  const [gwResult, setGwResult] = useState<InitialAccessResult | null>(null);
  const gwStopRef = useRef<(() => void) | null>(null);

  function importGowitness(file: File) {
    if (!file || !engagement || gwBusy) return;
    setGwBusy(true); setGwError(null); setGwResult(null);
    setGwProgress({ done: 0, total: 0, phase: 'extracting' });
    gwStopRef.current = rankInitialAccessFromZip(engagement.id, file, (ev) => {
      const type = ev.type as string;
      if (type === 'phase') {
        setGwProgress({ done: 0, total: Number(ev.captured ?? 0), phase: String(ev.phase) });
      } else if (type === 'progress') {
        setGwProgress({ done: Number(ev.done), total: Number(ev.total), phase: 'analyzing' });
      } else if (type === 'done') {
        setGwResult(ev.result as InitialAccessResult);
        setGwBusy(false); setGwProgress(null); gwStopRef.current = null;
      } else if (type === 'error') {
        setGwError(String(ev.error || 'import failed'));
        setGwBusy(false); setGwProgress(null); gwStopRef.current = null;
      }
    });
  }

  // Abort any in-flight gowitness / AI-extract stream when the panel unmounts.
  useEffect(() => () => {
    gwStopRef.current?.(); gwStopRef.current = null;
    aiStopRef.current?.(); aiStopRef.current = null;
  }, []);

  // Is an LLM provider configured? Gates the AI-parser toggle. claude_code is the default, so this
  // is on out of the box; an empty provider (misconfigured) greys the box.
  useEffect(() => {
    fetchLLMSettings().then(s => setLlmOk(!!s.provider)).catch(() => setLlmOk(false));
  }, []);

  // Is a Dehashed key configured? Gates the optional breach-correlation toggle.
  useEffect(() => {
    fetchOsintApiStatus().then(s => setDehashedOk(!!s.dehashed)).catch(() => setDehashedOk(false));
  }, []);
  // Re-check when a key is saved elsewhere, so the toggle un-greys without a refresh.
  useAppEvent('osint-credentials-changed', () => {
    fetchOsintApiStatus().then(s => setDehashedOk(!!s.dehashed)).catch(() => {});
  });

  // [audit:harden] Target-detail drawer behaves as a dialog: Esc closes it, focus
  // moves into it on open and returns to the trigger on close.
  useEffect(() => {
    if (!selected) return;
    lastFocusRef.current = document.activeElement as HTMLElement;
    (document.querySelector('[data-parser-drawer]') as HTMLElement | null)?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setSelected(null); };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      lastFocusRef.current?.focus?.();
    };
  }, [selected]);

  // Per-engagement persistence: panels stay mounted (visibility-toggled), so we
  // snapshot/restore the parse session per engagement like the other tabs do.
  interface PanelState {
    files: File[]; result: ParseResult | null;
    sevFilter: Set<string>; typeFilter: Set<string>;
    error: string | null;
    aiParser: boolean; aiResult: ParseResult | null;
    aiTruncations: string[]; aiInScope: Record<string, boolean>;
  }
  const stateByEngRef = useRef<Map<string, PanelState>>(new Map());
  const prevEngRef = useRef<string | null>(null);
  const engId = engagement?.id ?? null;

  useEffect(() => {
    const prev = prevEngRef.current;
    if (prev === engId) return;
    // Save the outgoing engagement's session (state still holds its values here).
    if (prev !== null) {
      stateByEngRef.current.set(prev, { files, result, sevFilter, typeFilter, error,
        aiParser, aiResult, aiTruncations, aiInScope });
    }
    // Restore the incoming engagement's session, or reset to a clean slate.
    const saved = engId !== null ? stateByEngRef.current.get(engId) : undefined;
    setFiles(saved?.files ?? []);
    setResult(saved?.result ?? null);
    setSevFilter(saved?.sevFilter ?? new Set());
    setTypeFilter(saved?.typeFilter ?? new Set());
    setError(saved?.error ?? null);
    setSelected(null);
    setSearch('');
    setLoading(false);
    setLinked(false);
    setLinkError(null);
    setImported(null); setImportBusy(false); setImportError(null);
    // Abort any in-flight gowitness / AI-extract stream and clear its status, so neither panel
    // shows the previous engagement's progress/result under the new name.
    gwStopRef.current?.(); gwStopRef.current = null;
    setGwBusy(false); setGwProgress(null); setGwResult(null); setGwError(null); setPtResult(null);
    aiStopRef.current?.(); aiStopRef.current = null;
    setAiParser(saved?.aiParser ?? false);
    setAiResult(saved?.aiResult ?? null);
    setAiTruncations(saved?.aiTruncations ?? []);
    setAiInScope(saved?.aiInScope ?? {});
    setAiProgress(null); setAiError(null);
    prevEngRef.current = engId;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engId]);

  const addFiles = (list: FileList | null) => {
    if (!list) return;
    const incoming = Array.from(list);
    setFiles(prev => {
      const seen = new Set(prev.map(f => f.name + f.size));
      return [...prev, ...incoming.filter(f => !seen.has(f.name + f.size))];
    });
    setResult(null);
    setImported(null); setImportError(null);   // a new upload invalidates a prior import result
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault(); setDragOver(false);
    addFiles(e.dataTransfer.files);
  };

  // AI parser: stream LLM-extracted candidates for operator review (no mutation until commit).
  const runAiExtract = () => {
    if (!files.length || !engagement || aiProgress) return;
    setAiError(null); setAiResult(null); setAiTruncations([]); setAiInScope({});
    setResult(null); setImported(null); setImportError(null);
    setAiProgress({ files: 0, found: 0 });
    const scope: Record<string, boolean> = {};
    aiStopRef.current = aiExtractParser(engagement.id, files, (ev: AiExtractEvent) => {
      if (ev.type === 'start') {
        setAiProgress({ files: ev.files, found: 0 });
      } else if (ev.type === 'candidate') {
        scope[`${ev.target.name}::${ev.target.type}`] = ev.in_scope;
        setAiProgress(p => ({ files: p?.files ?? 0, found: (p?.found ?? 0) + 1 }));
      } else if (ev.type === 'done') {
        setAiResult(ev.result);
        setAiTruncations(ev.truncations || []);
        setAiInScope({ ...scope });
        setAiProgress(null); aiStopRef.current = null;
        if (!ev.model_ok) setAiError('The AI model failed on one or more files — results may be partial.');
      } else if (ev.type === 'error') {
        setAiError(ev.error || 'AI extraction failed');
        setAiProgress(null); aiStopRef.current = null;
      }
    });
  };

  // Commit only the operator-approved (and edited) candidates through the normal import path.
  // expandScopeAssets = the exact out-of-scope assets the operator accepted → added to the scope.
  const commitAi = (edited: ParseResult, expandScopeAssets: string[]) => {
    if (!engagement || importBusy) return;
    setImportBusy(true); setImportError(null); setImported(null);
    importParserToEngagement(engagement.id, edited, expandScopeAssets)
      .then(res => { setImported(res); setAiResult(null); })   // clear review → show IMPORT STATUS
      .catch(e => setImportError(e instanceof Error ? e.message : String(e)))
      .finally(() => setImportBusy(false));
  };

  const analyze = async () => {
    if (!files.length || !engagement) return;
    if (aiParser && llmOk) { runAiExtract(); return; }
    // A deterministic parse supersedes any prior AI review — clear it so both panels can't stack.
    aiStopRef.current?.(); aiStopRef.current = null;
    setAiResult(null); setAiError(null); setAiProgress(null); setAiTruncations([]); setAiInScope({});
    setLoading(true); setError(null); setElapsed(0);
    // Big BloodHound dumps take a while server-side; tick an elapsed timer so the
    // user sees progress (the backend doesn't stream a percentage).
    const t0 = Date.now();
    const timer = setInterval(() => setElapsed(Math.floor((Date.now() - t0) / 1000)), 250);
    try {
      const r = await parseAuto(files, engagement.id, checkBreaches && dehashedOk);
      if (r.parse) {
        setResult(r.parse);
        setSevFilter(new Set()); setTypeFilter(new Set()); setSelected(null); setSearch('');
        setImported(null); setImportError(null);   // fresh parse → clear any prior import status
      }
      if (r.pentest_tools) setPtResult(r.pentest_tools);
      if (r.osint_people) setOsintResult(r.osint_people);
      // A detected gowitness capture .zip runs the streamed initial-access ranking.
      const gw = r.gowitness_files.length ? files.find(f => r.gowitness_files.includes(f.name)) : undefined;
      if (gw) importGowitness(gw);
      setError(r.warnings.length ? r.warnings.join(' · ') : null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      clearInterval(timer);
      setLoading(false);
    }
  };

  const clearAll = () => {
    setFiles([]); setResult(null); setError(null); setSelected(null); setSearch('');
    setImported(null); setImportBusy(false); setImportError(null);
    aiStopRef.current?.(); aiStopRef.current = null;
    setAiResult(null); setAiError(null); setAiProgress(null); setAiTruncations([]); setAiInScope({});
  };

  const totalBytes = useMemo(() => files.reduce((n, f) => n + f.size, 0), [files]);

  const types = useMemo(() => {
    const s = new Set<string>();
    result?.targets.forEach(t => s.add(t.type));
    return [...s].sort();
  }, [result]);

  const filtered = useMemo(() => {
    if (!result) return [];
    const q = search.trim().toLowerCase();
    const rows = result.targets.filter(t =>
      (sevFilter.size === 0 || sevFilter.has(t.severity)) &&
      (typeFilter.size === 0 || typeFilter.has(t.type)) &&
      (!q || t.name.toLowerCase().includes(q) || (t.domain ?? '').toLowerCase().includes(q)));
    const sorted = [...rows];
    if (sortBy === 'name') sorted.sort((a, b) => a.name.localeCompare(b.name));
    else if (sortBy === 'severity') sorted.sort((a, b) =>
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || b.score - a.score);
    else sorted.sort((a, b) => b.score - a.score);
    return sorted;
  }, [result, sevFilter, typeFilter, search, sortBy]);

  const toggle = (set: Set<string>, v: string, fn: (s: Set<string>) => void) => {
    const s = new Set(set); s.has(v) ? s.delete(v) : s.add(v); fn(s);
  };

  const copyNames = () => {
    navigator.clipboard?.writeText(filtered.map(t => t.name).join('\n')).then(() => {
      setCopied(true); setTimeout(() => setCopied(false), 1500);
    }).catch(() => {});
  };

  const linkToChat = () => {
    if (!result || !engagement) return;
    setLinkError(null);
    linkParserToEngagement(engagement.id, result)
      .then(() => { setLinked(true); setTimeout(() => setLinked(false), 2500); })
      .catch(e => setLinkError(e instanceof Error ? e.message : String(e)));
  };

  // Import parsed hosts + open ports into the Active funnel and parsed vulns into Findings.
  // Distinct from linkToChat (chat context only) — this mutates engagement state.
  const importToEngagement = () => {
    if (!result || !engagement || importBusy) return;
    setImportBusy(true); setImportError(null); setImported(null);
    importParserToEngagement(engagement.id, result)
      .then(setImported)
      .catch(e => setImportError(e instanceof Error ? e.message : String(e)))
      .finally(() => setImportBusy(false));
  };

  // Compose a briefing from the top-ranked targets and drop it into the chat
  // input box for the operator to review (does NOT auto-send — see chatPrefill).
  const sendTopNToChat = () => {
    if (!filtered.length || !engagement) return;
    const n = Math.min(10, filtered.length);
    const top = filtered.slice(0, n);
    const lines = top.map((t, i) => `${i + 1}. ${t.name} — ${t.severity} (score ${t.score}, ${t.type})`);
    const briefing = `Top ${n} targets from the parsed attack surface (${engagement.name}):\n\n`
      + lines.join('\n')
      + '\n\nRecommend an initial approach and prioritized next steps for these.';
    prefillChat(briefing);
  };

  const downloadNames = () => {
    const blob = new Blob([filtered.map(t => t.name).join('\n')], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `targets_${engagement?.id || 'export'}.txt`;
    a.click(); URL.revokeObjectURL(url);
  };

  const openReport = () => {
    if (!result) return;
    openParserReport(result, engagement?.name || 'Engagement').catch(e =>
      setError(e instanceof Error ? e.message : String(e)));
  };

  // No engagement → show the same empty state as the other tabs (Command/OSINT),
  // not the full parsing menu. Also prevents the menu from flashing during the
  // tab cross-fade when switching away with nothing selected.
  if (!engagement) {
    return <div className="empty-state" style={{ height: '100%' }}>Select an engagement first.</div>;
  }

  return (
    <div style={{ position: 'relative', height: '100%', overflow: 'hidden' }}>
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: 12, overflow: 'auto', height: '100%' }}>
      {/* Upload */}
      <div style={SECTION}>
        <div style={LABEL}>FILE PARSER · DROP ANY RECON FILE — AUTO-DETECTED</div>
        <div
          role="button" tabIndex={0} aria-label="Upload a recon file — drag and drop or activate to browse"
          onDragOver={e => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={onDrop}
          onClick={() => inputRef.current?.click()}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); inputRef.current?.click(); } }}
          style={{
            border: `1.5px dashed ${dragOver ? 'var(--purple)' : 'var(--border)'}`,
            background: dragOver ? 'rgba(var(--purple-rgb),0.06)' : 'transparent',
            borderRadius: 6, padding: '20px 12px', textAlign: 'center', cursor: 'pointer',
            color: 'var(--text-muted)', fontSize: 'var(--text-base)',
          }}>
          Drop recon, scan, identity, or cloud-posture output and Hannibal detects the format by content —
          BloodHound / AzureHound / RoadRecon, Nmap, Nessus, Nuclei, Certipy, PingCastle, Burp / ZAP,
          ScoutSuite / Prowler / CloudFox, gowitness captures, and more.
          Takes <code>.json</code>, <code>.xml</code>, <code>.csv</code>, <code>.db</code>, or <code>.zip</code>. Click to browse.
        </div>
        <input ref={inputRef} type="file" multiple accept=".json,.xml,.zip,.db,.csv" style={{ display: 'none' }}
          onChange={e => { addFiles(e.target.files); e.target.value = ''; }} />

        {files.length > 0 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
            {files.map((f, i) => (
              <span key={f.name + i} style={{ ...MONO, fontSize: 'var(--text-sm)', display: 'inline-flex', gap: 8, alignItems: 'center',
                background: 'color-mix(in srgb, var(--text-muted) 8%, transparent)', borderRadius: 6,
                padding: '3px 5px 3px 10px', color: 'var(--text-secondary)' }}>
                {f.name} <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}>{(f.size / 1024).toFixed(0)} KB</span>
                <IconButton title="Remove" onClick={e => { e.stopPropagation(); setFiles(p => p.filter((_, j) => j !== i)); setResult(null); }}>✕</IconButton>
              </span>
            ))}
          </div>
        )}

        <div style={{ display: 'flex', gap: 8, marginTop: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button variant="primary" onClick={analyze} disabled={!files.length || loading || !!aiProgress}>
            {aiProgress ? 'AI PARSING…' : loading ? 'ANALYZING…' : aiParser && llmOk ? 'AI PARSE' : 'ANALYZE'}
          </Button>
          {(files.length > 0 || result || aiResult) && (
            <Button variant="secondary" onClick={clearAll}>CLEAR</Button>
          )}
          <label title={llmOk ? 'Read any file with the AI: it extracts hosts, ports, and findings you review before importing' : 'Configure an LLM provider in Settings to enable the AI parser'}
            style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto', fontSize: 'var(--text-sm)', ...MONO,
              color: llmOk ? 'var(--text-muted)' : 'var(--border)', cursor: llmOk ? 'pointer' : 'not-allowed' }}>
            <input type="checkbox" checked={aiParser && llmOk} disabled={!llmOk}
              onChange={e => setAiParser(e.target.checked)} />
            AI PARSER {llmOk ? '' : '(no LLM)'}
          </label>
          <label title={dehashedOk ? 'Correlate parsed accounts against Dehashed breach data' : 'Add a Dehashed API key in Settings to enable'}
            style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-sm)', ...MONO,
              color: dehashedOk ? 'var(--text-muted)' : 'var(--border)', cursor: dehashedOk ? 'pointer' : 'not-allowed' }}>
            <input type="checkbox" checked={checkBreaches && dehashedOk} disabled={!dehashedOk}
              onChange={e => setCheckBreaches(e.target.checked)} />
            CHECK BREACHES {dehashedOk ? '(Dehashed)' : '(no key)'}
          </label>
        </div>
        {loading && (
          <div style={{ marginTop: 10 }}>
            <div style={{ fontSize: 'var(--text-sm)', ...MONO, color: 'var(--text-muted)', marginBottom: 5 }}>
              Analyzing {files.length} file{files.length === 1 ? '' : 's'} ({(totalBytes / 1024).toFixed(0)} KB)… {elapsed}s
            </div>
            <div className="parse-progress-track"><div className="parse-progress-bar" /></div>
          </div>
        )}
        {aiProgress && (
          <div style={{ marginTop: 10 }}>
            <div style={{ fontSize: 'var(--text-sm)', ...MONO, color: 'var(--text-muted)', marginBottom: 5 }}>
              AI reading {aiProgress.files || files.length} file{(aiProgress.files || files.length) === 1 ? '' : 's'} — {aiProgress.found} candidate{aiProgress.found === 1 ? '' : 's'} so far…
            </div>
            <div className="parse-progress-track"><div className="parse-progress-bar" /></div>
          </div>
        )}
        {aiError && <div style={{ color: 'var(--yellow)', fontSize: 'var(--text-sm)', marginTop: 8, ...MONO }}>⚠ {aiError}</div>}
        {error && <div style={{ color: 'var(--red)', fontSize: 'var(--text-base)', marginTop: 8, ...MONO }}>{error}</div>}
      </div>

      {/* AI parser review — operator approves/edits candidates before they move into the engagement */}
      {aiResult && (
        <AiParserReview
          result={aiResult}
          truncations={aiTruncations}
          inScopeByKey={aiInScope}
          busy={importBusy}
          onCommit={commitAi}
          onCancel={() => { setAiResult(null); setAiError(null); }}
        />
      )}

      {/* Routed-import status: Pentest-Tools + gowitness + Discover (auto-detected from the drop box),
          plus the explicit "Import to engagement" result (funnel + findings). */}
      {(gwBusy || gwResult || gwError || ptResult || osintResult || imported) && (
        <div style={SECTION}>
          <div style={LABEL}>IMPORT STATUS</div>
          {gwBusy && (
            <div style={{ fontSize: 'var(--text-base)', ...MONO, color: 'var(--text-muted)' }}>
              gowitness capture — {gwProgress?.phase === 'analyzing'
                ? `ranking ${gwProgress?.done ?? 0}/${gwProgress?.total ?? 0}…`
                : 'extracting…'}
            </div>
          )}
          {gwError && <div style={{ color: 'var(--red)', fontSize: 'var(--text-base)', ...MONO }}>{gwError}</div>}
          {gwResult?.analysis_mode === 'metadata_only' && gwResult.warning && (
            <div style={{ fontSize: 'var(--text-xs)', ...MONO, color: 'var(--orange)', lineHeight: 1.5, marginTop: 4 }}>{gwResult.warning}</div>
          )}
          {gwResult && (
            <div style={{ fontSize: 'var(--text-base)', ...MONO, color: 'var(--green)', marginTop: 4 }}>
              ✓ gowitness — ranked {gwResult.count} host(s), saved to {engagement.name} (see the OSINT panel / report).
              {gwResult.targets[0] && (
                <span style={{ color: 'var(--text-secondary)' }}>{' '}Top: {gwResult.targets[0].host} ({gwResult.targets[0].tier}).</span>
              )}
            </div>
          )}
          {ptResult && (
            <div style={{ fontSize: 'var(--text-base)', ...MONO, color: 'var(--green)', marginTop: (gwResult || gwBusy) ? 8 : 0 }}>
              ✓ Pentest-Tools — parsed {ptResult.parsed} · stored {ptResult.stored} into OSINT (subdomains → passive recon, deduped)
              {Object.keys(ptResult.severity_counts).length > 0 && (
                <span style={{ color: 'var(--text-secondary)' }}>
                  {' — '}{Object.entries(ptResult.severity_counts).map(([k, v]) => `${k}:${v}`).join(' · ')}
                </span>
              )}
            </div>
          )}
          {osintResult && (
            <div style={{ fontSize: 'var(--text-base)', ...MONO, color: 'var(--green)', marginTop: (ptResult || gwResult || gwBusy) ? 8 : 0 }}>
              ✓ Discover — {osintResult.emails} email{osintResult.emails === 1 ? '' : 's'} found · stored {osintResult.stored} new into OSINT (deduped)
            </div>
          )}
          {imported && (
            <div style={{ fontSize: 'var(--text-base)', ...MONO, color: 'var(--green)', marginTop: (gwBusy || gwResult || gwError || ptResult || osintResult) ? 8 : 0 }}>
              ✓ Imported {imported.hosts_added + imported.web_added} host{imported.hosts_added + imported.web_added === 1 ? '' : 's'}{imported.web_added > 0 ? ` (${imported.web_added} web)` : ''} · {imported.ports_added} port{imported.ports_added === 1 ? '' : 's'} → Active funnel · {imported.findings_new} new finding{imported.findings_new === 1 ? '' : 's'} → Findings
              {imported.scope_added > 0 && <span style={{ color: 'var(--yellow)' }}>{' · '}{imported.scope_added} asset{imported.scope_added === 1 ? '' : 's'} added to scope</span>}
              {imported.out_of_scope > 0 && <span style={{ color: 'var(--text-muted)' }}>{' · '}{imported.out_of_scope} out-of-scope skipped</span>}
              {imported.skipped_intel > 0 && <span style={{ color: 'var(--text-muted)' }}>{' · '}{imported.skipped_intel} identity/AD target{imported.skipped_intel === 1 ? '' : 's'} kept as chat intel</span>}
              {imported.warnings.map((w, i) => (
                <div key={i} style={{ color: 'var(--yellow)', fontSize: 'var(--text-sm)', marginTop: 2 }}>⚠ {w}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Results */}
      {result && (
        <div data-nogreek style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {/* Summary — target count is the focal point; everything else is secondary */}
          <div style={{ ...SECTION, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' }}>
              <span style={{ ...MONO, fontSize: 19, color: 'var(--text-primary)' }}>{result.target_count}</span>
              <span style={{ ...MONO, fontSize: 'var(--text-sm)', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>TARGETS</span>
              <span style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <span style={{ ...MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>SOURCES</span>
                {result.sources.length
                  ? result.sources.map(s => <Badge key={s} color="var(--purple-bright)">{s}</Badge>)
                  : <span style={{ ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>None detected</span>}
              </span>
            </div>
            {SEV_ORDER.some(s => result.severity_counts[s]) && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {SEV_ORDER.filter(s => result.severity_counts[s]).map(s => (
                  <Badge key={s} color={SEV_COLOR[s]} filled={s === 'critical'}>{s} · {result.severity_counts[s]}</Badge>
                ))}
              </div>
            )}
            {Object.keys(result.stats).length > 0 && (
              <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                {Object.entries(result.stats).map(([k, v]) => `${k} ${v}`).join('   ·   ')}
              </div>
            )}
            {result.warnings.length > 0 && (
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--yellow)', ...MONO, display: 'flex', flexDirection: 'column', gap: 2 }}>
                {result.warnings.map((w, i) => <div key={i}>⚠ {w}</div>)}
              </div>
            )}
            {result.breach && result.breach.checked && (
              <div style={{ fontSize: 'var(--text-sm)', ...MONO, color: result.breach.matched ? 'var(--red)' : 'var(--text-muted)' }}>
                ⚠ Breach check ({result.breach.service}) · domains: {result.breach.domains.join(', ') || '—'} · {result.breach.matched} account(s) in breach data{result.breach.plaintext ? `, ${result.breach.plaintext} with plaintext passwords` : ''}
                {result.breach.error && <span style={{ color: 'var(--yellow)' }}> · {result.breach.error}</span>}
              </div>
            )}
            {result.breach && !result.breach.checked && result.breach.available === false && (
              <div style={{ fontSize: 'var(--text-sm)', ...MONO, color: 'var(--text-muted)' }}>Breach check skipped — no Dehashed API key.</div>
            )}
          </div>

          {/* Environment Posture (RoadRecon) */}
          {result.posture && <PostureSection posture={result.posture} toolbar={{
            onReport: openReport,
            onLink: linkToChat,
            linked,
            hasEngagement: !!engagement,
          }} />}

          {/* Toolbar — search · sort · export (actions grouped, away from filters) */}
          {result.target_count > 0 && (
            <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
              <input type="search" value={search} onChange={e => setSearch(e.target.value)}
                aria-label="Search targets by name or domain"
                placeholder="Search targets by name / domain…"
                style={{ flex: '1 1 200px', minWidth: 0, fontSize: 'var(--text-md)' }} />
              <select value={sortBy} onChange={e => setSortBy(e.target.value as SortKey)}
                style={{ flexShrink: 0, width: 'auto', fontSize: 'var(--text-base)', background: 'var(--bg-black)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 4, padding: '6px 8px' }}>
                {(['score', 'severity', 'name'] as SortKey[]).map(k => <option key={k} value={k}>Sort: {SORT_LABELS[k]}</option>)}
              </select>
              <span style={{ display: 'inline-flex', gap: 6, marginLeft: 'auto' }}>
                <Button size="sm" onClick={copyNames}>{copied ? '✓ COPIED' : 'COPY'}</Button>
                <Button size="sm" onClick={downloadNames}>⭳ .TXT</Button>
                <Button variant="primary" size="sm" onClick={openReport}>⎙ REPORT</Button>
                <Button size="sm" onClick={sendTopNToChat} disabled={filtered.length === 0}
                  title="Send the top targets to the chat agent as a briefing to review">⇢ CHAT</Button>
                {engagement && (
                  <Button variant={linked ? 'success' : 'secondary'} size="sm" onClick={linkToChat}
                    title="Send this analysis to the chat agent so it can tailor recommendations to the actual attack surface">
                    {linked ? '✓ LINKED' : '⇢ LINK TO CHAT'}
                  </Button>
                )}
                {engagement && (
                  <Button variant={imported ? 'success' : 'primary'} size="sm" onClick={importToEngagement}
                    disabled={!result || result.target_count === 0 || importBusy}
                    title="Add parsed hosts + open ports to the Active funnel and parsed vulnerabilities to Findings">
                    {importBusy ? 'IMPORTING…' : imported ? '✓ IMPORTED' : '⇢ IMPORT TO ENGAGEMENT'}
                  </Button>
                )}
              </span>
              {linkError && <div style={{ width: '100%', color: 'var(--red)', fontSize: 'var(--text-sm)', ...MONO, marginTop: 4 }}>{linkError}</div>}
              {importError && <div style={{ width: '100%', color: 'var(--red)', fontSize: 'var(--text-sm)', ...MONO, marginTop: 4 }}>{importError}</div>}
            </div>
          )}

          {/* Filters — severity + type, with the live count on the right */}
          {result.target_count > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
              {SEV_ORDER.filter(s => result.severity_counts[s]).map(s => (
                <button key={s} onClick={() => toggle(sevFilter, s, setSevFilter)}
                  style={pill(sevFilter.has(s), SEV_COLOR[s])}>{s}</button>
              ))}
              {types.length > 0 && <span style={{ width: 1, alignSelf: 'stretch', background: 'var(--border)', margin: '0 2px' }} />}
              {types.map(ty => (
                <button key={ty} onClick={() => toggle(typeFilter, ty, setTypeFilter)} style={pill(typeFilter.has(ty))}>{ty}</button>
              ))}
              <span style={{ marginLeft: 'auto', ...MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>showing {filtered.length} of {result.target_count}</span>
            </div>
          )}

          {/* Ranked target list — windowed past VIRTUALIZE_OVER rows */}
          {filtered.length === 0 && result.target_count > 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 'var(--text-base)', textAlign: 'center', padding: 16 }}>No targets match the active filters.</div>
          ) : filtered.length > VIRTUALIZE_OVER ? (
            <VirtualList
              items={filtered}
              estimateHeight={44}
              itemKey={(t) => t.name + t.type}
              style={{ height: '60vh', border: '1px solid var(--border)', borderRadius: 6, padding: 6 }}
              renderItem={(t) => <TargetRow t={t} selected={selected?.name === t.name && selected?.type === t.type} onSelect={() => setSelected(t)} />}
            />
          ) : (
            <div>
              {filtered.map((t: ParseTarget) => (
                <TargetRow key={t.name + t.type} t={t} selected={selected?.name === t.name && selected?.type === t.type} onSelect={() => setSelected(t)} />
              ))}
            </div>
          )}
        </div>
      )}
      </div>
      {selected && (
        <>
          <div onClick={() => setSelected(null)} style={{ position: 'absolute', inset: 0, background: 'rgba(0,0,0,0.4)', zIndex: 5 }} />
          <TargetDetail t={selected} onClose={() => setSelected(null)} />
        </>
      )}
    </div>
  );
}

function TargetRow({ t, selected, onSelect }: { t: ParseTarget; selected: boolean; onSelect: () => void }) {
  return (
    <div style={{ paddingBottom: 6 }}>
      {/* Real <button> (not a bare div): keyboard-operable, and opens the detail drawer —
          hence aria-haspopup="dialog". Native button chrome neutralized to keep the card look. */}
      <button type="button" onClick={onSelect} aria-haspopup="dialog" aria-label={`Target ${t.name} — open details`}
        style={{ ...CARD, appearance: 'none', font: 'inherit', textAlign: 'left', width: '100%', cursor: 'pointer',
          borderColor: selected ? 'var(--purple)' : 'var(--border)', display: 'flex', gap: 10, alignItems: 'center' }}>
        <span style={{ width: 8, height: 8, borderRadius: '50%', background: SEV_COLOR[t.severity], flexShrink: 0 }} />
        <span style={{ ...MONO, fontSize: 'var(--text-base)', color: t.enabled ? 'var(--text-primary)' : 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{t.name}</span>
        <Badge color="var(--text-muted)" title={typeInfo(t.type)}>{t.type}</Badge>
        {t.tags.map(tag => <Badge key={tag} color={tagColor(tag)} title={tagInfo(tag)}>{tag}</Badge>)}
        <span style={{ marginLeft: 'auto', ...MONO, fontSize: 'var(--text-base)', color: SEV_COLOR[t.severity], flexShrink: 0 }}>{t.score}</span>
        <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-base)', flexShrink: 0 }}>›</span>
      </button>
    </div>
  );
}

function TargetDetail({ t, onClose }: { t: ParseTarget; onClose: () => void }) {
  return (
    <div data-nogreek data-parser-drawer role="dialog" aria-modal="true" aria-label={`Target detail: ${t.name}`} tabIndex={-1} style={{
      position: 'absolute', top: 0, right: 0, bottom: 0, width: 'min(360px, 88%)', zIndex: 6,
      background: 'var(--bg-surface)', borderLeft: '1px solid var(--border)',
      boxShadow: '-8px 0 24px rgba(0,0,0,0.3)', display: 'flex', flexDirection: 'column', outline: 'none',
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 12px', borderBottom: '1px solid var(--border)' }}>
        <span style={{ width: 9, height: 9, borderRadius: '50%', background: SEV_COLOR[t.severity], flexShrink: 0 }} />
        <span style={{ ...MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)', wordBreak: 'break-all' }}>{t.name}</span>
        <IconButton title="Close" onClick={onClose} style={{ marginLeft: 'auto', fontSize: 16 }}>✕</IconButton>
      </div>
      <div style={{ padding: 12, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
          <Badge color={SEV_COLOR[t.severity]} filled={t.severity === 'critical'}>{t.severity}</Badge>
          <Badge color="var(--text-muted)" title={typeInfo(t.type)}>{t.type}</Badge>
          {!t.enabled && <Badge color="var(--text-muted)" title={tagInfo('disabled')}>disabled</Badge>}
          {t.tags.map(tag => <Badge key={tag} color={tagColor(tag)} title={tagInfo(tag)}>{tag}</Badge>)}
          <span style={{ marginLeft: 'auto', ...MONO, fontSize: 'var(--text-md)', color: SEV_COLOR[t.severity] }}>score {t.score}</span>
        </div>
        {t.id && <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', ...MONO, wordBreak: 'break-all', userSelect: 'all' }}>id: {t.id}</div>}
        {t.domain && <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', ...MONO }}>domain: {t.domain}</div>}
        {t.reasons.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <div style={{ ...MONO, fontSize: 'var(--text-xs)', color: 'var(--purple)', letterSpacing: '0.06em' }}>REASONS</div>
            {t.reasons.map((r, i) => (
              <div key={i} style={{ display: 'flex', gap: 8, fontSize: 'var(--text-sm)', alignItems: 'baseline' }}>
                <span style={{ color: SEV_COLOR[r.severity], ...MONO, fontSize: 'var(--text-2xs)', minWidth: 54 }}>{r.severity}</span>
                <span style={{ color: 'var(--text-primary)' }}>{r.text}</span>
              </div>
            ))}
          </div>
        )}
        {t.attack && t.attack.length > 0 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
            <span style={{ ...MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', width: '100%' }}>ATT&CK</span>
            {t.attack.map(a => (
              <a key={a} title={a} href={mitreUrl(a)} target="_blank" rel="noreferrer"
                style={{
                  display: 'inline-flex', alignItems: 'center', lineHeight: 1,
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '0.05em',
                  textTransform: 'uppercase', whiteSpace: 'nowrap', borderRadius: 3, padding: '3px 7px',
                  background: 'color-mix(in srgb, var(--blue) 14%, transparent)',
                  color: 'color-mix(in srgb, var(--blue) 64%, var(--text-primary))',
                  border: '1px solid color-mix(in srgb, var(--blue) 42%, transparent)',
                  textDecoration: 'none',
                }}>{a.split(' — ')[0]}</a>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
