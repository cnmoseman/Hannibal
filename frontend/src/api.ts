import type { Engagement, AuditEntry, PhishingConfig, PhishingCampaign } from './types';
import { resolvedZone, getHourFormat } from './time';

const BASE = '/api';

// ── Shared request helper ─────────────────────────────────────────────────────
// Every call below used to repeat the same fetch / !r.ok / throw / r.json() block. These
// wrappers collapse it: request<T>() returns the parsed JSON body, requestVoid() ignores the
// body (204 / DELETE). Pass `json` to send a JSON body (sets the content-type), `errorPrefix`
// for the thrown message (the server's {detail} is used when present), and any other
// RequestInit field (method / signal / headers / …) passes straight through. Streaming, SSE,
// blob and multipart-upload calls stay bespoke — they don't fit this JSON-in/JSON-out shape.
interface RequestOpts extends Omit<RequestInit, 'body'> {
  json?: unknown;
  body?: BodyInit | null;
  errorPrefix?: string;
}

async function rawFetch(path: string, opts: RequestOpts = {}): Promise<Response> {
  const { json, body, errorPrefix = 'Request failed', headers, ...init } = opts;
  const h = new Headers(headers);
  let payload: BodyInit | null = body ?? null;
  if (json !== undefined) {
    h.set('Content-Type', 'application/json');
    payload = JSON.stringify(json);
  }
  const r = await fetch(`${BASE}${path}`, { ...init, headers: h, body: payload });
  if (!r.ok) {
    let detail = `${errorPrefix}: ${r.status}`;
    try {
      // Use the server's detail only when it's a non-empty string, so an empty/whitespace
      // {detail:""} falls back to "<prefix>: <status>" rather than throwing a blank Error.
      const body = await r.json();
      if (typeof body?.detail === 'string' && body.detail.trim()) detail = body.detail;
    } catch { /* non-JSON error body */ }
    throw new Error(detail);
  }
  return r;
}

async function request<T>(path: string, opts: RequestOpts = {}): Promise<T> {
  return (await rawFetch(path, opts)).json() as Promise<T>;
}

async function requestVoid(path: string, opts: RequestOpts = {}): Promise<void> {
  await rawFetch(path, opts);
}

export interface AutoConfigPayload {
  credentials: { username: string; password: string }[];
  username_wordlist: string;
  password_wordlist: string;
  login_url: string;
  ad_domain: string;
  ports: string;
  authenticated: boolean;
}

// ── File parser (BloodHound / AzureHound → ranked target list) ────────────────
export interface ParseReason { text: string; weight: number; severity: string; }
export interface ParsePort { port: number; proto: string; service: string; product: string; version: string }
export interface FindingItem {
  asset: string; title: string; severity: string; cvss?: number | null; cve_ids?: string[] | null;
  category?: string; endpoint?: string; description?: string;
}
export interface ParseTarget {
  name: string; id: string; type: string; domain: string; enabled: boolean;
  score: number; severity: string; tags: string[]; reasons: ParseReason[]; attack?: string[];
  source?: string;
  // Structured L4 ports parsed from scan output (nmap/masscan/nessus/httpx); drives the
  // Active-funnel open-ports import. Absent for identity/AD targets.
  ports?: ParsePort[];
  // AI-parser only: extra Active-funnel node.data fields, and explicit findings, the operator
  // can review/edit before commit. Deterministic parsers never set these.
  data?: Record<string, unknown>;
  findings?: FindingItem[];
}
export interface BreachSummary {
  checked: boolean; available: boolean; service: string; domains: string[];
  matched: number; plaintext: number; error: string | null;
}
export interface PostureCaPolicy { name: string; state: string; scope: string; exclusions: number; excluded_sample: string[]; }
export interface PostureExcludedUser { upn: string; count: number; policies?: string[]; }
export interface PostureOAuthGrant { app: string; resource: string; scopes: string[]; }
export interface PostureDevices { total: number; managed: number; compliant: number; trust_types: Record<string, number>; }
export interface PosturePimEligible { principal: string; role: string; }
export interface PostureGroupMember { name: string; type: 'user' | 'sp' | 'group'; }
export interface PosturePrivGroup { name: string; members: number; member_list?: PostureGroupMember[]; }
export interface PostureData {
  ca_policies?: {
    enforced_mfa: PostureCaPolicy[];
    reporting_mfa: PostureCaPolicy[];
    has_universal_mfa: boolean;
    top_excluded: PostureExcludedUser[];
  };
  oauth_grants?: PostureOAuthGrant[];
  devices?: PostureDevices | null;
  tenant?: Record<string, unknown>;
  pim_eligible?: PosturePimEligible[];
  privileged_groups?: PosturePrivGroup[];
}
export interface ParseResult {
  sources: string[]; stats: Record<string, number>; severity_counts: Record<string, number>;
  target_count: number; targets: ParseTarget[]; warnings: string[]; breach?: BreachSummary | null;
  posture?: PostureData | null;
}

// ── AI parser: stream LLM-extracted candidates over SSE ───────────────────────
export interface AiExtractFileEvent { type: 'file'; name: string; kind: string; bytes: number; truncated: boolean; note: string }
export interface AiExtractCandidateEvent { type: 'candidate'; target: ParseTarget; in_scope: boolean }
export interface AiExtractDoneEvent { type: 'done'; result: ParseResult; model_ok: boolean; truncations: string[]; meta: Record<string, unknown> }
export type AiExtractEvent =
  | { type: 'start'; files: number }
  | AiExtractFileEvent
  | AiExtractCandidateEvent
  | { type: 'warning'; text: string }
  | AiExtractDoneEvent
  | { type: 'error'; error: string };

// POST arbitrary files to the AI parser and stream back review candidates. Returns a cancel fn
// (clone of rankInitialAccessFromZip's reader loop). The backend never mutates the engagement;
// the operator commits the approved subset via importParserToEngagement.
export function aiExtractParser(
  engagementId: string,
  files: File[],
  onEvent: (event: AiExtractEvent) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const form = new FormData();
    files.forEach(f => form.append('files', f));
    form.append('engagement_id', engagementId);
    const r = await fetch(`${BASE}/parser/ai-extract`, {
      method: 'POST', body: form, signal: controller.signal,
    });
    if (!r.ok || !r.body) {
      let detail = `HTTP ${r.status}`;
      try { detail = (await r.json()).detail ?? detail; } catch { /* not json */ }
      onEvent({ type: 'error', error: detail });
      return;
    }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6)) as AiExtractEvent); } catch { /* partial */ }
        }
      }
    }
  })().catch((e) => { if (!controller.signal.aborted) onEvent({ type: 'error', error: String(e) }); });
  return () => controller.abort();
}

// Render the current parse result as a themed HTML report and open it in a new tab.
// The parser is in-memory, so we POST the result the panel already holds and open
// the returned HTML as a blob (same Save-as-PDF flow as the OSINT report).
export async function openParserReport(result: ParseResult, title: string): Promise<void> {
  const r = await rawFetch('/parser/report', {
    method: 'POST',
    json: { result, title, theme: currentReportTheme() },
    errorPrefix: 'Report failed',
  });
  const html = await r.text();
  const url = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
  window.open(url, '_blank');
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export async function analyzeFiles(files: File[], checkBreaches = false): Promise<ParseResult> {
  const form = new FormData();
  for (const f of files) form.append('files', f);
  form.append('check_breaches', String(checkBreaches));
  return request<ParseResult>('/parser/analyze', { method: 'POST', body: form, errorPrefix: 'Analyze failed' });
}

export interface PentestToolsImportResult {
  parsed: number;
  stored: number;
  severity_counts: Record<string, number>;
}

export interface OsintPeopleImportResult {
  emails: number;                                    // unique emails seen across the lists
  stored: number;                                    // NEW osint_findings rows written
}

export interface AutoParseResult {
  detected: Record<string, number>;                 // bucket → count
  parse: ParseResult | null;
  pentest_tools: PentestToolsImportResult | null;
  osint_people: OsintPeopleImportResult | null;      // Discover emails → OSINT store
  gowitness_files: string[];                         // detected capture zips → run the streamed ranking
  warnings: string[];
}

// One drop box: content-sniff each file and route it to the right parser server-side.
export async function parseAuto(files: File[], engagementId: string, checkBreaches = false): Promise<AutoParseResult> {
  const form = new FormData();
  for (const f of files) form.append('files', f);
  if (engagementId) form.append('engagement_id', engagementId);
  form.append('check_breaches', String(checkBreaches));
  return request<AutoParseResult>('/parser/auto', { method: 'POST', body: form, errorPrefix: 'Parse failed' });
}

// Import a Pentest-Tools.com export (JSON/CSV) into the engagement's OSINT findings.
export async function importPentestTools(engagementId: string, file: File): Promise<PentestToolsImportResult> {
  const form = new FormData();
  form.append('file', file);
  form.append('engagement_id', engagementId);
  return request<PentestToolsImportResult>('/parser/import/pentest-tools', { method: 'POST', body: form, errorPrefix: 'Import failed' });
}

export async function linkParserToEngagement(engagementId: string, result: ParseResult): Promise<void> {
  await requestVoid('/parser/link', {
    method: 'POST',
    json: { engagement_id: engagementId, result },
    errorPrefix: 'Link failed',
  });
}

// Import parsed scan output into the engagement: parsed hosts + open ports seed the
// Active funnel, parsed vulnerabilities land in the Findings store (active, unpromoted).
// Complements linkParserToEngagement (which only writes chat context) — this mutates state.
export interface ImportToEngagementResult {
  hosts_added: number;      // new funnel HOST/IP nodes
  web_added: number;        // of those, from web-endpoint targets
  ports_added: number;      // new (node, proto/port) pairs attached
  findings_added: number;   // new + reconciled upserts
  findings_new: number;     // of which NEW fingerprints
  skipped_intel: number;    // AD/identity targets left as chat-intel
  out_of_scope: number;     // out-of-scope targets DROPPED (expandScope off)
  scope_added: number;      // out-of-scope assets ADDED to scope (expandScope on)
  scope_added_assets: string[];
  scope_enforced: boolean;
  warnings: string[];
}

// expandScopeAssets: the exact host/IP values the operator accepted as out-of-scope in the review
// UI. Only these (if genuinely out of scope) are ADDED to the engagement scope and imported instead
// of dropped. Allowlist-driven so the scope change never exceeds what the UI disclosed.
export async function importParserToEngagement(
  engagementId: string, result: ParseResult, expandScopeAssets: string[] = [],
): Promise<ImportToEngagementResult> {
  return request<ImportToEngagementResult>('/parser/import-to-engagement', {
    method: 'POST',
    json: { engagement_id: engagementId, result, expand_scope_assets: expandScopeAssets },
    errorPrefix: 'Import failed',
  });
}

export async function uploadWordlist(file: File): Promise<{ path: string; name: string; lines: number }> {
  const form = new FormData();
  form.append('file', file);
  const r = await fetch(`${BASE}/auto/wordlist`, { method: 'POST', body: form });
  if (!r.ok) {
    let detail = `Upload failed: ${r.status}`;
    try { detail = (await r.json()).detail ?? detail; } catch { /* ignore */ }
    throw new Error(detail);
  }
  return r.json();
}

// ─── Methodology review gate ──────────────────────────────────────────────
export type MethodologyStatus = 'none' | 'draft' | 'changes_requested' | 'ai_approved' | 'approved';
export interface MethodologyRecord {
  engagement_id: string;
  content: string;
  status: MethodologyStatus;
  review: { approved?: boolean; issues?: string[]; at?: string };
  stale: boolean;
}

async function _methErr(r: Response, fallback: string): Promise<never> {
  let detail = `${fallback}: ${r.status}`;
  try { const j = await r.json(); if (j?.detail) detail = j.detail; } catch { /* keep fallback */ }
  throw new Error(detail);
}

export async function generateMethodology(config: { engagement_id: string } & Record<string, unknown>): Promise<MethodologyRecord> {
  const r = await fetch(`${BASE}/auto/methodology/generate`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(config),
  });
  if (!r.ok) return _methErr(r, 'Methodology generation failed');
  return r.json();
}

export async function getMethodology(engagementId: string): Promise<MethodologyRecord> {
  return request<MethodologyRecord>(`/auto/methodology/${encodeURIComponent(engagementId)}`, { errorPrefix: 'Could not load methodology' });
}

export async function submitMethodology(
  engagementId: string, config: Record<string, unknown>, content: string,
): Promise<MethodologyRecord> {
  return request<MethodologyRecord>(`/auto/methodology/${encodeURIComponent(engagementId)}/submit`, {
    method: 'POST',
    json: { ...config, engagement_id: engagementId, content },
    errorPrefix: 'Review failed',
  });
}

export async function approveMethodology(engagementId: string): Promise<MethodologyRecord> {
  return request<MethodologyRecord>(`/auto/methodology/${encodeURIComponent(engagementId)}/approve`, { method: 'POST', errorPrefix: 'Approval failed' });
}

// ─── Attack-surface score (Frogy/Orbis) ──────────────────────────────────
export interface SurfaceAsset {
  host: string; score: number; band: 'critical' | 'high' | 'medium' | 'low';
  is_apex: boolean; sensitivity: number; exposure: number; hygiene: number;
  breakdown: Array<{ key: string; bucket: string; points: number; desc: string }>;
}
export interface AttackSurface { report_score: number; assets: SurfaceAsset[] }

export async function getAttackSurface(engagementId: string): Promise<AttackSurface> {
  return request<AttackSurface>(`/osint/score/${encodeURIComponent(engagementId)}`, { errorPrefix: 'Score fetch failed' });
}

// ─── L3 autopilot ─────────────────────────────────────────────────────────
export interface AutopilotPreview {
  target: string;
  in_scope: boolean;
  scope_reason: string;
  engagement_type: string;
  tier_ceiling: number;
  stages: string[];
  tools_to_run: string[];
  step_cap: number;
  time_cap_secs: number;
  auth_phrase: string;
}

export async function autopilotPreview(
  engagementId: string, stepCap = 20, timeCapSecs = 1800,
): Promise<AutopilotPreview> {
  return request<AutopilotPreview>('/auto/run/preview', {
    method: 'POST',
    json: { engagement_id: engagementId, step_cap: stepCap, time_cap_secs: timeCapSecs },
    errorPrefix: 'Preview failed',
  });
}

export async function autopilotStart(
  engagementId: string, authorizationPhrase: string, stepCap = 20, timeCapSecs = 1800,
): Promise<{ run_id: string; status: string; target: string }> {
  return request<{ run_id: string; status: string; target: string }>('/auto/run/start', {
    method: 'POST',
    json: {
      engagement_id: engagementId, authorization_phrase: authorizationPhrase,
      step_cap: stepCap, time_cap_secs: timeCapSecs,
    },
    errorPrefix: 'Start failed',
  });
}

export function autopilotReportUrl(runId: string, engagementId: string): string {
  // engagementId scopes the lookup server-side so a run can only be opened from its
  // owning engagement (mirrors openOsintRunReport).
  return `${BASE}/autopilot/report/${runId}?engagement_id=${encodeURIComponent(engagementId)}`;
}

// Start an AI-driven Surus run — the loud pass is driven by the L3 engine with a methodology
// skill. Returns a run_id; the caller drives + confirms it over the same /ws/autopilot socket.
export async function surusRunStart(
  engagementId: string, target: string, mode: 'webapp' | 'vuln', authorizationPhrase: string,
): Promise<{ run_id: string; status: string; target: string; mode: string }> {
  return request<{ run_id: string; status: string; target: string; mode: string }>('/surus/run/start', {
    method: 'POST',
    json: { engagement_id: engagementId, target, mode, authorization_phrase: authorizationPhrase },
    errorPrefix: 'Surus start failed',
  });
}

export async function fetchEngagements(): Promise<Engagement[]> {
  return request<Engagement[]>('/engagements/', { errorPrefix: 'Failed to load engagements' });
}

export async function createEngagement(payload: {
  name: string;
  description?: string;
  scope: { cidrs: string[]; ips: string[]; domains: string[]; tools?: string[]; auto_config?: AutoConfigPayload; phishing?: PhishingConfig };
  current_phase?: string;
  engagement_type?: string;
  engagement_brief?: string;
}): Promise<Engagement> {
  return request<Engagement>('/engagements/', { method: 'POST', json: payload, errorPrefix: 'Create failed' });
}

export async function updateEngagement(
  id: string,
  payload: Partial<{
    name: string;
    description: string;
    current_phase: string;
    // Optimistic-concurrency token: the updated_at the caller last read. If the row moved since
    // (e.g. a concurrent ASN scope-expand), the backend replies 409 so the caller reloads instead
    // of clobbering that change. Omit for append-only quick edits (last-writer-wins).
    expected_updated_at: string;
    scope: {
      cidrs?: string[]; ips?: string[]; domains?: string[];
      tools?: string[]; engagement_type?: string; engagement_brief?: string;
      auto_config?: AutoConfigPayload; phishing?: PhishingConfig;
    };
  }>
): Promise<Engagement> {
  return request<Engagement>(`/engagements/${id}`, { method: 'PATCH', json: payload, errorPrefix: 'Update failed' });
}

// ── Phishing campaigns (authorized engagements only) ──────────────────────────
export async function launchPhishingCampaign(
  engagementId: string, name: string, spec: Record<string, unknown> = {},
): Promise<PhishingCampaign> {
  return request<PhishingCampaign>(`/phishing/${engagementId}/campaign`, {
    method: 'POST',
    json: { name, spec },
    errorPrefix: 'Launch failed',
  });
}

export async function syncPhishingResults(
  engagementId: string,
): Promise<{ synced: number; campaigns: PhishingCampaign[] }> {
  return request<{ synced: number; campaigns: PhishingCampaign[] }>(`/phishing/${engagementId}/sync`, {
    method: 'POST',
    json: {},
    errorPrefix: 'Sync failed',
  });
}

export async function deleteEngagement(id: string): Promise<void> {
  await requestVoid(`/engagements/${id}`, { method: 'DELETE', errorPrefix: 'Delete failed' });
}

export interface PurgeItem { item: string; existed: boolean; cleared: boolean; }
export interface PurgeResult { verified: boolean; items: PurgeItem[]; }

export async function purgeEngagementData(id: string): Promise<PurgeResult> {
  return request<PurgeResult>(`/engagements/${id}/purge-data`, { method: 'POST', errorPrefix: 'Purge failed' });
}


// The audit log is paginated: the UI loads one page at a time (size is an operator setting) and
// "Load more" pages through the full history. Search (`q`) is applied SERVER-side across the
// whole log, so it is never limited to the rows already loaded. `eventTypes` scopes the query to
// a view's kinds (list → executed; timeline → proposed+executed). Rows stay durable in SQLite
// regardless of what any page fetches.
export interface AuditQuery {
  limit?: number;
  offset?: number;
  q?: string;
  eventTypes?: string[];
}
export async function fetchAuditLog(engagementId: string, opts: AuditQuery = {}): Promise<AuditEntry[]> {
  const p = new URLSearchParams();
  p.set('limit', String(opts.limit ?? 30));
  p.set('offset', String(opts.offset ?? 0));
  if (opts.q && opts.q.trim()) p.set('q', opts.q.trim());
  if (opts.eventTypes && opts.eventTypes.length) p.set('event_types', opts.eventTypes.join(','));
  return request<AuditEntry[]>(`/audit/${engagementId}?${p.toString()}`, { errorPrefix: 'Audit log error' });
}


export async function runCommandStream(
  engagementId: string,
  command: string,
  agentName = 'operator',
  rationale = '',
  signal?: AbortSignal,
  sudoPassword?: string
): Promise<Response> {
  return fetch(`${BASE}/commands/run`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      engagement_id: engagementId, command, agent_name: agentName, rationale,
      ...(sudoPassword ? { sudo_password: sudoPassword } : {}),
    }),
    signal,
  });
}

export async function sudoStatus(): Promise<{ active: boolean; remaining: number }> {
  const r = await fetch(`${BASE}/commands/sudo-status`);
  if (!r.ok) return { active: false, remaining: 0 };
  return r.json();
}

export async function sudoClear(): Promise<void> {
  await fetch(`${BASE}/commands/sudo-clear`, { method: 'POST' });
}


export async function checkBinaries(
  binaries: string[]
): Promise<Record<string, boolean>> {
  const r = await fetch(`${BASE}/commands/has-binaries`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ binaries }),
  });
  if (!r.ok) return {};
  const data = await r.json();
  return data.available || {};
}


export interface ToolStatus {
  name: string;
  purpose: string;
  binary: string;
  invocation_count: number;
  attack_technique_ids: string[];
  notes: string | null;
  enabled: boolean;
  category: string;
  engagement_type: string; // "passive" | "active"
  platform: string;        // "linux" | "kali" | "windows" | "cross-platform"
  runnable: boolean;       // false = reference-only (no Run button)
  gui: boolean;            // true = graphical app; its command just opens it ("Open" button)
}

export async function fetchTools(): Promise<ToolStatus[]> {
  const r = await fetch(`${BASE}/tools/`);
  if (!r.ok) throw new Error(`Tools fetch failed: ${r.status}`);
  return r.json();
}

// Per-tool install health (reuses the Doctor's probe). status: ok=installed,
// warn=GUI/optional, fail=missing, skip=reference-only/windows.
export interface ToolHealth {
  name: string;
  status: string;
  detail: string;
  resolved: string;
}

export async function fetchToolsHealth(): Promise<ToolHealth[]> {
  const r = await fetch(`${BASE}/tools/health`);
  if (!r.ok) throw new Error(`Tools health fetch failed: ${r.status}`);
  return r.json();
}

export async function setToolEnabled(name: string, enabled: boolean): Promise<ToolStatus> {
  const r = await fetch(`${BASE}/tools/${encodeURIComponent(name)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
  if (!r.ok) throw new Error(`Tool update failed: ${r.status}`);
  return r.json();
}

export function streamOsint(
  engagementId: string,
  target: string,
  mode: string,
  onEvent: (event: Record<string, unknown>) => void,
  opts?: { darkweb?: boolean; thSources?: string[] | null; aiRecon?: boolean; useSerpapi?: boolean; companyName?: string; amass?: boolean },
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/osint/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        engagement_id: engagementId, target, mode,
        darkweb: opts?.darkweb ?? false,
        th_sources: opts?.thSources ?? null,
        ai_recon: opts?.aiRecon ?? true,
        use_serpapi: opts?.useSerpapi ?? true,
        company_name: opts?.companyName ?? '',
        amass: opts?.amass ?? false,
      }),
      signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// ── Hannibal Doctor (self-check + guarded git-pull / uv-sync / test upkeep) ───
export type DoctorStatus = 'ok' | 'warn' | 'fail' | 'skip';
export interface DoctorCheck {
  id: string; group: string; label: string; status: DoctorStatus;
  detail: string; fix?: string | null; meta?: Record<string, unknown>;
}
export interface DoctorReport {
  hannibal_version: string; generated_at: string; profile: string;
  summary: Record<string, number>; results: DoctorCheck[];
}
export interface DoctorPreflight {
  is_git: boolean; branch: string; head: string; dirty: boolean;
  dirty_files: string[]; can_update: boolean; reason?: string;
}

// Fast, offline, read-only self-check (tools presence + local runtime).
export async function fetchDoctorReport(): Promise<DoctorReport> {
  const r = await fetch(`${BASE}/doctor`);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// Read-only git guard the UI calls before enabling the destructive Update button.
export async function fetchDoctorPreflight(): Promise<DoctorPreflight> {
  const r = await fetch(`${BASE}/doctor/preflight`);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// Streams the guarded update cycle as SSE frames (start / step / error / done).
// Mirrors runOsintStream: POST + ReadableStream reader, returns an abort handle.
export function runDoctorStream(
  opts: { skipPull?: boolean; skipTests?: boolean },
  onEvent: (event: Record<string, unknown>) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/doctor/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ skip_pull: opts.skipPull ?? false, skip_tests: opts.skipTests ?? false }),
      signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// ── Active-recon funnel ─────────────────────────────────────────────────────
export interface FunnelNode {
  value: string; ntype: 'host' | 'ip'; stage: string; selected: boolean; alive: boolean;
  eliminated_stage: string | null; eliminated_reason: string;
  ip?: string; ptr?: string; http_status?: number; scheme?: string; port?: number; title?: string; server?: string;
  screenshot?: string; score?: number; os?: string; notes?: string;
  // Responding web ports beyond the primary (host-node + port-children); each renders as a sub-row.
  ports?: { port: number; scheme: string; http_status?: number; title?: string; server?: string; screenshot?: string }[];
  // Structured L4 open ports from a live nmap scan OR a parser import ({port, proto, service, …}).
  open_ports?: { port: number; proto?: string; service?: string; product?: string; version?: string }[];
  score_breakdown?: { key: string; bucket: string; points: number; desc: string }[];  // EASM signals behind the score
  technologies?: string[];                                 // gowitness browser-detected stack
  operator_type?: string;                                  // operator's manual site-type label (always wins)
  net_org?: string;                                        // AS org announcing the route (Team Cymru)
  net_asn?: string;                                        // AS number
  hosting?: 'on-prem' | 'cloud' | 'unknown';               // on-prem (org routes its own space) vs cloud/CDN
  cdn?: boolean;                                           // behind a CDN (httpx -cdn)
  cdn_name?: string;                                       // CDN provider (cloudflare / fastly / akamai …)
  ai_type?: { type: string; confidence: number; applied?: boolean };  // AI auto site-type guess (applied = confident, scored)
  fingerprints?: { product: string; role: string | null; source: string }[];  // product/service ID from banner/favicon/header/cookie

  edited_fields?: string[];                                // fields the operator manually overrode (survive re-probes)
  scanned_tools?: string[];                                // Scan-panel tools run on this host (row tags + Select counters)
  fuzz?: FuzzHit[];                                         // ffuf discovered paths {path,status}
  ferox?: FuzzHit[];                                        // feroxbuster discovered paths {path,status}
  fuzz_shots?: FuzzShot[];                                  // screenshots of ffuf/feroxbuster discovered pages
  shodan?: ShodanData;                                     // opt-in Shodan enrichment (ports / CVEs / services)
  findings?: number;                                       // Deep-stage discoveries (nuclei + paths)
  findings_list?: string[];                                // readable detail of each finding
  cluster_size?: number;                                   // representative of N same-app hosts
  duplicate_of?: string;                                   // this host is a duplicate of <value>
}
// Shodan host intel from the opt-in enrichment step (passive — Shodan's DB by IP).
// Merged from two tiers: free InternetDB (ports/CVEs/CPEs/tags) + keyed depth (services,
// versions, HTTP components, TLS/JARM, CVSS). `sources` records which tiers contributed.
export interface ShodanData {
  ip?: string; org?: string; isp?: string; os?: string | null;
  ports?: number[]; vulns?: string[]; hostnames?: string[];
  cpes?: string[]; tags?: string[]; sources?: string[];
  services?: { port?: number; transport?: string; product?: string; version?: string; cpe?: string[] }[];
  http?: { title?: string; server?: string; waf?: string; components?: string[] };
  tls?: { jarm?: string; issuer?: string; expires?: string };
  cvss?: Record<string, number>;
  // Per-CVE grading metadata written by the CVE-severity / version-CVE steps (keyed by
  // upper-case CVE id) — matches stages.enrich_cve_severity's cve_meta store.
  cve_meta?: Record<string, {
    cvss?: number | null; severity?: string | null; category?: string | null; kev?: boolean;
    epss?: number | null; trending?: boolean | null; exploited?: boolean | null;
    // Known-exploited catalogues that list the CVE (CIRCL overlay), e.g. ['cisa-kev', 'shadowserver'].
    exploited_by?: string[];
  }>;
  error?: string;
}
export interface FunnelState {
  engagement_id: string; stealth_profile: string;
  total_requests: number; total_blocks: number; loud_stages: string[];
  stages: string[]; counts: Record<string, number>;
  eliminated_summary: Record<string, number>; nodes: FunnelNode[];
  // Lets the UI estimate a stage's wall-time (hosts × per-host requests ÷ rate budget)
  // and re-estimate live when the stealth profile changes.
  pacing?: {
    rpm: number; per_host_gap: number; req_per_host: Record<string, number>;
    visual_threads?: number; visual_sec_per_host?: number;   // Visual is concurrency-bound
  };
}
export interface FunnelEstimate {
  stage: string; hosts: number; requests: number; est_seconds: number; profile: string;
}

export async function getFunnelEstimate(engagementId: string, stage: string): Promise<FunnelEstimate> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/estimate?stage=${stage}`);
  if (!r.ok) throw new Error(`estimate failed: ${r.status}`);
  return r.json();
}

// ── unified findings store (the findings-bridge) ──────────────────────────────
export interface Finding {
  id: number; source: string; title: string; severity: string; category?: string;
  asset?: string; endpoint?: string; description?: string; remediation?: string;
  cvss?: number | null; cve_ids?: string[]; promoted?: boolean; verified?: boolean;
  false_positive?: boolean; risk_accepted?: boolean; mitigated?: boolean;
  exploitable?: boolean | null;   // tri-state: true / false / null (unassessed)
}
export interface FindingsRollup { counts: Record<string, number>; worst: string | null; total: number }
export interface FindingsDelta { new: number; updated: number; reactivated: number; candidates: number; total: number }

export async function collectFindings(eid: string): Promise<FindingsDelta> {
  const r = await fetch(`${BASE}/findings/${eid}/collect`, { method: 'POST' });
  if (!r.ok) throw new Error(`collect failed: ${r.status}`);
  return r.json();
}
export async function listFindings(eid: string, promotedOnly = false): Promise<{ findings: Finding[]; rollup: FindingsRollup }> {
  const r = await fetch(`${BASE}/findings/${eid}?promoted_only=${promotedOnly}`);
  if (!r.ok) throw new Error(`findings fetch failed: ${r.status}`);
  return r.json();
}
export interface ManualFinding {
  title: string; severity?: string; asset?: string; endpoint?: string;
  description?: string; remediation?: string; category?: string; cvss?: number | null; promoted?: boolean;
}
export async function addManualFinding(eid: string, f: ManualFinding): Promise<Finding> {
  const r = await fetch(`${BASE}/findings/${eid}/manual`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(f),
  });
  if (!r.ok) throw new Error(`add finding failed: ${r.status}`);
  return r.json();
}
export async function promoteFindings(eid: string, ids: number[], promoted: boolean): Promise<{ changed: number }> {
  const r = await fetch(`${BASE}/findings/${eid}/promote`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids, promoted }),
  });
  if (!r.ok) throw new Error(`promote failed: ${r.status}`);
  return r.json();
}
export async function setExploitable(eid: string, id: number, exploitable: boolean | null): Promise<void> {
  const r = await fetch(`${BASE}/findings/${eid}/exploitable`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id, exploitable }),
  });
  if (!r.ok) throw new Error(`exploitable failed: ${r.status}`);
}

export async function flagFinding(eid: string, id: number, flag: string, value: boolean): Promise<void> {
  const r = await fetch(`${BASE}/findings/${eid}/flag`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id, flag, value }),
  });
  if (!r.ok) throw new Error(`flag failed: ${r.status}`);
}

// ── Machine findings export (SARIF/JSON/CSV) + DefectDojo push ────────────────
export interface DefectDojoSettings {
  enabled: boolean; base_url: string; api_key_env: string; product_name: string;
  engagement_name: string; verify_tls: boolean; minimum_severity: string;
  scan_type: string; close_old_findings: boolean; api_key_set: boolean;
}
export interface DefectDojoPushResult {
  pushed: number; status_code?: number; reimport?: boolean;
  test_id?: number | null; engagement_id?: number | null;
  [k: string]: unknown;
}

export async function exportFindings(eid: string, fmt: 'sarif' | 'json' | 'csv', promotedOnly = false): Promise<Blob> {
  const r = await fetch(`${BASE}/findings/${eid}/export?fmt=${fmt}&promoted_only=${promotedOnly}`);
  if (!r.ok) throw new Error(`export failed: ${r.status}`);
  return r.blob();
}
export async function pushToDefectDojo(eid: string, opts: { promotedOnly?: boolean; reimport?: boolean } = {}): Promise<DefectDojoPushResult> {
  const r = await fetch(`${BASE}/findings/${eid}/defectdojo`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ promoted_only: opts.promotedOnly ?? true, reimport: opts.reimport ?? false }),
  });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `defectdojo push failed: ${r.status}`);
  return r.json();
}
export async function getDefectDojoSettings(): Promise<DefectDojoSettings> {
  return request<DefectDojoSettings>('/settings/defectdojo', { errorPrefix: 'defectdojo settings fetch failed' });
}
export async function updateDefectDojoSettings(p: Partial<DefectDojoSettings> & { api_key?: string }): Promise<DefectDojoSettings> {
  return request<DefectDojoSettings>('/settings/defectdojo', {
    method: 'PATCH', json: p, errorPrefix: 'defectdojo settings update failed',
  });
}

export interface FunnelStageCommand { stage: string; label: string; passive: boolean; lines: string[] }
export interface FunnelCommands { profile: string; profiles: string[]; stages: FunnelStageCommand[] }

// The exact command each funnel stage runs under a stealth profile — rendered by the backend
// from the real runner flag constants, so the Codex reference can't drift from what executes.
export async function getFunnelCommands(profile: string): Promise<FunnelCommands> {
  return request<FunnelCommands>(`/active-funnel/commands?profile=${encodeURIComponent(profile)}`, { errorPrefix: 'commands fetch failed' });
}
export async function getFunnel(engagementId: string): Promise<FunnelState> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}`);
  if (!r.ok) throw new Error(`funnel fetch failed: ${r.status}`);
  return r.json();
}

export async function seedFunnel(
  engagementId: string,
): Promise<FunnelState & { added: number; out_of_scope: number; scope_enforced: boolean; private_ips: number }> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/seed`, { method: 'POST' });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `seed failed: ${r.status}`);
  }
  return r.json();
}

// Direct-download URL for the host/subdomain CSV export (opens in Excel or Google Sheets).
export function funnelCsvUrl(
  engagementId: string,
  scope: 'selected' | 'live' | 'eliminated' | 'all' = 'all',
): string {
  const q = new URLSearchParams({ scope });
  return `${BASE}/active-funnel/${engagementId}/export.csv?${q.toString()}`;
}

// Excel export with the gowitness screenshots embedded in each row (self-contained,
// emailable). `scope` picks which hosts: selected | live | eliminated | all.
export function funnelXlsxUrl(
  engagementId: string,
  scope: 'selected' | 'live' | 'eliminated' | 'all' = 'all',
  shotsOnly = false,
): string {
  const q = new URLSearchParams({ scope });
  if (shotsOnly) q.set('shots_only', 'true');
  return `${BASE}/active-funnel/${engagementId}/export.xlsx?${q.toString()}`;
}

// Self-contained interactive HTML export (data + screenshots embedded; sorts/filters/
// expands offline). Same scope options as the Excel export.
export function funnelHtmlUrl(
  engagementId: string,
  scope: 'selected' | 'live' | 'eliminated' | 'all' = 'all',
  shotsOnly = false,
  accent = '',
): string {
  const q = new URLSearchParams({ scope });
  if (shotsOnly) q.set('shots_only', 'true');
  if (accent) q.set('accent', accent);
  return `${BASE}/active-funnel/${engagementId}/export.html?${q.toString()}`;
}

export async function getFunnelEgress(engagementId: string): Promise<{ ip: string }> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/egress`);
  if (!r.ok) return { ip: '' };
  return r.json();
}

export async function funnelNodeAction(
  engagementId: string, value: string,
  action: 'eliminate' | 'reinstate' | 'select' | 'deselect',
): Promise<FunnelNode> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(value)}/${action}`, { method: 'POST' });
  if (!r.ok) throw new Error(`node ${action} failed: ${r.status}`);
  return r.json();
}

/** Set (or clear, with '') the operator's manual site-type label on a host. The
 *  backend re-scores the node, so the returned FunnelNode carries a fresh score. */
export async function setFunnelNodeType(
  engagementId: string, value: string, siteType: string,
): Promise<FunnelNode> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(value)}/site-type`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ site_type: siteType }),
  });
  if (!r.ok) throw new Error(`set site-type failed: ${r.status}`);
  return r.json();
}

export interface ClassifyResult { classified: number; applied: number; hosts: number }

/** AI auto-classify site types over the alive cohort (one LLM pass, text signals).
 *  Confident labels auto-apply + re-score; the operator's manual type wins. Returns the
 *  summary merged with fresh funnel state. */
export async function classifyFunnelTypes(
  engagementId: string, only?: string[],
): Promise<ClassifyResult & FunnelState> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/classify-types`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ only }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `classify failed: ${r.status}`);
  }
  return r.json();
}

// Operator inline-edits of a host's probed fields; send only the field(s) being changed.
export interface NodeFields {
  scheme?: 'http' | 'https';
  http_status?: number | null;
  title?: string;
  server?: string;
  technologies?: string[];
}

/** Inline-edit a host's probed fields (scheme/status/title/server/tech). Only the keys
 *  present are applied; the backend re-scores, so the returned node carries a fresh score. */
export async function setFunnelNodeFields(
  engagementId: string, value: string, fields: NodeFields,
): Promise<FunnelNode> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(value)}/fields`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(fields),
  });
  if (!r.ok) throw new Error(`set fields failed: ${r.status}`);
  return r.json();
}

// Operator-authored host intel the probes didn't surface: a manual CVE (folded into the same
// shodan.vulns/cve_meta) or a freeform note. Persisted on the node.
export interface NodeEnrich {
  kind: 'cve' | 'note';
  cve_id?: string; cvss?: number | null; severity?: string; kev?: boolean; category?: string;
  text?: string;
}
export async function enrichFunnelNode(
  engagementId: string, value: string, payload: NodeEnrich,
): Promise<FunnelNode> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(value)}/enrich`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
  });
  if (!r.ok) throw new Error(`enrich failed: ${r.status}`);
  return r.json();
}

// ── Per-host scan panel (Active tab) ──────────────────────────────────────────
// Template-filled (and AI-tailored) scan command lines for a single host, each
// editable + runnable inline via runCommandStream. `warnings` carries any AI-noted
// caveats (loud, needs auth, may be blocked…) surfaced under the command.
export interface HostScanCommand { id: string; tool: string; command: string; note?: string; warnings?: string[]; }
export interface HostScanCommands { host: string; commands: HostScanCommand[]; }

/** The generic + tech-based scan commands for one host, filled from templates. */
export async function getHostScanCommands(engagementId: string, host: string): Promise<HostScanCommands> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/scan-commands`);
  if (!r.ok) throw new Error(`scan commands fetch failed: ${r.status}`);
  return r.json();
}

/** Ask the backend to AI-tailor scan commands for this host (same shape). Pass `id` to
 *  regenerate a single command slot (nuclei|ffuf|feroxbuster|nikto|nmap|tech) — the panel's
 *  per-row ✦ button — with `current` as the operator's current text to improve; omit `id`
 *  to regenerate the whole set. */
export async function regenerateHostScanCommands(
  engagementId: string, host: string, id?: string, current?: string,
): Promise<HostScanCommands> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/regenerate-commands`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(id ? { id, current: current ?? '' } : {}),
  });
  if (!r.ok) throw new Error(`regenerate commands failed: ${r.status}`);
  return r.json();
}

export interface ScanRecord {
  host: string; tool: string; command: string; output: string;
  exit_code: number | null; ran_at: string;
}

/** Record a finished Scan-panel run on a host — drives the row's tool tags + the Select-box
 *  per-tool counters. Latest run per tool wins. Returns the updated node. */
export async function recordScanResult(
  engagementId: string, host: string,
  rec: { tool: string; command: string; output: string; exit_code?: number | null },
): Promise<FunnelNode> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/scan-result`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(rec),
  });
  if (!r.ok) throw new Error(`record scan failed: ${r.status}`);
  return r.json();
}

/** The stored output of a tool's last run on a host (tag / Select-box drill-in). */
export async function getScanResult(engagementId: string, host: string, tool: string): Promise<ScanRecord> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/scan-result/${encodeURIComponent(tool)}`);
  if (!r.ok) throw new Error(`scan result fetch failed: ${r.status}`);
  return r.json();
}

export interface FuzzHit { path: string; status: number | null; }
export interface FuzzShot { file: string; url: string; tool: string; status?: number | null; }

/** Screenshot the ffuf/feroxbuster discovered pages whose status is in `statuses` (gowitness).
 *  Returns the updated node (with fuzz_shots) plus how many were requested vs captured. */
export async function screenshotHits(
  engagementId: string, host: string, tool: 'ffuf' | 'feroxbuster', statuses: number[],
): Promise<FunnelNode & { installed: boolean; error?: string | null; requested: number; captured: number; message?: string }> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/screenshot-hits`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tool, statuses }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `screenshot failed: ${r.status}`);
  }
  return r.json();
}

/** The per-host nmap: the SAME two-phase privileged scan the retired Ports stage used. Streams
 *  start → output → done(node); a sudo_required event pops the sudo modal. Returns an abort fn. */
export function nmapScanHost(
  engagementId: string, host: string,
  onEvent: (event: Record<string, unknown>) => void,
  opts?: { protocols?: string; sudoPassword?: string },
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/${engagementId}/node/${encodeURIComponent(host)}/nmap-scan`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ protocols: opts?.protocols ?? 'tcp', sudo_password: opts?.sudoPassword }),
      signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) { try { onEvent(JSON.parse(line.slice(6))); } catch { /* ignore */ } }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

export interface AddTargetsResult {
  added: number; hosts: number; ips: number; invalid: string[];
  out_of_scope: number; scope_enforced: boolean; total: number; private_ips: number;
}

/** Manually inject a pasted/dropped list of hosts + IPs into the engagement:
 *  records them in the OSINT inventory (report) AND seeds the Active funnel. */
export async function addTargetsToEngagement(
  engagementId: string, text: string,
): Promise<AddTargetsResult & FunnelState> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/add-targets`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `add targets failed: ${r.status}`);
  }
  return r.json();
}

/** Set the operator 'selected' (picked) flag on many hosts at once — backs the row checkbox's
 *  shift-click range + select-all so a wide selection is one request. Returns fresh state. */
export async function bulkSelectFunnel(
  engagementId: string, values: string[], selected: boolean,
): Promise<FunnelState> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/select`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ values, selected }),
  });
  if (!r.ok) throw new Error(`select failed: ${r.status}`);
  return r.json();
}

export async function setFunnelConfig(
  engagementId: string, cfg: { stealth_profile?: string },
): Promise<FunnelState> {
  const r = await fetch(`${BASE}/active-funnel/${engagementId}/config`, {
    method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg),
  });
  if (!r.ok) throw new Error(`config failed: ${r.status}`);
  return r.json();
}

/** Advance one funnel stage; streams per-node events then a final 'done' with fresh state.
 *  Loud stages (deep, ports) require confirm=true. Pass rerun=true to re-run the stage over
 *  hosts already past it (refresh in place — never advances or eliminates). Pass opts.only to
 *  scope the run to a hand-picked subset of hosts (the "Run step on N selected" toolbar action). */
export function advanceFunnelStage(
  engagementId: string, stage: string,
  onEvent: (event: Record<string, unknown>) => void,
  confirm = false, rerun = false,
  opts?: { protocols?: string; sudoPassword?: string; only?: string[] },
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/${engagementId}/advance`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ stage, confirm, rerun,
        protocols: opts?.protocols, sudo_password: opts?.sudoPassword, only: opts?.only }),
      signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// ── Owner attribution + verification ─────────────────────────────────────────
export interface AttrSignal {
  source: string;
  evidence: string;
  weight: number;
  source_server: string;
}
export interface AttrAi {
  // Agentic web judge (skill vocabulary). When present it is the PRIMARY verdict.
  verdict: 'owned' | 'operated' | 'affiliated' | 'unrelated' | 'unregistered';
  confidence: number;
  reason: string;
  sources?: string[];             // passive URLs the judge consulted
  panel?: 'verified' | 'needs_review' | 'no_match';
  rule_verdict?: string;          // what the deterministic engine said (kept for comparison)
}
export interface AttrCandidate {
  domain: string;
  verdict: 'verified' | 'needs_review' | 'no_match';
  score: number;
  signals: AttrSignal[];
  ai?: AttrAi | null;             // agentic web judge — PRIMARY verdict when the AI judge is on
}
// Display-only cross-candidate grouping: candidates that share infrastructure signals look
// like one estate. Emitted as a `cluster` SSE event AFTER `ranking`. Never implies scoping.
export interface ClusterSignal {
  family: 'ns' | 'asn' | 'cert'; // nameserver / autonomous system / shared certificate
  value: string;
}
export interface Cluster {
  members: string[];             // domains that group together
  shared: ClusterSignal[];       // the signals they have in common
  confidence: number;            // 0..1
}
// Emitted per aut-num object matched by an org-name search against RIPE-DB (with
// RADb/APNIC/ARIN/LACNIC/AFRINIC mirrors). Not a scope change — the operator can
// pipe strong-match ASNs into Scope Expansion to pull their announced CIDRs.
export interface AttrAsnCandidate {
  asn: string;
  as_name: string;
  descr: string;
  org_handle: string;
  source: string;                // 'RIPE' | 'RADB' | 'APNIC' | 'ARIN' | 'LACNIC' | 'AFRINIC'
  match_quality: 'strong' | 'weak';
  pivot_term: string;            // the org-name term that produced this hit
}

/** Discover + verify candidate owned-domains from an owner name and/or seed domains.
 *  Streams SSE events {type: start|info|candidate|ranking|cluster|error|done}. Returns a cancel fn.
 *  Never modifies engagement scope — output is candidates for review. */
export function runAttribution(
  payload: { owner?: string; seeds?: string[]; engagement_id?: string;
             ai?: boolean; ptr_sweep?: boolean },
  onEvent: (event: Record<string, unknown>) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/attribution`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

/** Verify a LIST of domains (pasted or uploaded from a .txt) against the target identity.
 *  Streams SSE events {type: start|info|candidate|ranking|cluster|error|done}. Returns a cancel fn. */
export function verifyManyOwnership(
  payload: { candidates: string[]; owner?: string; owned_domains?: string[]; engagement_id?: string; ai?: boolean },
  onEvent: (event: Record<string, unknown>) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/attribution/verify-batch`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch { /* ignore */ }
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

/** Standalone 'is this one domain theirs?' verification. */
export async function verifyDomainOwnership(
  payload: { domain: string; owner?: string; owned_domains?: string[]; engagement_id?: string; ai?: boolean },
): Promise<AttrCandidate> {
  const r = await fetch(`${BASE}/attribution/verify`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) throw new Error(`Verify failed: ${r.status}`);
  return r.json();
}

/** Opt-in Shodan enrichment over the alive cohort: streams a per-node event (ports/vulns
 *  counts) then a final 'done' with fresh state. PASSIVE — queries Shodan by IP, never the
 *  target. Returns a cancel fn. A 400 (no API key) arrives as a single 'error' event. */
export function enrichFunnelShodan(
  engagementId: string,
  onEvent: (event: Record<string, unknown>) => void,
  only?: string[],
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/${engagementId}/shodan`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ only }), signal: controller.signal,
    });
    if (!r.ok || !r.body) {
      const e = await r.json().catch(() => ({}));
      onEvent({ type: 'error', error: e.detail ?? `HTTP ${r.status}` });
      return;
    }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

export interface CveDbStatus { built: boolean; count: number; built_at: string; years: string }

/** Is the local CVE grading mirror built, and how big? */
export async function cveDbStatus(): Promise<CveDbStatus> {
  const r = await fetch(`${BASE}/active-funnel/cve-db/status`);
  if (!r.ok) return { built: false, count: 0, built_at: '', years: '' };
  return r.json();
}

/** Build/refresh the local CVE mirror (fkie-cad GitHub feeds). Streams per-feed progress then
 *  a final 'done' with fresh status. Returns a cancel fn. */
export function buildCveDb(
  onEvent: (event: Record<string, unknown>) => void,
  incremental = false,
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/cve-db/build?incremental=${incremental}`, {
      method: 'POST', signal: controller.signal,
    });
    if (!r.ok || !r.body) {
      const e = await r.json().catch(() => ({}));
      onEvent({ type: 'error', error: e.detail ?? `HTTP ${r.status}` });
      return;
    }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

/** Opt-in CVE severity enrichment: grades every CVE the funnel surfaced (CVSS + exploit
 *  category + CISA-KEV) so the report colour-codes them. OFFLINE — reads the local CVE mirror
 *  (build it first via buildCveDb), instant + deterministic. Streams a per-CVE event then a
 *  final 'done' with fresh state. Returns a cancel fn. */
export function enrichFunnelCveSeverity(
  engagementId: string,
  onEvent: (event: Record<string, unknown>) => void,
  only?: string[],
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/${engagementId}/cve-severity`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ only }), signal: controller.signal,
    });
    if (!r.ok || !r.body) {
      const e = await r.json().catch(() => ({}));
      onEvent({ type: 'error', error: e.detail ?? `HTTP ${r.status}` });
      return;
    }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

/** Correlate each host's FINGERPRINTED product versions (server banners, nmap versions, Shodan
 *  CPEs — already gathered) to real CVEs via the CVE source (NVD → Shodan CVEDB → offline
 *  searchsploit) and fold them into the host's Shodan CVE store, so the row chips + CVE grader +
 *  reports pick them up. Covers every fingerprinted host, not just Shodan-indexed IPs. Streams a
 *  per-host event then a final 'done' with fresh state. Returns a cancel fn. */
export function correlateFunnelVersionCves(
  engagementId: string,
  onEvent: (event: Record<string, unknown>) => void,
  only?: string[],
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/active-funnel/${engagementId}/version-cves`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ only }), signal: controller.signal,
    });
    if (!r.ok || !r.body) {
      const e = await r.json().catch(() => ({}));
      onEvent({ type: 'error', error: e.detail ?? `HTTP ${r.status}` });
      return;
    }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch {}
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// Import a gowitness capture .zip and rank it (same SSE events as rankInitialAccess).
export function rankInitialAccessFromZip(
  engagementId: string,
  file: File,
  onEvent: (event: Record<string, unknown>) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const form = new FormData();
    form.append('file', file);
    form.append('engagement_id', engagementId);
    const r = await fetch(`${BASE}/osint/initial-access/import`, {
      method: 'POST', body: form, signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch { /* partial */ }
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// Dorks
export async function fetchDorks(target: string, categories: string[]): Promise<{
  dorks: Array<{ category: string; query: string; description: string; search_url: string }>;
  categories: Record<string, string>;
}> {
  const params = new URLSearchParams({ target, categories: categories.join(',') });
  const r = await fetch(`${BASE}/osint/dorks?${params}`);
  if (!r.ok) throw new Error(`Dorks failed: ${r.status}`);
  return r.json();
}

// Automated dork execution (SerpAPI + relevance judge). Opt-in.
export interface DorkHit { title: string; link: string; snippet: string; reason?: string; confidence?: number | null; confident?: boolean; category?: string; severity?: string; }
export interface DorkRun { category: string; query: string; description: string; intent: string; results: DorkHit[]; error?: string; }
export type DorkEngine = 'serpapi' | 'claude_code';
export async function runDorks(target: string, categories: string[], engine: DorkEngine = 'serpapi', queries: string[] = [], maxPerDork = 25): Promise<{
  dorks: DorkRun[]; query_count: number; engine?: string;
}> {
  const r = await fetch(`${BASE}/osint/dorks/run`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, categories, queries, max_per_dork: maxPerDork, engine }),
  });
  if (!r.ok) {
    const detail = await r.json().catch(() => null);
    throw new Error(detail?.detail || `Dork run failed: ${r.status}`);
  }
  return r.json();
}

export interface VerifiedFinding {
  link: string; title: string; query: string; intent: string;
  category?: string; severity: string; what_it_is: string; evidence: string; recommend: string; fetched: boolean;
}
export interface DorkVerifyResult {
  findings: VerifiedFinding[]; verified_at: string; active: boolean;
  counts: { input: number; fetchable: number; high_value: number };
}
export async function verifyDorks(target: string, runs: DorkRun[], active = false): Promise<DorkVerifyResult> {
  const r = await fetch(`${BASE}/osint/dorks/verify`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, runs, active }),
  });
  if (!r.ok) {
    const detail = await r.json().catch(() => null);
    throw new Error(detail?.detail || `Dork verify failed: ${r.status}`);
  }
  return r.json();
}

// Scan diff — what changed vs the previous scan of the same target
export interface OsintDiff {
  has_previous: boolean;
  target: string;
  current_at?: string;
  previous_at?: string;
  subdomains?: { added: string[]; removed: string[] };
  ports?: { added: string[]; removed: string[] };
  web?: { added: string[]; removed: string[] };
  lookalikes?: { added: string[]; removed: string[] };
  emails?: { added: string[]; removed: string[] };
}
export async function fetchOsintDiff(engagementId: string, target: string): Promise<OsintDiff> {
  const params = new URLSearchParams({ target });
  const r = await fetch(`${BASE}/osint/diff/${engagementId}?${params}`);
  if (!r.ok) throw new Error(`Diff failed: ${r.status}`);
  return r.json();
}

// Web-service screenshots (gowitness)
export interface Screenshot { url: string; file: string; category?: string; }
export function screenshotUrl(engagementId: string, file: string): string {
  return `${BASE}/osint/screenshot/${engagementId}/${encodeURIComponent(file)}`;
}
export async function captureScreenshots(engagementId: string, target: string): Promise<{ installed: boolean; shots: Screenshot[]; count: number; error?: string }> {
  const r = await fetch(`${BASE}/osint/screenshot`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId, target }),
  });
  if (!r.ok) throw new Error(`Screenshot failed: ${r.status}`);
  return r.json();
}
export async function fetchScreenshots(engagementId: string): Promise<{ shots: Screenshot[] }> {
  const r = await fetch(`${BASE}/osint/screenshots/${engagementId}`);
  if (!r.ok) throw new Error(`Screenshots failed: ${r.status}`);
  return r.json();
}

// Initial-access target ranking (LLM red-team triage)
export interface InitialAccessTarget {
  host: string; url: string; is_web: boolean; screenshot_file: string;
  tier: 'critical' | 'high' | 'medium' | 'low'; priority: number;
  reason: string; angle: string; ports: number[]; surface_score: number;
}
export interface InitialAccessResult {
  analysis_mode: 'vision' | 'metadata_only' | null; warning: string | null;
  targets: InitialAccessTarget[]; count: number; ranked_at?: string;
}
export async function getInitialAccess(engagementId: string): Promise<InitialAccessResult> {
  const r = await fetch(`${BASE}/osint/initial-access/${encodeURIComponent(engagementId)}`);
  if (!r.ok) throw new Error(`Initial-access load failed: ${r.status}`);
  return r.json();
}
// Streams SSE progress: {type:'phase',...} | {type:'progress',done,total,entry} |
// {type:'done',result} | {type:'error',error}. Returns an abort function.
export function rankInitialAccess(
  engagementId: string,
  onEvent: (event: Record<string, unknown>) => void,
): () => void {
  const controller = new AbortController();
  (async () => {
    const r = await fetch(`${BASE}/osint/initial-access`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engagement_id: engagementId }),
      signal: controller.signal,
    });
    if (!r.ok || !r.body) { onEvent({ type: 'error', error: `HTTP ${r.status}` }); return; }
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          try { onEvent(JSON.parse(line.slice(6))); } catch { /* skip partial */ }
        }
      }
    }
  })().catch(() => {});
  return () => controller.abort();
}

// Breach lookup
export async function breachLookup(engagementId: string, query: string, queryType: string, sources: string[]): Promise<{
  dehashed: { results: unknown[]; error: string | null; configured: boolean; manual_link: string; total?: number };
  hibp: { breaches: unknown[]; error: string | null; configured: boolean; manual_link: string };
  manual_links: Array<{ label: string; url: string }>;
}> {
  const r = await fetch(`${BASE}/osint/breach`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId, query, query_type: queryType, sources }),
  });
  if (!r.ok) throw new Error(`Breach lookup failed: ${r.status}`);
  return r.json();
}

// Findings
export interface OsintFinding {
  id: number;
  engagement_id: string;
  source: string;
  finding_type: string;
  title: string;
  data_json: string;
  created_at: string;
}

export async function fetchOsintFindings(engagementId: string): Promise<OsintFinding[]> {
  const r = await fetch(`${BASE}/osint/findings/${engagementId}`);
  if (!r.ok) throw new Error(`Findings fetch failed: ${r.status}`);
  return r.json();
}

export async function saveOsintFinding(engagementId: string, payload: {
  source: string; finding_type: string; title: string; data: Record<string, unknown>;
}): Promise<void> {
  const r = await fetch(`${BASE}/osint/findings/${engagementId}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) throw new Error(`Save finding failed: ${r.status}`);
}

export async function deleteOsintFinding(engagementId: string, findingId: number): Promise<void> {
  await requestVoid(`/osint/findings/${engagementId}/${findingId}`, { method: 'DELETE', errorPrefix: 'Delete finding failed' });
}

// Read the current live theme colors so the generated report matches the
// system color at the time of generation.
// MITRE ATT&CK technique page URL: "T1558.003" / "T1558.003 — Kerberoasting" → …/techniques/T1558/003/
export function mitreUrl(id: string): string {
  const t = (id || '').trim().toUpperCase().split(' ')[0].split('—')[0].trim();
  return t.startsWith('T') ? `https://attack.mitre.org/techniques/${t.replace('.', '/')}/` : 'https://attack.mitre.org/techniques/';
}

export interface BreachCheckResult {
  sources: string[]; match: string; queried: number; matched: number; plaintext: number;
  results: Array<{
    email: string; has_password: boolean; databases: string[]; years: string[];
    dehashed: Array<{ email: string; username: string; password: string; hash: string; database: string; year: string }>;
    hibp: Array<{ name: string; year: string }>;
  }>;
  errors: string[];
}

// Run a breach lookup on operator-selected emails (post-scan). match = 'exact' | 'name'.
export async function runBreachCheck(
  engagementId: string, runId: number | null, emails: string[], sources: string[], match: string,
): Promise<BreachCheckResult> {
  const r = await fetch(`${BASE}/osint/breach-check`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId, run_id: runId, emails, sources, match }),
  });
  if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.detail ?? `Breach check failed: ${r.status}`); }
  return r.json();
}

function currentReportTheme(): Record<string, string> {
  const cs = getComputedStyle(document.documentElement);
  const g = (v: string) => cs.getPropertyValue(v).trim();
  return {
    bg: g('--bg-black'), panel: g('--bg-panel'), surface: g('--bg-surface'),
    border: g('--border'), bronze: g('--bronze'), bronze_bright: g('--bronze-bright'),
    text: g('--text-primary'), muted: g('--text-muted'), green: g('--green'),
    red: g('--red'), orange: g('--orange'), yellow: g('--yellow'), blue: g('--blue'),
    sev_critical: g('--sev-critical'), sev_high: g('--sev-high'), sev_medium: g('--sev-medium'),
    sev_low: g('--sev-low'), sev_info: g('--sev-info'),
  };
}

// Timezone (resolved to a concrete IANA zone) + hour format so the server-rendered
// report timestamps match the operator's time setting.
function reportTimeParams(): Record<string, string> {
  return { tz: resolvedZone(), hour: getHourFormat() };
}

// Technical-report section picker. The catalogue is static (data-independent); sections with
// no data for a given engagement simply don't render. `sel` is the set of section ids to
// include — omit (or pass undefined) for the full report.
export interface ReportSection { id: string; label: string; }
export interface ReportSectionGroup { group: string; sections: ReportSection[]; }
export async function getReportSections(): Promise<ReportSectionGroup[]> {
  const r = await fetch(`${BASE}/osint/report/sections`);
  if (!r.ok) throw new Error(`report sections fetch failed: ${r.status}`);
  return (await r.json()).groups as ReportSectionGroup[];
}

// The Findings Report (client) section list — drives the picker on that report.
export async function getFindingsSections(): Promise<ReportSection[]> {
  const r = await fetch(`${BASE}/osint/report/sections`);
  if (!r.ok) throw new Error(`report sections fetch failed: ${r.status}`);
  return (await r.json()).findings as ReportSection[];
}

function osintReportUrl(engagementId: string, sel?: string[], redact: boolean = true): string {
  const params = new URLSearchParams({ ...currentReportTheme(), ...reportTimeParams() });
  if (sel && sel.length) params.set('sections', sel.join(','));
  if (!redact) params.set('redact', '0');
  return `${BASE}/osint/report/${engagementId}?${params.toString()}`;
}

export function downloadOsintReport(engagementId: string, sel?: string[], redact: boolean = true): void {
  window.open(osintReportUrl(engagementId, sel, redact), '_blank');
}

// Download a self-contained .zip (index.html + screenshots/) of the full OSINT report
// that opens and works offline. Uses an anchor click so no blank tab is left behind.
export function downloadOsintReportBundle(engagementId: string, redact: boolean = true): void {
  const params = new URLSearchParams({ ...currentReportTheme(), ...reportTimeParams() });
  if (!redact) params.set('redact', '0');
  const a = document.createElement('a');
  a.href = `${BASE}/osint/report/bundle/${engagementId}?${params.toString()}`;
  a.rel = 'noreferrer';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// Open the Findings Report (client-facing) OSINT report — paginated deliverable with a
// title page, TOC, synthesised Executive Summary and methodology. The classification
// (chosen in the UI) is stamped on the title page and the running page footer.
export function openOsintExecReport(
  engagementId: string,
  opts: { classification?: string; preparedFor?: string; title?: string; sections?: string[]; redact?: boolean } = {},
): void {
  const params = new URLSearchParams({ ...currentReportTheme(), ...reportTimeParams() });
  params.set('style', 'exec');
  params.set('classification', (opts.classification || 'CONFIDENTIAL').trim());
  if (opts.preparedFor && opts.preparedFor.trim()) params.set('prepared_for', opts.preparedFor.trim());
  if (opts.title && opts.title.trim()) params.set('title', opts.title.trim());
  if (opts.sections && opts.sections.length) params.set('sections', opts.sections.join(','));
  if (opts.redact === false) params.set('redact', '0');
  window.open(`${BASE}/osint/report/${engagementId}?${params.toString()}`, '_blank');
}

// ── AI report editor (Findings Report) ───────────────────────────────────────
export interface ExecChatMsg { role: 'user' | 'assistant'; content: string; }
export type ExecOverrides = Record<string, unknown>;
export interface ExecChatResult { reply: string; overrides: ExecOverrides; need: boolean; }

// One editing turn: the backend asks the LLM to update the report-scoped overrides and
// returns its reply + the (validated, persisted) overrides. `need` = it asked a question.
export interface ExecChatEvent {
  type: 'reply' | 'done' | 'error';
  delta?: string; reply?: string; need?: boolean; changed?: boolean; error?: string;
}

/** One scribe editing turn, STREAMED. Calls `onEvent` with {type:'reply',delta} as the
 *  reply types, then {type:'done', reply, need, changed} (changed ⇒ reload the preview),
 *  or {type:'error'}. Resolves when the stream ends. */
export async function execReportChat(
  engagementId: string, message: string, history: ExecChatMsg[],
  onEvent: (ev: ExecChatEvent) => void, sections?: string[],
): Promise<void> {
  const r = await fetch(`${BASE}/osint/exec-report/chat`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId, message, history,
      sections: sections && sections.length ? sections : null }),
  });
  if (!r.ok || !r.body) {
    const e = await r.json().catch(() => ({} as { detail?: string }));
    throw new Error(e.detail ?? `Chat failed: ${r.status}`);
  }
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    const lines = buf.split('\n');
    buf = lines.pop() ?? '';
    for (const line of lines) {
      if (line.startsWith('data: ')) {
        try { onEvent(JSON.parse(line.slice(6)) as ExecChatEvent); } catch { /* skip */ }
      }
    }
  }
}

export async function fetchExecOverrides(
  engagementId: string,
): Promise<{ overrides: ExecOverrides; history: ExecChatMsg[] }> {
  const r = await fetch(`${BASE}/osint/exec-report/overrides/${engagementId}`);
  if (!r.ok) throw new Error(`Failed to load overrides: ${r.status}`);
  return r.json();
}

export async function resetExecOverrides(engagementId: string): Promise<void> {
  const r = await fetch(`${BASE}/osint/exec-report/reset/${engagementId}`, { method: 'POST' });
  if (!r.ok) throw new Error(`Reset failed: ${r.status}`);
}

export async function getExecInstructions(): Promise<string> {
  const r = await fetch(`${BASE}/osint/exec-report/instructions`);
  if (!r.ok) throw new Error(`Failed to load instructions: ${r.status}`);
  return (await r.json()).content;
}

export async function setExecInstructions(content: string): Promise<void> {
  const r = await fetch(`${BASE}/osint/exec-report/instructions`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content }),
  });
  if (!r.ok) throw new Error(`Save failed: ${r.status}`);
}

// Live-preview URL for the editor's iframe — same builder/URL as the real Findings
// Report, plus a `_bust` cache-buster so the iframe reloads after each edit.
export function execReportPreviewUrl(
  engagementId: string,
  opts: { classification?: string; preparedFor?: string; title?: string; redact?: boolean } = {},
  bust?: number,
  sections?: string[],
): string {
  const params = new URLSearchParams(currentReportTheme());
  params.set('style', 'exec');
  params.set('classification', (opts.classification || 'CONFIDENTIAL').trim());
  if (opts.preparedFor && opts.preparedFor.trim()) params.set('prepared_for', opts.preparedFor.trim());
  if (opts.title && opts.title.trim()) params.set('title', opts.title.trim());
  // Scope the live preview to the operator's chosen sections so the Scribe edits what's shown.
  if (sections && sections.length) params.set('sections', sections.join(','));
  if (opts.redact === false) params.set('redact', '0');
  if (bust) params.set('_bust', String(bust));
  return `${BASE}/osint/report/${engagementId}?${params.toString()}`;
}

// ── Per-scan OSINT report history ──────────────────────────────────────────────
export interface OsintRun {
  id: number; engagement_id: string; target: string; mode: string;
  status: string; started_at: string; finished_at: string | null;
}

export async function fetchOsintHistory(engagementId: string): Promise<OsintRun[]> {
  const r = await fetch(`${BASE}/osint/history/${engagementId}`);
  if (!r.ok) throw new Error(`Failed to load scan history: ${r.status}`);
  return r.json();
}

// Open the report for a single scan run (just that scan's findings) in a new tab.
// engagementId scopes the lookup server-side so a run can only be opened from its
// owning engagement (mirrors deleteOsintRun).
export function openOsintRunReport(runId: number, engagementId: string): void {
  const params = new URLSearchParams(currentReportTheme());
  params.set('engagement_id', engagementId);
  window.open(`${BASE}/osint/report/run/${runId}?${params.toString()}`, '_blank');
}

// Open the standalone Surus report — only the loud offensive pass's findings (nuclei
// vulns, correlated CVEs, exposed paths). Server refreshes the findings store first.
export function openSurusReport(engagementId: string, redact: boolean = true): void {
  const params = new URLSearchParams({ ...currentReportTheme(), ...reportTimeParams() });
  if (!redact) params.set('redact', '0');
  window.open(`${BASE}/surus/report/${engagementId}?${params.toString()}`, '_blank');
}

// Whether a Surus pass has ever run for this engagement — gates the "Generate Surus Report"
// action (greyed out until Surus has produced something to report on).
export async function fetchSurusStatus(engagementId: string): Promise<{ has_run: boolean }> {
  const r = await fetch(`${BASE}/surus/status/${engagementId}`);
  if (!r.ok) throw new Error(`Surus status fetch failed: ${r.status}`);
  return r.json();
}

// ── Recon Report ─────────────────────────────────────────────────────────────
// The engagement's recon runs (newest first), trimmed to display fields — gates the
// Recon Report action (the report 404s until a recon run exists).
export interface ReconRunSummary {
  target: string | null; autonomy: string | null; status: string | null;
  started_at: string | null; finished_at: string | null;
}
export async function fetchReconRuns(engagementId: string): Promise<ReconRunSummary[]> {
  const r = await fetch(`${BASE}/recon/runs/${engagementId}`);
  if (!r.ok) throw new Error(`Recon runs fetch failed: ${r.status}`);
  return (await r.json()).runs as ReconRunSummary[];
}

// Open the standalone Recon Report (the active-recon funnel summary, owner-attribution
// candidates for scope review, and the engagement's passive OSINT) in a new tab. Carries
// the live theme + time prefs like the other reports; redact is default-ON.
export function openReconReport(engagementId: string, redact: boolean = true): void {
  const params = new URLSearchParams({ ...currentReportTheme(), ...reportTimeParams() });
  if (!redact) params.set('redact', '0');
  window.open(`${BASE}/recon/report/${engagementId}?${params.toString()}`, '_blank');
}

export async function deleteOsintRun(runId: number, engagementId: string): Promise<void> {
  const r = await fetch(`${BASE}/osint/run/${runId}?engagement_id=${encodeURIComponent(engagementId)}`, { method: 'DELETE' });
  if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.detail ?? `Delete failed: ${r.status}`); }
}


export async function fetchOsintApiStatus(): Promise<Record<string, boolean>> {
  const r = await fetch(`${BASE}/osint/api-status`);
  if (!r.ok) throw new Error(`API status fetch failed: ${r.status}`);
  return r.json();
}

export interface ApiServiceField { key: string; label: string; secret: boolean; }
export interface ApiService {
  id: string; label: string; category: string; note: string; signup: string;
  fields: ApiServiceField[]; configured: boolean; theharvester: boolean;
}
export async function fetchOsintApiServices(): Promise<{ services: ApiService[]; categories: string[] }> {
  const r = await fetch(`${BASE}/osint/api-services`);
  if (!r.ok) throw new Error(`API services fetch failed: ${r.status}`);
  return r.json();
}

export interface TheHarvesterSource {
  id: string; label: string; category: string;
  section?: 'theharvester' | 'other';
  key_required: boolean; configured: boolean; recommended: boolean; signup?: string;
}
export async function fetchTheHarvesterSources(): Promise<{
  sources: TheHarvesterSource[]; default_selected: string[]; categories: string[];
}> {
  const r = await fetch(`${BASE}/osint/theharvester-sources`);
  if (!r.ok) throw new Error(`theHarvester sources fetch failed: ${r.status}`);
  return r.json();
}

export async function saveOsintCredentials(fields: Record<string, string>): Promise<void> {
  const r = await fetch(`${BASE}/osint/credentials`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields }),
  });
  if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.detail ?? `Save failed: ${r.status}`); }
}

// Engagement memory file
export async function generateEngagementMemory(engagementId: string): Promise<{ status: string; size: number }> {
  const r = await fetch(`${BASE}/memory/${encodeURIComponent(engagementId)}/generate-memory`, { method: 'POST' });
  if (!r.ok) throw new Error(`Memory generation failed: ${r.status}`);
  return r.json();
}

// LLM provider settings
export interface LLMSettings {
  provider: string;        // "anthropic" | "openai" | "openai_compatible" | "bedrock" | "claude_code"
  model: string;
  api_key_env: string;
  base_url: string | null;
  verify_ssl: boolean;     // false = skip TLS cert check (self-signed local endpoints)
  aws_region: string | null;   // bedrock only — AWS region (falls back to AWS_REGION)
  aws_profile: string | null;  // bedrock only — shared-credentials profile name
  temperature: number;
  max_tokens: number;
  compact_context: boolean;  // trim the prompt for small/local models
  api_key_set: boolean;
}

export async function fetchLLMSettings(): Promise<LLMSettings> {
  const r = await fetch(`${BASE}/settings/llm`);
  if (!r.ok) throw new Error(`LLM settings fetch failed: ${r.status}`);
  return r.json();
}

export async function updateLLMSettings(payload: Partial<LLMSettings> & { api_key?: string }): Promise<LLMSettings> {
  const r = await fetch(`${BASE}/settings/llm`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `LLM settings update failed: ${r.status}`);
  }
  return r.json();
}

export interface LLMTestResult {
  ok: boolean;
  provider: string;
  model: string;
  latency_ms: number | null;
  reply: string | null;
  error: string | null;
}

// Probe the currently-saved model with a tiny prompt. Never throws for a model-side
// failure — the backend returns ok:false with an error message instead.
export async function testLLMConnection(): Promise<LLMTestResult> {
  const r = await fetch(`${BASE}/settings/llm/test`, { method: 'POST' });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `LLM test failed: ${r.status}`);
  }
  return r.json();
}

// Distributed egress: the proxy pool the active-recon funnel rotates over so no single
// source IP shows the whole-cohort fan-out. Empty pool = disabled (every request direct).
export interface EgressSettings {
  proxies: string[];
  policy: string;          // "per-host" (stable host→proxy) | "round-robin"
}

export async function fetchEgressSettings(): Promise<EgressSettings> {
  const r = await fetch(`${BASE}/settings/egress`);
  if (!r.ok) throw new Error(`Egress settings fetch failed: ${r.status}`);
  return r.json();
}

export interface EgressProbeResult {
  proxy: string;           // credentials masked by the server
  ok: boolean;
  ip: string | null;       // the exit IP the echo service saw
  ms: number;
  error: string | null;
  same_as_direct: boolean; // answered, but exits from this machine's own IP
}

export interface EgressProbe {
  direct_ip: string | null;
  results: EgressProbeResult[];
}

/** Ask each proxy which IP it exits from. Pass the draft list, or omit it to test the saved pool. */
export async function testEgressProxies(proxies?: string[]): Promise<EgressProbe> {
  const r = await fetch(`${BASE}/settings/egress/test`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(proxies === undefined ? {} : { proxies }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Proxy test failed: ${r.status}`);
  }
  return r.json();
}

export async function updateEgressSettings(payload: Partial<EgressSettings>): Promise<EgressSettings> {
  const r = await fetch(`${BASE}/settings/egress`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Egress settings update failed: ${r.status}`);
  }
  return r.json();
}

// Browser User-Agent rotation — the pool of realistic UAs OSINT/scan traffic rotates
// through. Refreshable from an upstream that tracks current browser versions.
export interface UserAgentStatus {
  count: number;
  using_refreshed_file: boolean;
  updated: string | null;
  source: string | null;
  sample: string[];
  agents?: string[];   // full rotation (added alongside sample); falls back to sample if absent
}

export async function fetchUserAgentStatus(): Promise<UserAgentStatus> {
  const r = await fetch(`${BASE}/settings/user-agents`);
  if (!r.ok) throw new Error(`User-Agent status fetch failed: ${r.status}`);
  return r.json();
}

export async function refreshUserAgents(): Promise<{ ok: boolean; count: number; updated: string | null; source: string | null; sample: string[] }> {
  const r = await fetch(`${BASE}/settings/user-agents/refresh`, { method: 'POST' });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `User-Agent refresh failed: ${r.status}`);
  }
  return r.json();
}

// Operator scope enforcement for the command tab. When false, operator-typed commands run
// against any target (audit trail + warning banner stay). The autonomous engine is always
// scope-gated regardless of this flag.
export interface ExecutionSettings {
  enforce_scope: boolean;
}

export async function fetchExecutionSettings(): Promise<ExecutionSettings> {
  const r = await fetch(`${BASE}/settings/execution`);
  if (!r.ok) throw new Error(`Execution settings fetch failed: ${r.status}`);
  return r.json();
}

export async function updateExecutionSettings(payload: Partial<ExecutionSettings>): Promise<ExecutionSettings> {
  const r = await fetch(`${BASE}/settings/execution`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Execution settings update failed: ${r.status}`);
  }
  return r.json();
}

// Recon Engine autonomy dial — the default graded-autonomy level for a recon run + the
// SELECT top-N auto-promotion cap (docs/prd/recon-engine.md, ADR R3/R4).
export type ReconAutonomy = 'approve-each' | 'approve-per-phase' | 'auto-within-scope';

// Run caps (stop/budget limits, ADR R6) — a run that hits one ends with status 'capped'.
export interface ReconCaps {
  time_cap_secs: number;              // run (driving) time; time paused for approval doesn't count
  max_hosts: number;                  // alive hosts carried into the active funnel
  max_requests: number;               // governor-paced requests + one per host in each batched pass
  max_consecutive_failures: number;   // tool errors / target pushbacks in a row
  max_api_calls: number;              // audited external calls in the passive phase
}

export interface ReconSettings extends ReconCaps {
  autonomy: ReconAutonomy;
  select_top_n: number;
}

export async function fetchReconSettings(): Promise<ReconSettings> {
  const r = await fetch(`${BASE}/settings/recon`);
  if (!r.ok) throw new Error(`Recon settings fetch failed: ${r.status}`);
  return r.json();
}

export async function updateReconSettings(payload: Partial<ReconSettings>): Promise<ReconSettings> {
  const r = await fetch(`${BASE}/settings/recon`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Recon settings update failed: ${r.status}`);
  }
  return r.json();
}

// The read-only scope/footprint preview shown before the oath for an ACTIVE run. Fetching it
// starts nothing and sends nothing to the target.
export interface ReconPreview {
  target: string;
  in_scope: boolean;
  seeded_hosts: number | null;        // alive hosts already in the funnel; null = seeded at run time
  over_host_cap: boolean;
  stages: { stage: string; sends_traffic: boolean; note: string }[];
  stealth_profile: string;
  stealth: { global_rpm: number; max_concurrency: number; per_host_gap: number };
  caps: ReconCaps;
  cap_units?: Record<string, string>;
}

export async function fetchReconPreview(engagementId: string, target: string): Promise<ReconPreview> {
  const q = `engagement_id=${encodeURIComponent(engagementId)}&target=${encodeURIComponent(target)}`;
  const r = await fetch(`${BASE}/recon/preview?${q}`);
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Recon preview failed: ${r.status}`);
  }
  return r.json();
}

// Start a Recon Engine run and return its id — the ReconRunner then drives it over /ws/recon.
// `passiveOnly` is the "autonomous passive" mode (passive OSINT + attribution, zero target traffic,
// no active funnel); for it the backend ignores the dial/cap, so the UI omits them. For active runs
// `autonomy`/`selectTopN` default to the engagement's configured recon dial when omitted (sent null).
export interface ReconStartResult { run_id: string; status: string; autonomy: string }
export async function reconRunStart(
  engagementId: string,
  target: string,
  opts?: { autonomy?: ReconAutonomy; selectTopN?: number; passiveOnly?: boolean; phrase?: string },
): Promise<ReconStartResult> {
  const r = await fetch(`${BASE}/recon/run/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      engagement_id: engagementId,
      target,
      autonomy: opts?.autonomy ?? null,
      select_top_n: opts?.selectTopN ?? null,
      passive_only: opts?.passiveOnly ?? false,
      authorization_phrase: opts?.phrase ?? '',   // the typed oath — the server gates on it too
    }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Recon start failed: ${r.status}`);
  }
  return r.json();
}

// Operator identity — the human's name (set at install, editable in Settings), shown as
// the Operator on hand-run commands in the audit log's spreadsheet export.
export interface OperatorSettings {
  name: string;
}

export async function fetchOperatorSettings(): Promise<OperatorSettings> {
  const r = await fetch(`${BASE}/settings/operator`);
  if (!r.ok) throw new Error(`Operator settings fetch failed: ${r.status}`);
  return r.json();
}

export async function updateOperatorSettings(name: string): Promise<OperatorSettings> {
  const r = await fetch(`${BASE}/settings/operator`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Operator settings update failed: ${r.status}`);
  }
  return r.json();
}

// ── Local API auth: is this browser carrying a valid hb_auth cookie? ──────────
// The credential is a same-origin HttpOnly cookie, so nothing here reads/sends a
// token — we only ask the server whether the cookie we already carry is valid.
// A real HTTP response (200 {authenticated} or a non-ok status) is authoritative and
// returns immediately. Only NETWORK failures are retried briefly, so a transient hiccup
// at boot (server still starting / a dropped request) doesn't wrongly show the Unlock
// gate to an already-authenticated operator. Persistent failure falls back to false.
export async function getAuthStatus(): Promise<boolean> {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const r = await fetch(`${BASE}/auth/status`, { credentials: 'same-origin' });
      if (!r.ok) return false;
      const j = await r.json();
      return !!j.authenticated;
    } catch {
      if (attempt < 3) await new Promise(res => setTimeout(res, 400));
    }
  }
  return false;
}

// ── Vault: per-session passphrase unlock for encrypted credentials ────────────
export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  // A single-use recovery code. Present ONLY on a first-run CREATE (from unlockVault) and on
  // every rotation (recoverVault / changePassphrase). Shown to the operator exactly once —
  // treat it as passphrase-equivalent. Absent on a plain unlock or status read.
  recovery_code?: string;
  // Set by recoverVault: the operator got back in with a recovery code and MUST now set a new
  // passphrase before the gate releases.
  needs_new_passphrase?: boolean;
}

export async function getVaultStatus(): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault`);
  if (!r.ok) throw new Error('Could not read vault status');
  return r.json();
}

// First call (uninitialized) creates the passphrase and returns a one-time `recovery_code`;
// later calls validate it (no recovery_code). Surfaces the optional recovery_code either way.
export async function unlockVault(passphrase: string): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/unlock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passphrase }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Unlock failed: ${r.status}`);
  }
  return r.json();
}

// Recover access with the one-time recovery code (forgotten passphrase). On success the vault is
// unlocked with `needs_new_passphrase:true` and a freshly rotated `recovery_code` — the operator
// must set a new passphrase before the gate releases. 429 throttled, 400 no recovery on file,
// 401 invalid code.
export async function recoverVault(recoveryCode: string): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/recover`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ recovery_code: recoveryCode }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Recovery failed: ${r.status}`);
  }
  return r.json();
}

// Set a new passphrase (after a recovery). Returns a freshly rotated one-time `recovery_code`.
export async function changePassphrase(newPassphrase: string): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/change-passphrase`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ new_passphrase: newPassphrase }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Passphrase change failed: ${r.status}`);
  }
  return r.json();
}

// Mint a fresh recovery code while unlocked (returns it in recovery_code, shown once). The escape
// hatch when the one-time code was never saved — an interrupted create or a reload on the reveal.
export async function regenerateRecoveryCode(): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/regenerate-recovery-code`, { method: 'POST' });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Could not regenerate recovery code: ${r.status}`);
  }
  return r.json();
}

// Destroy the vault and everything it protects (irreversible). The operator must type "RESET".
// Returns an uninitialized status so the gate re-renders as first-run CREATE.
export async function resetVault(): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/reset`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirm: 'RESET' }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Reset failed: ${r.status}`);
  }
  return r.json();
}

export async function lockVault(): Promise<VaultStatus> {
  const r = await fetch(`${BASE}/settings/vault/lock`, { method: 'POST' });
  if (!r.ok) throw new Error('Could not lock vault');
  return r.json();
}

// ── Team Server CLIENT (push this Hannibal's findings up to a remote Command Post) ──
export interface CpConfig {
  enabled: boolean; base_url: string; operator_id: string;
  client_cert: string; client_key: string; ca_cert: string; verify_tls: boolean;
  ca_fingerprint?: string;
  auto_sync?: boolean; auto_sync_interval_seconds?: number;
  auto_sync_active?: boolean;   // server-truth: auto_sync AND not the env kill-switch
}
export interface CpSyncResult {
  read: number; pushed: number; replayed: number; commands: number;
  delta: { new: number; updated: number; operators_added: number };
  ok: boolean; message: string;
}
export interface CpSyncStatus {
  engagement_id: string; last_push_at: string | null; read: number; pushed: number;
  replayed: number; delta: Record<string, number>; ok: boolean; message: string;
  // Effective per-engagement sync mode (read-only, from /status). sync_mode_source
  // 'lead' => the lead set it for this engagement (lead wins); 'local' => the
  // operator's own auto_sync default applies. Undefined on an older backend =>
  // today's behaviour (fall back to the connection-wide auto_sync toggle).
  sync_mode?: 'auto' | 'manual';
  sync_mode_source?: 'lead' | 'local';
}
export interface CpTestResult {
  reachable: boolean;
  // /v1/whoami now backs the probe: on success it resolves this operator's id + the
  // engagements their cert is enrolled in; on failure it carries the rejection detail
  // (e.g. untrusted certificate / not reachable). healthz kept for back-compat.
  operator_id?: string;
  enrollments?: string[];
  healthz?: Record<string, unknown>;
  error?: string;
}

export async function tsGetConfig(): Promise<CpConfig> {
  const r = await fetch(`${BASE}/team-server/config`);
  if (!r.ok) throw new Error(`Config fetch failed: ${r.status}`);
  return r.json();
}

// Post-enrol tweaks that don't need a fresh token: pause/resume (enabled) and TLS
// verification. Certs + identity still only change via a new join.
export async function tsUpdateConfig(patch: Partial<CpConfig>): Promise<CpConfig> {
  const r = await fetch(`${BASE}/team-server/config`, {
    method: 'PATCH', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Update failed: ${r.status}`);
  }
  return r.json();
}

// Rotate the pinned team CA after enrolment (lead rotated it) — PEM text, no new token.
export async function tsRotateCa(caPem: string): Promise<CpConfig> {
  const r = await fetch(`${BASE}/team-server/config/ca`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ca_cert: caPem }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `CA update failed: ${r.status}`);
  }
  return r.json();
}

export async function tsTestConnection(): Promise<CpTestResult> {
  const r = await fetch(`${BASE}/team-server/test`, { method: 'POST' });
  if (!r.ok) throw new Error(`Test failed: ${r.status}`);
  return r.json();
}

export interface CpJoinRequest {
  base_url: string;
  operator_id: string;
  token: string;
  ca_cert?: string;
  verify_tls?: boolean;
}

// Redeem a one-time join token: the backend builds a CN-only CSR locally, enrolls
// at the Command Post, saves the returned key/cert/CA, and returns the now-
// configured connection (which the caller uses to fill the connection form).
export async function tsJoinCommandPost(req: CpJoinRequest): Promise<CpConfig> {
  const r = await fetch(`${BASE}/team-server/join`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Join failed: ${r.status}`);
  }
  return r.json();
}

export async function tsPushSync(engagementId: string): Promise<CpSyncResult> {
  const r = await fetch(`${BASE}/team-server/push`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Push failed: ${r.status}`);
  }
  return r.json();
}

export async function tsGetSyncStatus(engagementId: string): Promise<CpSyncStatus | null> {
  const r = await fetch(`${BASE}/team-server/status?engagement_id=${encodeURIComponent(engagementId)}`);
  if (!r.ok) throw new Error(`Status fetch failed: ${r.status}`);
  const d = await r.json();
  // sync_mode/sync_mode_source are TOP-LEVEL siblings of `sync` (which is the per-engagement
  // push-status object, or null when this engagement has never synced). Merge them onto the
  // returned object so the lead-wins UI (mode badge + manual-button gating) actually sees them —
  // including in the never-synced case, where the backend still reports the effective mode.
  if (d.sync) return { ...d.sync, sync_mode: d.sync_mode, sync_mode_source: d.sync_mode_source };
  if (d.sync_mode) return {
    engagement_id: d.engagement_id, last_push_at: null, read: 0, pushed: 0, replayed: 0,
    delta: {}, ok: false, message: '', sync_mode: d.sync_mode, sync_mode_source: d.sync_mode_source,
  };
  return null;
}

export interface CpAssignment {
  id: number; engagement_id: string; operator_id: string;
  target_type: string; target_value: string; note: string; status: string; assigned_by: string;
}

// This operator's assignments, pulled from the Command Post over mTLS (the CP
// scopes to the client cert, so we only ever see our own).
export async function tsGetAssignments(engagementId?: string): Promise<CpAssignment[]> {
  const q = engagementId ? `?engagement_id=${encodeURIComponent(engagementId)}` : '';
  const r = await fetch(`${BASE}/team-server/assignments${q}`);
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Assignments fetch failed: ${r.status}`);
  }
  return (await r.json()).assignments || [];
}

export async function tsSetAssignmentStatus(id: number, status: string): Promise<CpAssignment> {
  const r = await fetch(`${BASE}/team-server/assignments/${id}`, {
    method: 'PATCH', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Update failed: ${r.status}`);
  }
  return r.json();
}

export interface CpDeconflictTarget {
  engagement_id: string; value: string; types: string[];
  operators: { operator: string; status: string }[]; collision: boolean;
}

// The team deconfliction map for an engagement: who is on what across ALL operators,
// collisions flagged, pulled from the Command Post over mTLS (read-only). Lets this
// operator see who else is on a target and avoid double-working it.
export async function tsGetDeconfliction(engagementId: string): Promise<CpDeconflictTarget[]> {
  const q = `?engagement_id=${encodeURIComponent(engagementId)}`;
  const r = await fetch(`${BASE}/team-server/deconfliction${q}`);
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Deconfliction fetch failed: ${r.status}`);
  }
  return (await r.json()).targets || [];
}

// ── Team Findings (bidirectional sync: pull teammates' findings DOWN) ─────────
// A read-only local mirror of the Command Post's merged cross-operator findings for a
// shared engagement, so this operator can SEE what teammates found (with reported_by
// attribution). Refreshed by tsPullTeamFindings; the rows never enter this operator's own
// findings/reports.
export interface CpTeamFinding {
  engagement_id: string; fingerprint: string; source: string; severity: string;
  title: string; asset: string; reported_by: string[]; first_seen: string; last_seen: string;
  promoted: boolean; withdrawn: boolean; withdrawn_by: string[]; lead_withdrawn: boolean;
  withdrawn_reason: string; data: Record<string, unknown>; pulled_at: string;
}

export interface CpPullResult {
  pulled: number; stored: number; withdrawn: number; skipped_oversize: number;
  ok: boolean; message: string;
}

export interface CpPullStatus {
  engagement_id: string; last_pull_at: string; count: number; ok: boolean; message: string;
}

// Pull the team's merged findings from the Command Post over mTLS and refresh the local
// mirror. The driver never raises — a config/transport problem returns ok=false + message.
export async function tsPullTeamFindings(engagementId: string): Promise<CpPullResult> {
  const r = await fetch(`${BASE}/team-server/pull-findings`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ engagement_id: engagementId }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Pull failed: ${r.status}`);
  }
  return r.json();
}

// The locally-mirrored teammate findings (read-only). Withdrawn rows are hidden unless
// includeWithdrawn is set.
export async function tsGetTeamFindings(
  engagementId: string, includeWithdrawn = false,
): Promise<CpTeamFinding[]> {
  const q = `?engagement_id=${encodeURIComponent(engagementId)}`
    + (includeWithdrawn ? '&include_withdrawn=true' : '');
  const r = await fetch(`${BASE}/team-server/team-findings${q}`);
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.detail ?? `Team findings fetch failed: ${r.status}`);
  }
  return (await r.json()).findings || [];
}

export async function tsGetPullStatus(engagementId: string): Promise<CpPullStatus | null> {
  const r = await fetch(`${BASE}/team-server/pull-status?engagement_id=${encodeURIComponent(engagementId)}`);
  if (!r.ok) throw new Error(`Pull status fetch failed: ${r.status}`);
  return (await r.json()).pull ?? null;
}
