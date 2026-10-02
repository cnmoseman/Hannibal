// Client for the cooked command console, bound to Hannibal's (HC) existing Python backend.
//
// This is the ONE server-touching module of the ported console: everything else (model,
// completion, components) is pure client. It maps HC's engagement/scope/audit shapes onto
// the console's ProjectInfo/AuditEntry, and posts runs to the marker-framed /console-run
// route (src/api/routes/commands.py) so an interruption is never mistaken for success.

import type { AuditEntry, PathItem, ProjectInfo } from "../shared/api";
import type { RunMeta } from "../shared/api";
import type { ScopeMode } from "../shared/policy";
import { type Marker, MarkerStreamParser } from "../shared/markers";

const BASE = "/api";

// --- HC wire shapes (the subset this seam reads) ---
interface HcScope {
  cidrs?: string[];
  ips?: string[];
  domains?: string[];
}
interface HcEngagement {
  id: string;
  name: string;
  scope: HcScope;
}
interface HcAuditEntry {
  id: number;
  engagement_id: string;
  event_type: string;
  agent_name: string | null;
  command: string | null;
  target: string | null;
  exit_code: number | null;
  timestamp: string;
}

function toProject(e: HcEngagement, scopeMode: ScopeMode): ProjectInfo {
  const s = e.scope ?? {};
  return {
    id: e.id,
    name: e.name,
    // The allow-list the completion + pre-flight layers read: every in-scope resource.
    allowedResources: [...(s.domains ?? []), ...(s.ips ?? []), ...(s.cidrs ?? [])],
    // Mirrors HC's real execution.enforce_scope (see fetchScopeMode) so the pre-flight
    // label matches what the server will actually do with an out-of-scope target.
    scopeMode,
    // Tiered high-impact confirmation is deferred (Phase 1 uses HC's sudo/elevation flow only).
    highImpact: [],
  };
}

// HC's scope gate can enforce (out-of-scope → denied) or not (out-of-scope runs with a
// banner + audit — execution.enforce_scope=false). The pre-flight indicator mirrors the
// REAL setting so its "deny"/"flag" label matches what the server does: "flag" asks the
// operator to confirm an out-of-scope target instead of hard-denying it. Falls back to the
// enforcing default when the setting can't be read, so the pre-flight never under-warns.
//
// This is read when the project list loads and then baked into each ProjectInfo; toggling
// enforce_scope in Settings mid-session isn't reflected until the console reloads the project.
// Acceptable because the label is advisory only — the server is the authoritative gate, and
// both stale directions fail safe (the pre-flight over-warns, it never under-enforces).
// Cached for the session: since the label is already a load-time snapshot (above), projects()
// populates this and addResource reuses it instead of issuing a second settings round-trip on
// every allow-list add. Falls back to the cache (then the enforcing default) on a read failure.
let cachedScopeMode: ScopeMode | null = null;
async function fetchScopeMode(): Promise<ScopeMode> {
  try {
    const r = await fetch(`${BASE}/settings/execution`);
    if (r.ok) {
      const d = (await r.json()) as { enforce_scope?: boolean };
      cachedScopeMode = d.enforce_scope === false ? "flag" : "deny";
      return cachedScopeMode;
    }
  } catch {
    /* fall through to the cached value, then the enforcing default */
  }
  return cachedScopeMode ?? "deny";
}

function toAudit(a: HcAuditEntry): AuditEntry {
  const blocked = a.event_type === "blocked";
  const scopeAdd = a.event_type === "scope_add";
  return {
    seq: a.id,
    ts: a.timestamp,
    user: a.agent_name ?? "operator",
    projectId: a.engagement_id,
    command: a.command ?? "",
    decision: blocked ? "deny" : scopeAdd ? "allow-list-add" : "allow",
    resources: a.target ? [a.target] : [],
    elevated: false,
    exitCode: a.exit_code,
    outcome: blocked ? "denied" : a.exit_code === null ? "n/a" : "exited",
    // HC's local audit log carries no client-facing hash; the tamper-evident chain is signed
    // off-box on the Command Post. Left blank here and surfaced as such in the audit panel.
    prevHash: "",
    hash: "",
  };
}

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error((body as { detail?: string; error?: string }).detail ?? (body as { error?: string }).error ?? `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  projects: async (): Promise<ProjectInfo[]> => {
    const [engagements, scopeMode] = await Promise.all([
      fetch(`${BASE}/engagements/`).then((r) => json<HcEngagement[]>(r)),
      fetchScopeMode(),
    ]);
    return engagements.map((e) => toProject(e, scopeMode));
  },

  // Append an out-of-scope host to the engagement's allow-list (the "add to allow-list"
  // action). Posts to HC's audited scope-edit route and returns the updated project, with
  // the pre-flight scopeMode re-read so the refreshed project carries the real setting.
  addResource: async (projectId: string, resource: string): Promise<ProjectInfo> => {
    const updated = await fetch(`${BASE}/engagements/${encodeURIComponent(projectId)}/resources`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ resource }),
    }).then((r) => json<HcEngagement>(r));
    // Reuse the scopeMode captured when the project list loaded; only fetch if never populated.
    const scopeMode = cachedScopeMode ?? (await fetchScopeMode());
    return toProject(updated, scopeMode);
  },

  // Read-only path completion (provider #4): HC lists the directory named by the prefix. Not
  // workspace-confined (see completePaths) — best-effort, empty on failure so command/flag/
  // resource completion still works.
  paths: (_projectId: string, prefix: string): Promise<PathItem[]> =>
    fetch(`${BASE}/commands/paths?prefix=${encodeURIComponent(prefix)}`)
      .then((r) => json<{ items?: PathItem[] }>(r))
      .then((d) => d.items ?? [])
      .catch(() => []),

  audit: (projectId: string, limit = 200) =>
    fetch(`${BASE}/audit/${encodeURIComponent(projectId)}?limit=${limit}&event_types=executed,blocked,scope_add`)
      .then((r) => json<HcAuditEntry[]>(r))
      .then((rows) => rows.map(toAudit)),

  // HC's tool registry — used to teach the catalog which real commands exist (so nmap et al.
  // are recognized instead of flagged "unknown command"). Best-effort; empty on failure.
  tools: () =>
    fetch(`${BASE}/commands/tools`)
      .then((r) => json<{ tools?: Array<{ name?: string; purpose?: string; binary?: string }> }>(r))
      .then((d) => d.tools ?? []),
};

/** How a single streamed request ended. Only `exit` is a real completion. */
export type RunEnd =
  | { kind: "exit"; code: number | null }
  | { kind: "confirm"; tier: number; token: string; prompt: string }
  | { kind: "elevation" }
  | { kind: "blocked"; reason: string }
  | { kind: "aborted" }
  | { kind: "interrupted"; error: string };

function endFromMarker(m: Marker): RunEnd {
  switch (m.type) {
    case "EXIT":
      return { kind: "exit", code: m.code };
    case "CONFIRM_REQUIRED":
      return { kind: "confirm", tier: m.tier, token: m.token, prompt: m.prompt };
    case "ELEVATION_REQUIRED":
      return { kind: "elevation" };
    case "BLOCKED_BY_POLICY":
      return { kind: "blocked", reason: m.reason };
  }
}

/** POST the command line to HC's marker-framed console run and stream text until it ends. */
export async function streamRun(
  body: { projectId: string; command: string; meta?: RunMeta },
  signal: AbortSignal,
  onText: (text: string) => void,
): Promise<RunEnd> {
  let end: RunEnd | null = null;
  try {
    const res = await fetch(`${BASE}/commands/console-run`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
    if (!res.ok || !res.body) {
      const err = await res.json().catch(() => ({}));
      return { kind: "interrupted", error: (err as { detail?: string }).detail ?? `HTTP ${res.status}` };
    }
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    const parser = new MarkerStreamParser();
    const handle = (events: ReturnType<MarkerStreamParser["push"]>) => {
      for (const ev of events) {
        if (ev.kind === "text") onText(ev.text);
        else if (!end) end = endFromMarker(ev.marker);
      }
    };
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      handle(parser.push(value));
    }
    handle(parser.flush());
  } catch (err) {
    if (signal.aborted) return { kind: "aborted" };
    return { kind: "interrupted", error: (err as Error).message };
  }
  if (signal.aborted) return { kind: "aborted" };
  // A stream that ends without a marker was cut off — never treat it as success.
  return end ?? { kind: "interrupted", error: "the stream ended unexpectedly" };
}
