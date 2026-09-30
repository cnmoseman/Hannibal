// Client for the cooked command console, bound to Hannibal's (HC) existing Python backend.
//
// This is the ONE server-touching module of the ported console: everything else (model,
// completion, components) is pure client. It maps HC's engagement/scope/audit shapes onto
// the console's ProjectInfo/AuditEntry, and posts runs to the marker-framed /console-run
// route (src/api/routes/commands.py) so an interruption is never mistaken for success.

import type { AuditEntry, PathItem, ProjectInfo } from "../shared/api";
import type { RunMeta } from "../shared/api";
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

function toProject(e: HcEngagement): ProjectInfo {
  const s = e.scope ?? {};
  return {
    id: e.id,
    name: e.name,
    // The allow-list the completion + pre-flight layers read: every in-scope resource.
    allowedResources: [...(s.domains ?? []), ...(s.ips ?? []), ...(s.cidrs ?? [])],
    // HC's scope gate denies out-of-scope targets by default (Settings can disable it, but
    // the pre-flight indicator mirrors the enforcing default).
    scopeMode: "deny",
    // Tiered high-impact confirmation is deferred (Phase 1 uses HC's sudo/elevation flow only).
    highImpact: [],
  };
}

function toAudit(a: HcAuditEntry): AuditEntry {
  const blocked = a.event_type === "blocked";
  return {
    seq: a.id,
    ts: a.timestamp,
    user: a.agent_name ?? "operator",
    projectId: a.engagement_id,
    command: a.command ?? "",
    decision: blocked ? "deny" : "allow",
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
  projects: () => fetch(`${BASE}/engagements/`).then((r) => json<HcEngagement[]>(r)).then((es) => es.map(toProject)),

  // Adding a resource to an engagement's scope isn't wired to a backend route yet; scope is
  // managed in HC's engagement settings. Surfaced as a clear error until the port adds it.
  addResource: (_projectId: string, _resource: string): Promise<ProjectInfo> =>
    Promise.reject(new Error("Editing engagement scope from the console isn't wired yet — use engagement settings.")),

  // Read-only path completion (provider #4) is a later increment; return nothing for now so
  // command/flag/resource completion still works.
  paths: (_projectId: string, _prefix: string): Promise<PathItem[]> => Promise.resolve([]),

  audit: (projectId: string, limit = 200) =>
    fetch(`${BASE}/audit/${encodeURIComponent(projectId)}?limit=${limit}&event_types=executed,blocked`)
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
