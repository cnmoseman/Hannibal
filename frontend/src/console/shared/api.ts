// Wire types shared by the client and server.

import type { ScopeMode } from "./policy";

export interface ProjectInfo {
  id: string;
  name: string;
  allowedResources: string[];
  scopeMode: ScopeMode;
  highImpact: string[];
}

export interface RunMeta {
  /** One-time token issued with CONFIRM_REQUIRED, proving the user confirmed. */
  approvalToken?: string;
  /** One-time elevation secret; never logged, never stored client-side. */
  elevationSecret?: string;
  /** Client-side origin of the submission (for the audit trail only). */
  source?: "input" | "rerun" | "palette";
}

export interface RunRequest {
  projectId: string;
  command: string;
  meta?: RunMeta;
}

export type AuditDecision = "allow" | "confirm" | "deny" | "allow-list-add";

export interface AuditEntry {
  seq: number;
  ts: string;
  user: string;
  projectId: string;
  command: string; // redacted
  /** Set when the command was one step of a chained line. */
  chain?: { line: string; index: number; count: number };
  decision: AuditDecision;
  tier?: number;
  reason?: string;
  resources: string[];
  elevated: boolean;
  exitCode: number | null;
  outcome: "exited" | "denied" | "stopped" | "halted-by-policy" | "spawn-error" | "n/a";
  durationMs?: number;
  prevHash: string;
  hash: string;
}

export interface PathItem {
  name: string;
  dir: boolean;
}
