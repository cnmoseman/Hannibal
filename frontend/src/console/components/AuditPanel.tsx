// Read-only view of the project's audit trail and hash-chain status.

import { useEffect, useState } from "react";
import type { AuditEntry } from "../shared/api";
import { api } from "../lib/api";
import { Icon } from "./icons";

// AuditPanel is retained for the standalone build; HC embeds its own audit log, so the
// embedded console no longer mounts this. Exported for the standalone shell + tests.
export function AuditPanel({ projectId, version, onClose }: { projectId: string; version: number; onClose: () => void }) {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [chain, setChain] = useState<{ ok: boolean; count: number; brokenAt?: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let live = true;
    api.audit(projectId)
      .then((e) => {
        if (!live) return;
        setEntries(e);
        setChain({ ok: true, count: e.length });
        setError(null);
      })
      .catch((err) => live && setError((err as Error).message));
    return () => {
      live = false;
    };
  }, [projectId, version, tick]);

  return (
    <aside className="audit" aria-label="Audit log">
      <header className="audit-head">
        <h2>{Icon.shield()} Audit log</h2>
        <button type="button" className="btn btn-sm" onClick={() => setTick((t) => t + 1)}>
          Refresh
        </button>
        <button type="button" className="icon-btn" aria-label="Close audit log" onClick={onClose}>
          {Icon.close()}
        </button>
      </header>
      {chain && (
        <p className={`chain ${chain.ok ? "chain-ok" : "chain-bad"}`}>
          {chain.ok ? `${chain.count} entries · tamper-evident chain signed off-box on the Command Post` : `Hash chain BROKEN at entry #${chain.brokenAt}`}
        </p>
      )}
      {error && <p className="chain chain-bad">{error}</p>}
      <ol className="audit-list">
        {entries?.length === 0 && <li className="muted">No entries for this project yet.</li>}
        {entries?.map((e) => (
          <li key={e.seq} className={`audit-row decision-${e.decision}`}>
            <div className="audit-top">
              <span className="audit-seq">#{e.seq}</span>
              <span className={`badge audit-decision`}>{e.decision}{e.tier ? ` · t${e.tier}` : ""}</span>
              <span className="audit-outcome">{e.outcome}{e.exitCode !== null ? ` (${e.exitCode})` : ""}</span>
              <time dateTime={e.ts} title={e.ts}>{new Date(e.ts).toLocaleTimeString()}</time>
            </div>
            <code className="audit-cmd">{e.command}</code>
            {e.chain && <div className="audit-chain" title={e.chain.line}>step {e.chain.index}/{e.chain.count} of <code>{e.chain.line}</code></div>}
            {e.reason && <div className="audit-reason">{e.reason}</div>}
            <div className="audit-meta">
              {e.user}
              {e.resources.length > 0 && ` · ${e.resources.join(", ")}`}
              {e.durationMs !== undefined && ` · ${(e.durationMs / 1000).toFixed(1)}s`}
              {e.hash && <span className="audit-hash" title={`hash ${e.hash}\nprev ${e.prevHash}`}> · {e.hash.slice(0, 10)}</span>}
            </div>
          </li>
        ))}
      </ol>
    </aside>
  );
}

export function Toasts({ toasts }: { toasts: Array<{ id: number; text: string }> }) {
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className="toast">
          {t.text}
        </div>
      ))}
    </div>
  );
}
