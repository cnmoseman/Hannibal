// Modal steps in the governed path: confirmation (tiered), elevation secret,
// and allow-list additions. Built on <dialog> for focus handling and Escape.

import { useEffect, useRef, useState } from "react";

export type DialogRequest =
  | { id: number; kind: "confirm"; tier: number; prompt: string; command: string; resolve: (ok: boolean) => void }
  | { id: number; kind: "elevation"; command: string; resolve: (secret: string | null) => void }
  | { id: number; kind: "allow-list"; host: string; projectName: string; resolve: (ok: boolean) => void };

const TIER_LABEL: Record<number, string> = { 1: "Modifies state", 2: "High impact", 3: "Elevated privilege" };

export function DialogHost({ request }: { request: DialogRequest | null }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [secret, setSecret] = useState("");
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    setSecret("");
    setTyped("");
    if (request && !d.open) d.showModal();
    if (!request && d.open) d.close();
  }, [request]);

  const cancel = () => {
    if (!request) return;
    if (request.kind === "elevation") request.resolve(null);
    else request.resolve(false);
  };

  // Tier 3 asks the user to type the command's first word, so it is never a reflex click.
  const firstWord = request && request.kind === "confirm" ? request.command.split(/\s+/)[request.command.startsWith("sudo ") ? 1 : 0] : "";
  const needsTyping = request?.kind === "confirm" && request.tier >= 3;
  const confirmDisabled = needsTyping && typed.trim() !== firstWord;

  return (
    <dialog
      ref={ref}
      className={`dialog ${request?.kind === "confirm" ? `tier-${request.tier}` : ""}`}
      onCancel={(e) => {
        e.preventDefault();
        cancel();
      }}
    >
      {request?.kind === "confirm" && (
        <form
          method="dialog"
          onSubmit={(e) => {
            e.preventDefault();
            if (!confirmDisabled) request.resolve(true);
          }}
        >
          <h2>
            <span className="tier-pill">Tier {request.tier}</span> {TIER_LABEL[request.tier] ?? "Confirmation required"}
          </h2>
          <p className="muted">The policy gate needs your explicit confirmation before this command runs.</p>
          <pre className="dialog-cmd">{request.command}</pre>
          <ul className="reasons">
            {request.prompt.split("; ").map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          {needsTyping && (
            <label className="field">
              <span>
                Type <code>{firstWord}</code> to confirm
              </span>
              <input autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </label>
          )}
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={cancel} autoFocus={!needsTyping}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={confirmDisabled}>
              Confirm &amp; run
            </button>
          </div>
        </form>
      )}

      {request?.kind === "elevation" && (
        <form
          method="dialog"
          onSubmit={(e) => {
            e.preventDefault();
            if (secret) request.resolve(secret);
          }}
        >
          <h2>Elevation required</h2>
          <p className="muted">This command needs elevated privilege. The secret is sent once with this run, never stored, and never written to the audit log.</p>
          <pre className="dialog-cmd">{request.command}</pre>
          <label className="field">
            Password / elevation secret
            <input type="password" autoFocus value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" />
          </label>
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={cancel}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!secret}>
              Continue
            </button>
          </div>
        </form>
      )}

      {request?.kind === "allow-list" && (
        <form
          method="dialog"
          onSubmit={(e) => {
            e.preventDefault();
            request.resolve(true);
          }}
        >
          <h2>Add to allow-list?</h2>
          <p>
            Allow commands in <strong>{request.projectName}</strong> to target <code>{request.host}</code>. The change is recorded in the audit log.
          </p>
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={cancel} autoFocus>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Add resource
            </button>
          </div>
        </form>
      )}
    </dialog>
  );
}
