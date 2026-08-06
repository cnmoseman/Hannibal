// Cross-tab bus: push composed text from another tab (e.g. the Parser's top
// targets) into the Chat input box for the operator to review before sending.
// Deliberately fills the input rather than auto-sending — an offensive tool
// should let the operator eyeball the briefing first. Mirrors pivot.ts.

export interface ChatPrefillEvent {
  text: string;
  autoSend?: boolean; // default false — fill the box, don't send
}

const listeners = new Set<(e: ChatPrefillEvent) => void>();

export function prefillChat(text: string, opts?: { autoSend?: boolean }): void {
  const t = text.trim();
  if (!t) return;
  const e: ChatPrefillEvent = { text: t, autoSend: opts?.autoSend ?? false };
  for (const l of listeners) l(e);
}

export function onChatPrefill(l: (e: ChatPrefillEvent) => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
