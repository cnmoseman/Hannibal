// Breach-email selection merge logic.
//
// A passive scan discovers emails incrementally: `foundEmails` grows as results
// stream in. The operator ticks/un-ticks which of those to run a breach check on.
// Re-seeding the selection from `foundEmails` on every update would clobber those
// picks mid-scan, so instead we seed ONCE per engagement and thereafter UNION only
// the newly-arrived emails into the existing selection — un-ticked emails stay
// un-ticked, and freshly discovered ones default to selected.

export interface BreachEmailSeed {
  // Whose emails the `seen` set describes; a change means re-seed from scratch.
  engId: string | null;
  // Emails already folded into the selection, so we add each only once.
  seen: Set<string>;
}

export interface BreachSelectionMerge {
  sel: Set<string>;
  seed: BreachEmailSeed;
  // True when the selection Set identity changed and state should be updated.
  changed: boolean;
}

// Given the current selection, the prior seed bookkeeping, the live engagement id
// and the discovered emails, return the next selection + seed. On an engagement
// change (or first run) the selection is seeded with every discovered email; on the
// same engagement only emails not seen before are unioned in, preserving picks.
export function mergeBreachEmailSelection(
  sel: Set<string>,
  seed: BreachEmailSeed,
  engId: string | null,
  foundEmails: readonly string[],
): BreachSelectionMerge {
  if (seed.engId !== engId) {
    return {
      sel: new Set(foundEmails),
      seed: { engId, seen: new Set(foundEmails) },
      changed: true,
    };
  }
  const fresh = foundEmails.filter(e => !seed.seen.has(e));
  if (!fresh.length) return { sel, seed, changed: false };
  const nextSel = new Set(sel);
  const nextSeen = new Set(seed.seen);
  for (const e of fresh) { nextSel.add(e); nextSeen.add(e); }
  return { sel: nextSel, seed: { engId, seen: nextSeen }, changed: true };
}
