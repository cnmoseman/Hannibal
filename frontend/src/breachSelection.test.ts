import { describe, it, expect } from 'vitest';
import { mergeBreachEmailSelection, type BreachEmailSeed } from './breachSelection';

const seed = (engId: string | null, seen: string[]): BreachEmailSeed => ({ engId, seen: new Set(seen) });

describe('mergeBreachEmailSelection', () => {
  it('seeds the selection with every discovered email on first run', () => {
    const r = mergeBreachEmailSelection(new Set(), seed(null, []), 'e1', ['a@x.com', 'b@x.com']);
    expect(r.changed).toBe(true);
    expect([...r.sel].sort()).toEqual(['a@x.com', 'b@x.com']);
    expect([...r.seed.seen].sort()).toEqual(['a@x.com', 'b@x.com']);
    expect(r.seed.engId).toBe('e1');
  });

  it('unions a newly-arrived email without touching existing picks', () => {
    // Operator has already un-ticked b@x.com (present in `seen`, absent from `sel`).
    const s = seed('e1', ['a@x.com', 'b@x.com']);
    const r = mergeBreachEmailSelection(new Set(['a@x.com']), s, 'e1', ['a@x.com', 'b@x.com', 'c@x.com']);
    expect(r.changed).toBe(true);
    // c is added; b stays un-ticked because it was already seen.
    expect([...r.sel].sort()).toEqual(['a@x.com', 'c@x.com']);
  });

  it('does not re-add an email the operator un-ticked when results re-arrive unchanged', () => {
    const s = seed('e1', ['a@x.com', 'b@x.com']);
    const r = mergeBreachEmailSelection(new Set(['a@x.com']), s, 'e1', ['a@x.com', 'b@x.com']);
    expect(r.changed).toBe(false);
    expect([...r.sel]).toEqual(['a@x.com']);
  });

  it('re-seeds from scratch when the engagement changes', () => {
    const s = seed('e1', ['a@x.com', 'b@x.com']);
    const r = mergeBreachEmailSelection(new Set(['a@x.com']), s, 'e2', ['z@y.com']);
    expect(r.changed).toBe(true);
    expect([...r.sel]).toEqual(['z@y.com']);
    expect(r.seed.engId).toBe('e2');
    expect([...r.seed.seen]).toEqual(['z@y.com']);
  });

  it('is a no-op (stable reference) when nothing new arrived', () => {
    const sel = new Set(['a@x.com']);
    const s = seed('e1', ['a@x.com']);
    const r = mergeBreachEmailSelection(sel, s, 'e1', ['a@x.com']);
    expect(r.changed).toBe(false);
    expect(r.sel).toBe(sel);
    expect(r.seed).toBe(s);
  });
});
