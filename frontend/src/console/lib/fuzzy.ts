// Small fuzzy matcher for history search (§6.2) and the command palette (§6.5).
// Higher is better; null means no match. Contiguous and word-start hits score up.

export interface FuzzyMatch {
  score: number;
  positions: number[];
}

export function fuzzyMatch(query: string, text: string): FuzzyMatch | null {
  const q = query.toLowerCase().replace(/\s+/g, " ").trim();
  if (!q) return { score: 0, positions: [] };
  const t = text.toLowerCase();

  const sub = t.indexOf(q);
  if (sub >= 0) {
    const positions = Array.from({ length: q.length }, (_, i) => sub + i);
    return { score: 1000 - sub + (sub === 0 ? 500 : 0) - t.length * 0.1, positions };
  }

  const positions: number[] = [];
  let score = 0;
  let ti = 0;
  let prev = -2;
  for (const ch of q) {
    if (ch === " ") continue;
    const found = t.indexOf(ch, ti);
    if (found < 0) return null;
    const wordStart = found === 0 || /[\s\-_./:]/.test(t[found - 1]);
    score += found === prev + 1 ? 8 : 1;
    if (wordStart) score += 5;
    positions.push(found);
    prev = found;
    ti = found + 1;
  }
  return { score: score - t.length * 0.05, positions };
}

export function fuzzyFilter<T>(items: T[], query: string, text: (item: T) => string, limit = 50): Array<{ item: T; match: FuzzyMatch }> {
  const out: Array<{ item: T; match: FuzzyMatch; order: number }> = [];
  items.forEach((item, order) => {
    const match = fuzzyMatch(query, text(item));
    if (match) out.push({ item, match, order });
  });
  out.sort((a, b) => b.match.score - a.match.score || a.order - b.order);
  return out.slice(0, limit);
}
