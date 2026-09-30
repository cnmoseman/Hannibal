// Recognized entities in output (§6.4): URLs, IPs, hostnames, file paths and
// numeric identifiers. Detection is read-only; actions are wired up in the UI.

export type EntityKind = "url" | "ip" | "host" | "path" | "id";

export interface Entity {
  kind: EntityKind;
  value: string;
  start: number;
  end: number;
}

export const ENTITY_NAMES: Record<EntityKind, string> = {
  url: "URL",
  ip: "IP address",
  host: "Hostname",
  path: "File path",
  id: "Numeric ID",
};

export const ENTITY_LABELS: Record<EntityKind, string> = {
  url: "URLs",
  ip: "IP addresses",
  host: "Hostnames",
  path: "File paths",
  id: "Numeric IDs",
};

// File extensions that look like TLDs ("index.js") — not hostnames.
const NOT_TLD = new Set(
  "js ts tsx jsx mjs cjs json md txt log csv tsv html htm css scss xml yml yaml toml ini cfg conf lock exe dll bat cmd ps1 sh py rb go rs java kt c h cpp hpp cs png jpg jpeg gif svg ico pdf zip gz tar tgz bin iso dmg msi so dylib map wasm sql db bak tmp old pem crt key pub".split(" "),
);

const PATTERNS: Array<[EntityKind, RegExp]> = [
  ["url", /\bhttps?:\/\/[^\s"'<>`]+/gi],
  ["ip", /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.]*\w)/g],
  ["path", /(?<![\w/])(?:[a-z]:\\[^\s"'<>|?*:]+|\.{0,2}\/?(?:[\w.-]+\/)+[\w.-]+)/gi],
  ["host", /(?<![\w.@/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.\w)/gi],
  ["id", /(?<![\w.#:/-])#?\d{4,}(?![\w.:/-]*\w)/g],
];

function trimUrl(v: string): string {
  // Strip trailing punctuation that is almost always prose, and unbalanced parens.
  let s = v.replace(/[.,;:!?'"]+$/, "");
  while (s.endsWith(")") && (s.match(/\(/g)?.length ?? 0) < (s.match(/\)/g)?.length ?? 0)) s = s.slice(0, -1);
  return s;
}

export function findEntities(line: string): Entity[] {
  const found: Entity[] = [];
  const taken: Array<[number, number]> = [];
  const overlaps = (s: number, e: number) => taken.some(([a, b]) => s < b && e > a);

  for (const [kind, re] of PATTERNS) {
    re.lastIndex = 0;
    for (const m of line.matchAll(re)) {
      let value = m[0];
      const start = m.index!;
      if (kind === "url") value = trimUrl(value);
      if (kind === "path") {
        value = value.replace(/[.,;:]+$/, "");
        // Require something path-like: a drive, a leading slash/dot, or 2+ separators.
        if (!/^[a-z]:\\/i.test(value) && !/^\.{0,2}\//.test(value) && (value.match(/\//g)?.length ?? 0) < 2) continue;
      }
      if (kind === "host") {
        const tld = value.slice(value.lastIndexOf(".") + 1).toLowerCase();
        if (NOT_TLD.has(tld)) continue;
      }
      if (kind === "id") value = value.replace(/^#/, "");
      const s = kind === "id" && m[0].startsWith("#") ? start + 1 : start;
      const e = s + value.length;
      if (!value || overlaps(start, e)) continue;
      taken.push([start, e]);
      found.push({ kind, value, start: s, end: e });
    }
  }
  return found.sort((a, b) => a.start - b.start);
}

/** Every distinct entity of `kind` in `text`, in order of first appearance. */
export function extractAll(text: string, kind: EntityKind): string[] {
  const seen = new Set<string>();
  for (const line of text.split("\n")) {
    for (const e of findEntities(line)) if (e.kind === kind) seen.add(e.value);
  }
  return [...seen];
}

export function countEntities(text: string): Record<EntityKind, number> {
  const counts: Record<EntityKind, number> = { url: 0, ip: 0, host: 0, path: 0, id: 0 };
  for (const k of Object.keys(counts) as EntityKind[]) counts[k] = extractAll(text, k).length;
  return counts;
}

/** The host an entity refers to, for "add to allow-list". */
export function entityHost(e: Entity): string | null {
  if (e.kind === "ip" || e.kind === "host") return e.value.toLowerCase();
  if (e.kind === "url") {
    try {
      return new URL(e.value).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  return null;
}
