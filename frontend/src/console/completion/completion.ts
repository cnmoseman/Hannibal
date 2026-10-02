// Client-side completion (§5.2). Providers are pure and read-only: they only
// suggest text to put in the input. Nothing here executes or mutates anything.

import { type Catalog, type CommandSpec, type FlagSpec, type SubcommandSpec, findCommand } from "../shared/catalog";
import { type Token, splitChain, tokenize } from "../shared/tokenize";

export interface CompletionItem {
  value: string;
  label?: string;
  detail?: string;
  kind: "command" | "flag" | "resource" | "path";
}

export interface CompletionContext {
  catalog: Catalog;
  resources: string[]; // the project's allow-list
}

export type Position = "command" | "subcommand" | "flag" | "argument" | "flag-value";

export interface CompletionTarget {
  segmentStart: number; // where the chained step under the cursor begins
  start: number; // range of input the completion replaces
  end: number;
  prefix: string; // text between start and the cursor
  position: Position;
  command?: CommandSpec;
  subcommand?: SubcommandSpec;
  flag?: FlagSpec; // for flag-value positions
}

export interface CompletionProvider {
  complete(input: string, cursor: number, ctx: CompletionContext): CompletionItem[];
}

function isFlag(value: string, cmd?: CommandSpec) {
  return (value.length > 0 && value.startsWith("-")) || (!!cmd?.slashFlags && value.startsWith("/"));
}

function allFlags(cmd?: CommandSpec, sub?: SubcommandSpec): FlagSpec[] {
  return [...(cmd?.flags ?? []), ...(sub?.flags ?? [])];
}

/** Target for the chained step (`a && b; c`) containing the cursor, in full-line offsets. */
export function completionTarget(input: string, cursor: number, catalog: Catalog): CompletionTarget {
  const segs = splitChain(input);
  const seg = segs.find((s) => cursor >= s.start && cursor <= s.end) ?? segs[segs.length - 1];
  const t = segmentTarget(seg.text, cursor - seg.start, catalog);
  return { ...t, segmentStart: seg.start, start: t.start + seg.start, end: t.end + seg.start };
}

function segmentTarget(input: string, cursor: number, catalog: Catalog): Omit<CompletionTarget, "segmentStart"> {
  const { tokens } = tokenize(input);
  let index = tokens.length;
  let current: Token | null = null;
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (cursor >= t.start && cursor <= t.end) {
      index = k;
      current = t;
      break;
    }
    if (cursor < t.start) {
      index = k;
      break;
    }
  }
  const start = current ? current.start : cursor;
  const end = current ? current.end : cursor;
  const prefix = input.slice(start, cursor);
  const before = tokens.slice(0, index);

  const cmdIdx = before[0]?.value === "sudo" ? 1 : 0;
  if (index <= cmdIdx) return { start, end, prefix, position: "command" };

  const command = findCommand(catalog, before[cmdIdx].value);
  let subcommand: SubcommandSpec | undefined;
  let pendingValue: FlagSpec | undefined;
  for (const t of before.slice(cmdIdx + 1)) {
    if (pendingValue) {
      pendingValue = undefined;
      continue;
    }
    if (isFlag(t.value, command)) {
      const f = allFlags(command, subcommand).find((x) => x.name === t.value || x.alias === t.value);
      if (f?.takesValue) pendingValue = f;
      continue;
    }
    if (command?.subcommands && !subcommand) subcommand = command.subcommands.find((s) => s.name === t.value);
  }

  if (pendingValue) return { start, end, prefix, position: "flag-value", command, subcommand, flag: pendingValue };
  if (isFlag(prefix, command)) return { start, end, prefix, position: "flag", command, subcommand };
  if (command?.subcommands && !subcommand) return { start, end, prefix, position: "subcommand", command };
  return { start, end, prefix, position: "argument", command, subcommand };
}

/** Rank: exact-prefix before substring, then shorter, then alphabetical. */
export function rankItems(items: CompletionItem[], prefix: string, keys: (i: CompletionItem) => string[] = (i) => [i.value]): CompletionItem[] {
  const p = prefix.toLowerCase();
  const scored: Array<{ item: CompletionItem; rank: number }> = [];
  for (const item of items) {
    const ks = keys(item).map((k) => k.toLowerCase());
    const rank = ks.some((k) => k.startsWith(p)) ? 0 : p && ks.some((k) => k.includes(p)) ? 1 : -1;
    if (rank >= 0) scored.push({ item, rank });
  }
  scored.sort((a, b) => a.rank - b.rank || a.item.value.length - b.item.value.length || a.item.value.localeCompare(b.item.value));
  const seen = new Set<string>();
  return scored.map((s) => s.item).filter((i) => (seen.has(i.value) ? false : (seen.add(i.value), true)));
}

export const commandProvider: CompletionProvider = {
  complete(input, cursor, ctx) {
    const t = completionTarget(input, cursor, ctx.catalog);
    if (t.position === "command") {
      const items: CompletionItem[] = ctx.catalog.map((c) => ({ value: c.name, detail: c.detail, kind: "command" }));
      if (!input.slice(t.segmentStart, t.start).trim()) items.push({ value: "sudo", detail: "run with elevated privilege", kind: "command" });
      return rankItems(items, t.prefix);
    }
    if (t.position === "subcommand" && t.command?.subcommands) {
      return rankItems(
        t.command.subcommands.map((s) => ({ value: s.name, detail: s.detail, kind: "command" })),
        t.prefix,
      );
    }
    return [];
  },
};

export const flagProvider: CompletionProvider = {
  complete(input, cursor, ctx) {
    const t = completionTarget(input, cursor, ctx.catalog);
    if (t.position !== "flag") return [];
    const items: CompletionItem[] = [];
    for (const f of allFlags(t.command, t.subcommand)) {
      const preferAlias = t.prefix.startsWith("--") && f.alias?.startsWith("--");
      const value = preferAlias ? f.alias! : f.name;
      const other = preferAlias ? f.name : f.alias;
      // Single-dash long options that take a value use `-name=value` (nslookup style).
      const eq = f.takesValue && /^-[a-z]{2,}$/.test(value);
      items.push({ value: eq ? `${value}=` : value, label: other ? `${value}, ${other}` : value, detail: f.detail, kind: "flag" });
    }
    return rankItems(items, t.prefix, (i) => (i.label ?? i.value).split(", "));
  },
};

export const resourceProvider: CompletionProvider = {
  complete(input, cursor, ctx) {
    const t = completionTarget(input, cursor, ctx.catalog);
    const spec = t.subcommand ?? t.command;
    const wants =
      (t.position === "argument" && spec?.resourceArgs !== undefined && spec.resourceArgs !== "none") ||
      (t.position === "flag-value" && !!t.flag?.resourceValue);
    if (!wants) return [];
    const concrete = ctx.resources.filter((r) => !r.includes("*") && !r.includes("/"));
    return rankItems(
      concrete.map((r) => ({ value: r, detail: "allow-listed resource", kind: "resource" })),
      t.prefix,
    );
  },
};

export const DEFAULT_PROVIDERS: CompletionProvider[] = [commandProvider, flagProvider, resourceProvider];

export function complete(input: string, cursor: number, ctx: CompletionContext, providers = DEFAULT_PROVIDERS): { target: CompletionTarget; items: CompletionItem[] } {
  const target = completionTarget(input, cursor, ctx.catalog);
  const items = providers.flatMap((p) => p.complete(input, cursor, ctx));
  return { target, items };
}

function quoteIfNeeded(v: string): string {
  return /[\s"']/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v;
}

/** Insert `item` over the target range; add a trailing space unless more typing is expected. */
export function applyCompletion(input: string, target: CompletionTarget, item: CompletionItem): { value: string; cursor: number } {
  const v = quoteIfNeeded(item.value);
  // Decide "keep the token open" from the RAW value, not the quoted form: a directory value
  // like `my dir/` quotes to `"my dir/"`, whose last char is a quote — reading that as closed
  // would append a terminating space and defeat trailing-slash descent for paths with spaces.
  const open = item.value.endsWith("/") || item.value.endsWith("=");
  const after = input.slice(target.end);
  const space = open || after.startsWith(" ") ? "" : " ";
  const value = input.slice(0, target.start) + v + space + after;
  // Land after the separating space, whether we added it or it was already there.
  const skip = !open && after.startsWith(" ") ? 1 : 0;
  return { value, cursor: target.start + v.length + space.length + skip };
}

/**
 * Async path provider (§5.2 #4): a read-only directory listing from the server — HC lists the
 * directory named by the typed prefix. It is a completion convenience, not a scoped sandbox:
 * the same auth gate already permits running commands, so it is intentionally not confined to a
 * workspace (and no real per-engagement workspace exists to confine it to).
 */
export async function completePaths(
  target: CompletionTarget,
  fetchPaths: (prefix: string) => Promise<Array<{ name: string; dir: boolean }>>,
): Promise<CompletionItem[]> {
  if (target.position !== "argument") return [];
  const spec = target.subcommand ?? target.command;
  if (!spec || (spec.resourceArgs && spec.resourceArgs !== "none" && !target.prefix.includes("/"))) return [];
  if (!target.prefix || /^[a-z]+:\/\//i.test(target.prefix)) return [];
  const list = await fetchPaths(target.prefix);
  // The server returns basenames filtered by the prefix's last segment, but applyCompletion
  // replaces the whole token from target.start — so the completion value must be the FULL path
  // (the prefix's directory portion + the basename), or the directory would be dropped. A
  // directory gets a trailing "/" so applyCompletion leaves the token open for the next segment.
  const slash = target.prefix.lastIndexOf("/");
  const dir = slash >= 0 ? target.prefix.slice(0, slash + 1) : "";
  return list.map((p) => ({
    value: dir + p.name + (p.dir ? "/" : ""),
    detail: p.dir ? "directory" : "file",
    kind: "path",
  }));
}
