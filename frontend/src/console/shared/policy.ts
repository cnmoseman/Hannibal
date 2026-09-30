// The policy gate (§4.2). Pure and deterministic: same command + context always
// yields the same decision, with no side effects. The server is the source of
// truth; the client runs the same analysis only as a pre-flight hint (§6.1).

import { type Catalog, type CommandSpec, type FlagSpec, type Risk, type SubcommandSpec, findCommand, maxRisk } from "./catalog";
import { extractHost, isAllowed } from "./resources";
import { type ChainOp, type Token, splitChain, tokenize } from "./tokenize";

export type PolicyDecision =
  | { kind: "allow" }
  | { kind: "confirm"; tier: number; prompt: string }
  | { kind: "deny"; reason: string };

export type ScopeMode = "deny" | "flag";

export interface PolicyContext {
  projectId: string;
  allowedResources: string[];
  user: string;
  /** Out-of-scope resources: "deny" (default) or "flag" (require confirmation). */
  scopeMode?: ScopeMode;
  /** Regex sources; a match marks the command high-impact (confirmation). */
  highImpact?: string[];
}

export interface PolicyGate {
  validate(command: string, ctx: PolicyContext): PolicyDecision;
}

export type IssueCode =
  | "empty"
  | "operator"
  | "unterminated"
  | "unknown-command"
  | "unknown-subcommand"
  | "unknown-flag"
  | "missing-value"
  | "out-of-scope"
  | "ambiguous-resource"
  | "risk"
  | "elevated"
  | "high-impact";

export interface Issue {
  code: IssueCode;
  message: string;
  start: number;
  end: number;
  severity: "deny" | "confirm";
  tier: number; // 0 for deny
}

export interface ResourceRef {
  raw: string;
  host: string | null;
  start: number;
  end: number;
  inScope: boolean | null; // null = could not determine
}

/** One command in a (possibly chained) line. */
export interface Step {
  command: string; // the step's text, trimmed
  argv: string[]; // without any `sudo` prefix
  elevated: boolean;
  op: ChainOp | null; // how it joins the previous step
  start: number;
  end: number;
}

interface SegmentAnalysis {
  decision: PolicyDecision;
  issues: Issue[];
  resources: ResourceRef[];
  risk: Risk;
  elevated: boolean; // any step
  /** argv of the first step (without any `sudo` prefix). */
  argv: string[];
  command?: CommandSpec;
  subcommand?: SubcommandSpec;
}

export interface Analysis extends SegmentAnalysis {
  /** Steps to run in order; a single command is a one-step chain. */
  steps: Step[];
}

const RISK_TIER: Record<Risk, number> = { read: 0, write: 1, delete: 2 };

function isFlagToken(value: string, cmd: CommandSpec): boolean {
  if (value.length > 1 && value.startsWith("-")) return true;
  return !!cmd.slashFlags && value.length > 1 && value.startsWith("/");
}

function lookupFlag(flags: FlagSpec[], name: string, slash: boolean): FlagSpec | undefined {
  const eq = (a: string) => (slash && name.startsWith("/") ? a.toLowerCase() === name.toLowerCase() : a === name);
  return flags.find((f) => eq(f.name) || (f.alias !== undefined && eq(f.alias)));
}

function resourceIndexed(spec: SubcommandSpec | CommandSpec | undefined, pos: number): boolean {
  const r = spec?.resourceArgs;
  if (r === undefined || r === "none") return false;
  return r === "positional" ? true : r.includes(pos);
}

/**
 * Analyze a line. Chained steps (`&&`, `||`, `;`) are each checked on their own;
 * the line is denied if any step is, and one confirmation at the highest tier
 * covers every step that needs it.
 */
export function analyze(command: string, ctx: PolicyContext, catalog: Catalog): Analysis {
  const parts = splitChain(command).map((seg) => ({ seg, a: analyzeSegment(seg.text, ctx, catalog) }));
  const multi = parts.length > 1;
  const issues = parts.flatMap(({ seg, a }, i) =>
    a.issues.map((x) => ({
      ...x,
      start: x.start + seg.start,
      end: x.end + seg.start,
      message: multi ? `step ${i + 1}: ${x.code === "empty" ? "empty command in chain" : x.message}` : x.message,
    })),
  );
  const first = parts[0].a;
  return {
    decision: decide(issues),
    issues,
    resources: parts.flatMap(({ seg, a }) => a.resources.map((r) => ({ ...r, start: r.start + seg.start, end: r.end + seg.start }))),
    risk: parts.reduce<Risk>((r, { a }) => maxRisk(r, a.risk), "read"),
    elevated: parts.some(({ a }) => a.elevated),
    argv: first.argv,
    command: first.command,
    subcommand: first.subcommand,
    steps: parts.map(({ seg, a }) => ({ command: seg.text.trim(), argv: a.argv, elevated: a.elevated, op: seg.op, start: seg.start, end: seg.end })),
  };
}

function analyzeSegment(command: string, ctx: PolicyContext, catalog: Catalog): SegmentAnalysis {
  const issues: Issue[] = [];
  const resources: ResourceRef[] = [];
  let risk: Risk = "read";
  const deny = (code: IssueCode, message: string, start: number, end: number) =>
    issues.push({ code, message, start, end, severity: "deny", tier: 0 });
  const confirm = (code: IssueCode, message: string, tier: number, start: number, end: number) =>
    issues.push({ code, message, start, end, severity: "confirm", tier });

  const finish = (extra: Partial<SegmentAnalysis> = {}): SegmentAnalysis => {
    const argv = extra.argv ?? [];
    return { decision: decide(issues), issues, resources, risk, elevated: false, argv, ...extra };
  };

  const { tokens, operators, unterminated } = tokenize(command);
  if (tokens.length === 0) {
    deny("empty", "empty command", 0, command.length);
    return finish();
  }
  for (const op of operators) {
    deny("operator", `shell operator "${op.op}" is not supported — chain commands with &&, || or ;`, op.start, op.start + op.op.length);
  }
  if (unterminated) deny("unterminated", "unterminated quote", 0, command.length);

  let rest: Token[] = tokens;
  let elevated = false;
  if (rest[0].value === "sudo") {
    elevated = true;
    confirm("elevated", "runs with elevated privilege", 3, rest[0].start, rest[0].end);
    rest = rest.slice(1);
    if (rest.length === 0) {
      deny("empty", "sudo needs a command", tokens[0].start, tokens[0].end);
      return finish({ elevated });
    }
  }

  const argv = rest.map((t) => t.value);
  const head = rest[0];
  const cmd = findCommand(catalog, head.value);
  if (!cmd) {
    deny("unknown-command", `unknown command "${head.value}"`, head.start, head.end);
    return finish({ elevated, argv });
  }
  risk = maxRisk(risk, cmd.risk);

  let sub: SubcommandSpec | undefined;
  let positional = 0;
  let pendingFlag: { flag: FlagSpec; token: Token } | null = null;
  let afterDoubleDash = false;

  const checkResource = (raw: string, start: number, end: number) => {
    const host = extractHost(raw);
    if (host === null) {
      resources.push({ raw, host: null, start, end, inScope: null });
      confirm("ambiguous-resource", `cannot determine the resource in "${raw}"`, 2, start, end);
      return;
    }
    const inScope = isAllowed(host, ctx.allowedResources);
    resources.push({ raw, host, start, end, inScope });
    if (!inScope) {
      if (ctx.scopeMode === "flag") confirm("out-of-scope", `resource not in allow-list: ${host}`, 2, start, end);
      else deny("out-of-scope", `resource not in allow-list: ${host}`, start, end);
    }
  };

  const handleValue = (flag: FlagSpec, value: string, start: number, end: number) => {
    if (flag.valueRisk) {
      const r = flag.valueRisk[value.toUpperCase()];
      if (r) risk = maxRisk(risk, r);
      else confirm("unknown-flag", `unrecognized value "${value}" for ${flag.name}`, 1, start, end);
    }
    if (flag.resourceValue) checkResource(value, start, end);
  };

  for (const t of rest.slice(1)) {
    if (pendingFlag) {
      handleValue(pendingFlag.flag, t.value, t.start, t.end);
      pendingFlag = null;
      continue;
    }
    if (!afterDoubleDash && t.value === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && isFlagToken(t.value, cmd)) {
      const flags = [...(cmd.flags ?? []), ...(sub?.flags ?? [])];
      const eqAt = t.value.indexOf("=");
      const name = eqAt > 0 ? t.value.slice(0, eqAt) : t.value;
      let inline: string | null = eqAt > 0 ? t.value.slice(eqAt + 1) : null;
      let flag = lookupFlag(flags, name, !!cmd.slashFlags);
      // Attached short-option value, e.g. -XPOST or -n4.
      if (!flag && inline === null && /^-[^-]/.test(t.value) && t.value.length > 2) {
        const short = lookupFlag(flags, t.value.slice(0, 2), false);
        if (short?.takesValue) {
          flag = short;
          inline = t.value.slice(2);
        }
      }
      if (!flag) {
        confirm("unknown-flag", `unrecognized flag ${name}`, 1, t.start, t.end);
        continue;
      }
      if (flag.risk) risk = maxRisk(risk, flag.risk);
      if (flag.takesValue) {
        if (inline !== null) handleValue(flag, inline, t.start, t.end);
        else pendingFlag = { flag, token: t };
      }
      continue;
    }
    // Positional argument.
    if (cmd.subcommands && !sub) {
      sub = cmd.subcommands.find((s) => s.name === t.value);
      if (!sub) {
        deny("unknown-subcommand", `unknown ${cmd.name} subcommand "${t.value}"`, t.start, t.end);
        return finish({ elevated, argv, command: cmd });
      }
      if (sub.risk) risk = maxRisk(risk, sub.risk);
      continue;
    }
    if (resourceIndexed(sub ?? cmd, positional)) checkResource(t.value, t.start, t.end);
    positional++;
  }
  if (pendingFlag) {
    deny("missing-value", `${pendingFlag.flag.name} expects a value`, pendingFlag.token.start, pendingFlag.token.end);
  }

  if (risk !== "read") {
    confirm("risk", risk === "delete" ? "destructive operation (delete)" : "modifies state (write)", RISK_TIER[risk], head.start, head.end);
  }

  const normalized = argv.join(" ");
  for (const src of ctx.highImpact ?? []) {
    let re: RegExp;
    try {
      re = new RegExp(src, "i");
    } catch {
      continue;
    }
    if (re.test(normalized)) {
      confirm("high-impact", `project marks this as high-impact (/${src}/)`, 2, 0, command.length);
      break;
    }
  }

  return finish({ elevated, argv, command: cmd, subcommand: sub });
}

function decide(issues: Issue[]): PolicyDecision {
  const denied = issues.filter((i) => i.severity === "deny");
  if (denied.length) return { kind: "deny", reason: denied.map((i) => i.message).join("; ") };
  const confirms = issues.filter((i) => i.severity === "confirm");
  if (confirms.length) {
    const tier = Math.max(...confirms.map((i) => i.tier));
    const reasons = [...new Set(confirms.map((i) => i.message))];
    return { kind: "confirm", tier, prompt: reasons.join("; ") };
  }
  return { kind: "allow" };
}

export function createPolicyGate(catalog: Catalog): PolicyGate {
  return { validate: (command, ctx) => analyze(command, ctx, catalog).decision };
}
