// Shell-ish tokenizer for the governed console. Commands are never handed to a
// shell: the server spawns argv directly. A line may chain commands with
// `&&`, `||` and `;` (splitChain); each step is then tokenized on its own. Other
// shell operators (pipes, redirects, substitution, `&`) are only *detected* so
// the policy gate can reject them with a clear reason.

export interface Token {
  value: string; // unquoted value
  start: number; // offset of first raw char (inclusive)
  end: number; // offset after last raw char (exclusive)
  quoted: boolean;
}

export interface OperatorHit {
  op: string;
  start: number;
}

export interface TokenizeResult {
  tokens: Token[];
  operators: OperatorHit[];
  unterminated: boolean;
}

const OPERATOR_CHARS = new Set([";", "&", "|", ">", "<", "`"]);

function isSpace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

export function tokenize(input: string): TokenizeResult {
  const tokens: Token[] = [];
  const operators: OperatorHit[] = [];
  let i = 0;
  let unterminated = false;

  while (i < input.length) {
    const ch = input[i];
    if (isSpace(ch)) {
      i++;
      continue;
    }
    // Line continuations (`\`, `^`, or backtick followed by newline) are whitespace.
    if ((ch === "\\" || ch === "^") && (input[i + 1] === "\n" || (input[i + 1] === "\r" && input[i + 2] === "\n"))) {
      i += input[i + 1] === "\r" ? 3 : 2;
      continue;
    }

    const start = i;
    let value = "";
    let quoted = false;
    while (i < input.length && !isSpace(input[i])) {
      const c = input[i];
      if (c === '"' || c === "'") {
        quoted = true;
        const q = c;
        i++;
        let closed = false;
        while (i < input.length) {
          const d = input[i];
          if (d === q) {
            closed = true;
            i++;
            break;
          }
          // Inside double quotes a backslash escapes only a quote or backslash;
          // everything else is literal so Windows paths survive.
          if (q === '"' && d === "\\" && (input[i + 1] === '"' || input[i + 1] === "\\")) {
            value += input[i + 1];
            i += 2;
            continue;
          }
          value += d;
          i++;
        }
        if (!closed) unterminated = true;
        continue;
      }
      if (OPERATOR_CHARS.has(c)) {
        const two = input.slice(i, i + 2);
        const op = two === "&&" || two === "||" || two === ">>" ? two : c;
        operators.push({ op, start: i });
        value += op;
        i += op.length;
        continue;
      } else if (c === "$" && input[i + 1] === "(") {
        operators.push({ op: "$(", start: i });
      }
      value += c;
      i++;
    }
    tokens.push({ value, start, end: i, quoted });
  }

  return { tokens, operators, unterminated };
}

/** Index of the token that contains `cursor`, or where a new token would start. */
export function tokenAtCursor(tokens: Token[], cursor: number): { index: number; token: Token | null } {
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (cursor >= t.start && cursor <= t.end) return { index: k, token: t };
    if (cursor < t.start) return { index: k, token: null };
  }
  return { index: tokens.length, token: null };
}

export type ChainOp = "&&" | "||" | ";";

export interface ChainSegment {
  text: string;
  start: number; // offset of the segment in the full line
  end: number;
  op: ChainOp | null; // operator joining this segment to the previous one
}

/**
 * Split a line into chained commands on `&&`, `||` and `;` outside quotes.
 * A trailing `;` is allowed; other empty segments are kept so the policy gate
 * can reject them.
 */
export function splitChain(input: string): ChainSegment[] {
  const segs: ChainSegment[] = [];
  let start = 0;
  let op: ChainOp | null = null;
  let quote: string | null = null;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (quote) {
      if (quote === '"' && c === "\\" && (input[i + 1] === '"' || input[i + 1] === "\\")) i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      continue;
    }
    const two = input.slice(i, i + 2);
    const found: ChainOp | null = two === "&&" || two === "||" ? two : c === ";" ? ";" : null;
    if (!found) continue;
    segs.push({ text: input.slice(start, i), start, end: i, op });
    op = found;
    i += found.length - 1;
    start = i + 1;
  }
  const tail = { text: input.slice(start), start, end: input.length, op };
  if (!(segs.length > 0 && op === ";" && tail.text.trim() === "")) segs.push(tail);
  return segs;
}
