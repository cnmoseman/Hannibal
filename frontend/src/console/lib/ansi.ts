// ANSI/VT output → styled lines for the cooked console (§3.3). This is a small
// interpreter for the subset line-oriented tools emit: SGR color/style, \r and
// \b redraws, erase-in-line, and relative cursor moves used by progress bars.
// It is not a terminal emulator; interactive mode (§7) would use xterm.js.

export interface Style {
  fg?: string; // "0".."15" = palette index, otherwise a CSS color
  bg?: string;
  bold?: boolean;
  dim?: boolean;
  italic?: boolean;
  underline?: boolean;
  inverse?: boolean;
}

export interface Segment {
  text: string;
  style: Style;
}

export type Line = Segment[];

const PLAIN: Style = Object.freeze({});

function color256(n: number): string {
  if (n < 16) return String(n);
  if (n < 232) {
    const v = n - 16;
    const c = [Math.floor(v / 36), Math.floor(v / 6) % 6, v % 6].map((x) => (x ? x * 40 + 55 : 0));
    return `rgb(${c.join(",")})`;
  }
  const g = (n - 232) * 10 + 8;
  return `rgb(${g},${g},${g})`;
}

function applySgr(style: Style, params: number[]): Style {
  let s: Style = { ...style };
  if (params.length === 0) params = [0];
  for (let i = 0; i < params.length; i++) {
    const p = params[i];
    if (p === 0) s = {};
    else if (p === 1) s.bold = true;
    else if (p === 2) s.dim = true;
    else if (p === 3) s.italic = true;
    else if (p === 4) s.underline = true;
    else if (p === 7) s.inverse = true;
    else if (p === 22) s.bold = s.dim = undefined;
    else if (p === 23) s.italic = undefined;
    else if (p === 24) s.underline = undefined;
    else if (p === 27) s.inverse = undefined;
    else if (p >= 30 && p <= 37) s.fg = String(p - 30);
    else if (p >= 90 && p <= 97) s.fg = String(p - 90 + 8);
    else if (p === 39) s.fg = undefined;
    else if (p >= 40 && p <= 47) s.bg = String(p - 40);
    else if (p >= 100 && p <= 107) s.bg = String(p - 100 + 8);
    else if (p === 49) s.bg = undefined;
    else if (p === 38 || p === 48) {
      const key = p === 38 ? "fg" : "bg";
      if (params[i + 1] === 5 && params[i + 2] !== undefined) {
        s[key] = color256(params[i + 2]);
        i += 2;
      } else if (params[i + 1] === 2 && params[i + 4] !== undefined) {
        s[key] = `rgb(${params[i + 2]},${params[i + 3]},${params[i + 4]})`;
        i += 4;
      }
    }
  }
  const clean = Object.fromEntries(Object.entries(s).filter(([, v]) => v !== undefined)) as Style;
  return Object.keys(clean).length ? clean : PLAIN;
}

interface Cell {
  ch: string;
  style: Style;
}

export interface Rendered {
  lines: Line[];
  truncated: number; // lines dropped from the top
}

// Absolute caps on the geometry a single cursor MOVE may reach. A crafted escape like
// `\x1b[999999999B`/`C`/`G` carries a count far larger than any real cursor position, so without
// a clamp one sequence would allocate ~1e9 rows/cells synchronously and freeze/OOM the tab.
// These caps apply on every render path (live display AND plainText copy/download/extract, which
// runs the full raw buffer with maxLines=MAX_SAFE_INTEGER), since they live inside renderAnsi and
// are independent of maxLines. They bound per-sequence cursor arithmetic, not total output: a
// very large buffer that legitimately advances the cursor across many lines still materializes
// proportional cells — bounding that is the caller's job (the live path pre-slices to RENDER_CAP).
const MAX_COL = 4096; // widest line a cursor move may materialize (a real terminal is < 500 cols)
const MAX_ROW = 100_000; // most rows a single cursor move may reach

export function renderAnsi(text: string, maxLines = 5000): Rendered {
  const rows: Cell[][] = [[]];
  let row = 0;
  let col = 0;
  let style: Style = PLAIN;
  const blank = (): Cell => ({ ch: " ", style: PLAIN });

  const put = (ch: string) => {
    const line = rows[row];
    while (line.length < col) line.push(blank());
    line[col] = { ch, style };
    col++;
  };

  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const code = ch.charCodeAt(0);
    if (ch === "\x1b") {
      const next = text[i + 1];
      if (next === "[") {
        let j = i + 2;
        while (j < text.length && !(text.charCodeAt(j) >= 0x40 && text.charCodeAt(j) <= 0x7e)) j++;
        if (j >= text.length) break; // incomplete sequence at the end of a stream
        const final = text[j];
        const raw = text.slice(i + 2, j);
        const params = raw.replace(/^[?>=]/, "").split(";").filter((x) => x !== "").map((x) => parseInt(x, 10) || 0);
        const n = Math.max(1, params[0] ?? 1);
        switch (final) {
          case "m":
            style = applySgr(style, raw.startsWith("?") ? [] : params);
            break;
          case "K": {
            const mode = params[0] ?? 0;
            const line = rows[row];
            if (mode === 0) line.length = Math.min(line.length, col);
            else if (mode === 1) for (let k = 0; k <= col && k < line.length; k++) line[k] = blank();
            else rows[row] = [];
            break;
          }
          case "G":
            col = Math.min(Math.max(0, n - 1), MAX_COL);
            break;
          case "C":
            col = Math.min(col + n, MAX_COL);
            break;
          case "D":
            col = Math.max(0, col - n);
            break;
          case "A":
            row = Math.max(0, row - n);
            break;
          case "B":
            row = Math.min(row + n, MAX_ROW);
            while (rows.length <= row) rows.push([]);
            break;
          case "E":
          case "F":
            row = final === "E" ? Math.min(row + n, MAX_ROW) : Math.max(0, row - n);
            while (rows.length <= row) rows.push([]);
            col = 0;
            break;
          default:
            break; // other CSI (cursor visibility, scroll regions…) is ignored
        }
        i = j + 1;
        continue;
      }
      if (next === "]") {
        // OSC: terminated by BEL or ESC \
        let j = i + 2;
        while (j < text.length && text[j] !== "\x07" && !(text[j] === "\x1b" && text[j + 1] === "\\")) j++;
        i = j + (text[j] === "\x07" ? 1 : 2);
        continue;
      }
      i += 2;
      continue;
    }
    if (ch === "\n") {
      row++;
      col = 0;
      while (rows.length <= row) rows.push([]);
    } else if (ch === "\r") {
      col = 0;
    } else if (ch === "\b") {
      col = Math.max(0, col - 1);
    } else if (ch === "\t") {
      const to = (Math.floor(col / 8) + 1) * 8;
      while (col < to) put(" ");
    } else if (code >= 0x20 && code !== 0x7f) {
      put(ch);
    }
    i++;
  }

  // A trailing newline should not produce an empty last line.
  if (rows.length > 1 && rows[rows.length - 1].length === 0 && row === rows.length - 1) rows.pop();

  const truncated = Math.max(0, rows.length - maxLines);
  const lines = rows.slice(truncated).map((cells) => {
    const segs: Segment[] = [];
    for (const c of cells) {
      const last = segs[segs.length - 1];
      if (last && last.style === c.style) last.text += c.ch;
      else segs.push({ text: c.ch, style: c.style });
    }
    return segs;
  });
  return { lines, truncated };
}

export function lineText(line: Line): string {
  return line.map((s) => s.text).join("");
}

/** Plain text of the rendered output (redraws resolved, escapes removed). */
export function plainText(text: string): string {
  return renderAnsi(text, Number.MAX_SAFE_INTEGER).lines.map(lineText).join("\n");
}
