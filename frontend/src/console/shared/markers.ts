// Inline control markers on the streaming run response (§4.1).
//
// Every marker is framed as  RS + "[NAME] payload" + "\n"  where RS is U+001E.
// The server strips RS from process output, so a program can never forge a
// marker by printing "[BLOCKED_BY_POLICY]" itself.

export const RS = "\u001e";

export type Marker =
  | { type: "ELEVATION_REQUIRED" }
  | { type: "BLOCKED_BY_POLICY"; reason: string }
  | { type: "CONFIRM_REQUIRED"; tier: number; token: string; prompt: string }
  | { type: "EXIT"; code: number | null; signal?: string | null };

export function encodeMarker(m: Marker): string {
  switch (m.type) {
    case "ELEVATION_REQUIRED":
      return `${RS}[ELEVATION_REQUIRED]\n`;
    case "BLOCKED_BY_POLICY":
      return `${RS}[BLOCKED_BY_POLICY] ${m.reason.replace(/\n/g, " ")}\n`;
    case "CONFIRM_REQUIRED":
      return `${RS}[CONFIRM_REQUIRED] ${JSON.stringify({ tier: m.tier, token: m.token, prompt: m.prompt })}\n`;
    case "EXIT":
      return `${RS}[EXIT] ${JSON.stringify({ code: m.code, signal: m.signal ?? null })}\n`;
  }
}

/** Remove the marker framing character from untrusted process output. */
export function sanitizeOutput(text: string): string {
  return text.includes(RS) ? text.split(RS).join("") : text;
}

function decodeMarker(line: string): Marker | null {
  const m = /^\[([A-Z_]+)\](?: (.*))?$/.exec(line);
  if (!m) return null;
  const [, name, payload = ""] = m;
  try {
    switch (name) {
      case "ELEVATION_REQUIRED":
        return { type: "ELEVATION_REQUIRED" };
      case "BLOCKED_BY_POLICY":
        return { type: "BLOCKED_BY_POLICY", reason: payload };
      case "CONFIRM_REQUIRED": {
        const p = JSON.parse(payload);
        return { type: "CONFIRM_REQUIRED", tier: Number(p.tier), token: String(p.token), prompt: String(p.prompt) };
      }
      case "EXIT": {
        const p = JSON.parse(payload);
        return { type: "EXIT", code: p.code ?? null, signal: p.signal ?? null };
      }
    }
  } catch {
    return null;
  }
  return null;
}

export type StreamEvent = { kind: "text"; text: string } | { kind: "marker"; marker: Marker };

/** Incremental parser: feed arbitrary chunks, get text and markers in order. */
export class MarkerStreamParser {
  private buf = "";

  push(chunk: string): StreamEvent[] {
    this.buf += chunk;
    const out: StreamEvent[] = [];
    for (;;) {
      const rs = this.buf.indexOf(RS);
      if (rs < 0) {
        if (this.buf) out.push({ kind: "text", text: this.buf });
        this.buf = "";
        break;
      }
      if (rs > 0) out.push({ kind: "text", text: this.buf.slice(0, rs) });
      const nl = this.buf.indexOf("\n", rs);
      if (nl < 0) {
        this.buf = this.buf.slice(rs); // wait for the rest of the marker
        break;
      }
      const marker = decodeMarker(this.buf.slice(rs + 1, nl));
      if (marker) out.push({ kind: "marker", marker });
      this.buf = this.buf.slice(nl + 1);
    }
    return out;
  }

  /** Anything left when the stream ends (an incomplete marker is dropped). */
  flush(): StreamEvent[] {
    const rest = this.buf;
    this.buf = "";
    return rest && !rest.startsWith(RS) ? [{ kind: "text", text: rest }] : [];
  }
}
