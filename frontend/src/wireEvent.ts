/**
 * Parse a raw WebSocket frame (a JSON string) from the autopilot/Surus live-run
 * socket into a wire event object.
 *
 * Returns null for a malformed frame — a single bad frame must NEVER throw and
 * freeze the live run (C2). The shape is validated only minimally: the frame
 * must be a JSON object carrying a string `type`; callers narrow further on it.
 *
 * Pure: no I/O, no side effects — unit-tested in wireEvent.test.ts.
 */
export function parseWireFrame<T extends { type: string }>(raw: unknown): T | null {
  if (typeof raw !== 'string') return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed !== null &&
      typeof parsed === 'object' &&
      typeof (parsed as { type?: unknown }).type === 'string'
    ) {
      return parsed as T;
    }
    return null;
  } catch {
    return null;
  }
}
