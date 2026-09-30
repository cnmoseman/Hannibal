// Resource extraction and allow-list matching. Conservative by design: when a
// token cannot be read as a host/URL/IP with confidence, it returns null so the
// policy gate can fail closed (deny) or require confirmation.

const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

export function isIPv4(s: string): boolean {
  const parts = s.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function isIPv6(s: string): boolean {
  return s.includes(":") && /^[0-9a-f:.]+$/i.test(s) && s.split("::").length <= 2;
}

export function isHostname(s: string): boolean {
  if (s.length === 0 || s.length > 253) return false;
  const labels = s.split(".");
  // A bare numeric string like "123" is not a hostname we can trust.
  if (labels.every((l) => /^\d+$/.test(l))) return false;
  return labels.every((l) => HOST_LABEL.test(l));
}

/** Normalize a host (lowercase, strip brackets and a trailing dot). */
export function normalizeHost(h: string): string {
  let s = h.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.endsWith(".")) s = s.slice(0, -1);
  return s;
}

/**
 * Extract the host a command argument refers to, or null when that cannot be
 * determined with confidence (wildcards, variables, odd characters, bad URLs).
 */
export function extractHost(raw: string): string | null {
  const s = raw.trim();
  if (!s || /[\s$`<>|;"'{}]/.test(s)) return null;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const host = normalizeHost(new URL(s).hostname);
      return host && (isIPv4(host) || isIPv6(host) || isHostname(host)) ? host : null;
    } catch {
      return null;
    }
  }

  if (/[*?%]/.test(s)) return null; // wildcards / encoded chars outside a URL
  let rest = s;
  // user@host
  const at = rest.lastIndexOf("@");
  if (at >= 0) rest = rest.slice(at + 1);
  // [v6]:port
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close < 0) return null;
    const host = normalizeHost(rest.slice(0, close + 1));
    return isIPv6(host) ? host : null;
  }
  if (isIPv6(rest)) return normalizeHost(rest);
  // host[:port][/path]
  const slash = rest.indexOf("/");
  if (slash >= 0) rest = rest.slice(0, slash);
  const colon = rest.indexOf(":");
  if (colon >= 0) {
    if (!/^\d{1,5}$/.test(rest.slice(colon + 1))) return null;
    rest = rest.slice(0, colon);
  }
  const host = normalizeHost(rest);
  if (isIPv4(host) || isHostname(host)) return host;
  return null;
}

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, p) => (acc << 8) + Number(p), 0) >>> 0;
}

function matchEntry(host: string, entry: string): boolean {
  let e = entry.trim();
  if (!e) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(e)) {
    try {
      e = new URL(e).hostname;
    } catch {
      return false;
    }
  }
  e = normalizeHost(e);
  if (e.startsWith("*.")) {
    const suffix = e.slice(1); // ".example.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(e);
  if (cidr && isIPv4(cidr[1]) && isIPv4(host)) {
    const bits = Number(cidr[2]);
    if (bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (ipv4ToInt(host) & mask) === (ipv4ToInt(cidr[1]) & mask);
  }
  return host === e;
}

export function isAllowed(host: string, allowed: readonly string[]): boolean {
  const h = normalizeHost(host);
  return allowed.some((entry) => matchEntry(h, entry));
}

/** Is this a syntactically valid allow-list entry (host, *.wildcard, IPv4/CIDR, or URL)? */
export function isValidAllowEntry(entry: string): boolean {
  const e = entry.trim();
  if (!e) return false;
  if (e.startsWith("*.")) return isHostname(e.slice(2).toLowerCase());
  const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(e);
  if (cidr) return isIPv4(cidr[1]) && Number(cidr[2]) <= 32;
  return extractHost(e) !== null;
}
