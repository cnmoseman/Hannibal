// Scope guard: best-effort check of whether a host/IP/CIDR a command (or scan)
// targets falls inside the engagement scope. Used only to *warn* — never to block
// — since the operator may have a good reason. Domains match by suffix
// (sub.example.com ⊂ example.com); IPs match an exact scope IP or any scope CIDR.
import type { Scope } from './types';

function ipToInt(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) { const o = Number(m[i]); if (o > 255) return null; n = n * 256 + o; }
  return n >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const ipN = ipToInt(ip), baseN = ipToInt(base);
  if (ipN === null || baseN === null || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return (ipN & mask) === (baseN & mask);
}

const isIp = (s: string) => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(s);

// Strip scheme / wildcard / path / query / port down to a bare host.
export function normalizeHost(raw: string): string {
  let h = raw.trim().toLowerCase();
  h = h.replace(/^[a-z]+:\/\//, '');
  h = h.replace(/^\*\./, '');
  h = h.split('/')[0].split('?')[0];
  h = h.replace(/:\d+$/, '');
  return h;
}

export function hostInScope(rawHost: string, scope: Scope): boolean {
  const raw = rawHost.trim().toLowerCase();
  const ips = scope.ips ?? [], domains = scope.domains ?? [], cidrs = scope.cidrs ?? [];
  // A CIDR target is in scope if its network base is a scope IP or sits in a scope CIDR.
  const cidrM = raw.match(/^((?:\d{1,3}\.){3}\d{1,3})\/\d{1,2}$/);
  if (cidrM) {
    const base = cidrM[1];
    return ips.includes(base) || cidrs.some(c => ipInCidr(base, c));
  }
  const host = normalizeHost(raw);
  if (!host) return true;
  if (isIp(host)) return ips.includes(host) || cidrs.some(c => ipInCidr(host, c));
  return domains.some(d => {
    const dn = normalizeHost(d);
    return !!dn && (host === dn || host.endsWith('.' + dn));
  });
}

// Pull candidate target hosts/IPs/CIDRs/URLs out of a shell command. Best-effort:
// matches host-shaped tokens, dedupes, and skips obvious option flags.
export function extractCommandTargets(cmd: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const TOKEN = /(?:https?:\/\/)?(?:(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|(?:[a-z0-9*_-]+\.)+[a-z]{2,})(?::\d+)?(?:\/\S*)?/gi;
  for (const m of cmd.matchAll(TOKEN)) {
    let tok = m[0].toLowerCase().replace(/^https?:\/\//, '');
    const cidr = tok.match(/^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}/);
    const display = cidr ? cidr[0] : normalizeHost(tok);
    if (!display || seen.has(display)) continue;
    // Ignore tokens that are clearly not hosts (e.g. version-looking "1.2", file.txt).
    if (!cidr && !isIp(display) && !/\.[a-z]{2,}$/.test(display)) continue;
    seen.add(display); out.push(display);
  }
  return out;
}

// Convenience: the out-of-scope subset of a command's targets.
export function outOfScopeTargets(cmd: string, scope: Scope | null | undefined): string[] {
  if (!scope) return [];
  return extractCommandTargets(cmd).filter(t => !hostInScope(t, scope));
}
