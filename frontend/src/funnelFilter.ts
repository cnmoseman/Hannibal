import type { FunnelNode } from './api';

// Substring filter for the Active-funnel host table. Matches a host row against the
// operator's free-text query over every field they can see in a row — host name, its
// resolved IP and reverse-DNS (PTR), title, server, tech stack, site type, network
// owner/ASN, CDN, HTTP status and stage —
// case-insensitively. A blank query matches everything (the unfiltered table). Pure so
// the render path can call it per row and a unit test can pin the matching rules.
export function nodeMatchesFilter(n: FunnelNode, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const hay: (string | undefined)[] = [
    n.value,
    n.ip,   // resolved IP — so "192" matches a domain that resolves there, not only bare-IP rows
    n.ptr,  // reverse-DNS name for that IP
    n.title,
    n.server,
    n.operator_type,
    n.ai_type?.type,
    n.net_org,
    n.net_asn,
    n.hosting,
    n.cdn_name,
    n.stage,
    n.http_status != null ? String(n.http_status) : undefined,
    ...(n.technologies ?? []),
    ...(n.scanned_tools ?? []),
  ];
  return hay.some(s => !!s && s.toLowerCase().includes(q));
}
