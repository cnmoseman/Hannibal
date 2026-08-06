// DNSDumpster-style DNS map: apex domain → category nodes (DNS / MX / Host) →
// host boxes colour-coded by record type → IP boxes grouped into ASN/provider
// containers. Orthogonal connectors; PTR names float on the host→IP links.
// Mirrors the server-rendered map in src/api/routes/osint.py (_dns_map_from_graph).
import { useMemo, type CSSProperties } from 'react';

interface DnsNode { host: string; kind: string; ips: string[]; }
interface IpInfo { asn?: string; prefix?: string; org?: string; ptr?: string; cc?: string; }
export interface DnsGraph { apex?: string; nodes?: DnsNode[]; ips?: Record<string, IpInfo>; }

const TOP = 42, HR = 38, HOST_H = 26, HOST_W = 230;
const IP_W = 150, IP_H = 38, IP_GAP = 8;
const GPAD = 10, GLABEL_H = 18, GROUP_GAP = 18;
const CAT_R = 22, ROOT_W = 122, ROOT_H = 34;
const X_ROOT = 16, X_CAT = 212, X_HOST = 300;
const GROUP_W = IP_W + 2 * GPAD;
const ROOT_X2 = X_ROOT + ROOT_W;
const HOST_X2 = X_HOST + HOST_W;

const KSTROKE: Record<string, string> = { ns: 'var(--text-muted)', mx: 'var(--blue)', sub: 'var(--green)', apex: 'var(--purple)' };
const KTAG: Record<string, string> = { ns: 'NS', mx: 'MX', sub: 'A', apex: 'A' };

const trunc = (s: string, n: number) => { s = String(s); return s.length <= n ? s : s.slice(0, n - 1) + '…'; };
const elbow = (x1: number, y1: number, x2: number, y2: number, mx?: number) => {
  const m = mx ?? (x1 + x2) / 2;
  return `M${x1.toFixed(0)},${y1.toFixed(0)} H${m.toFixed(0)} V${y2.toFixed(0)} H${x2.toFixed(0)}`;
};

interface GroupLay { label: string; top: number; h: number; ips: Array<[string, number]>; }

function buildLayout(g: DnsGraph) {
  // dnsdumpster is IP-centric: drop subdomains that never resolved (cert-transparency
  // / reverse-PTR noise) so the map mirrors dnsdumpster and stays legible.
  const allNodes = (g.nodes ?? []).filter(n => n.kind !== 'sub' || (n.ips && n.ips.length > 0));
  const ipInfo = g.ips ?? {};
  // Rank IPs by provider (first-seen order) → order hosts so each provider's hosts
  // cluster together adjacent to that provider's IP group (parallel connector bundles
  // instead of crossings).
  const provOf: Record<string, string> = {};
  for (const n of allNodes) for (const ip of (n.ips ?? [])) {
    const info = ipInfo[ip] ?? {};
    provOf[ip] = (`${info.asn ?? ''} ${info.org ?? ''}`.trim()) || 'Unknown provider';
  }
  const provOrder: string[] = [];
  for (const n of allNodes) for (const ip of (n.ips ?? [])) {
    if (!provOrder.includes(provOf[ip])) provOrder.push(provOf[ip]);
  }
  const ipRank: Record<string, number> = {};
  for (const gl of provOrder) {
    for (const ip of Object.keys(provOf).filter(ip => provOf[ip] === gl).sort()) ipRank[ip] = Object.keys(ipRank).length;
  }
  const hostKey = (n: DnsNode) => Math.min(...((n.ips ?? []).map(ip => ipRank[ip] ?? 1e6)), 1e6);
  const byCluster = (a: DnsNode, b: DnsNode) => (hostKey(a) - hostKey(b)) || (a.host || '').localeCompare(b.host || '');

  const ns = allNodes.filter(n => n.kind === 'ns').sort(byCluster);
  const mx = allNodes.filter(n => n.kind === 'mx').sort(byCluster);
  const apexNode = allNodes.find(n => n.kind === 'apex');
  const subs = allNodes.filter(n => n.kind === 'sub').sort(byCluster);
  const hosts = (apexNode ? [apexNode] : []).concat(subs);

  const cats: Array<[string, DnsNode[]]> = [];
  if (ns.length) cats.push(['DNS', ns]);
  if (mx.length) cats.push(['MX', mx]);
  if (hosts.length) cats.push(['Host', hosts]);
  if (!cats.length) return null;

  const rows: DnsNode[] = [];
  const catRanges: Array<[string, number, number]> = [];
  for (const [label, members] of cats) {
    const start = rows.length;
    for (const n of members) { if (rows.length >= 46) break; rows.push(n); }
    if (rows.length > start) catRanges.push([label, start, rows.length]);
  }
  if (!rows.length) return null;

  const seenIp: string[] = [];
  for (const n of rows) for (const ip of (n.ips ?? [])) {
    if (!seenIp.includes(ip) && seenIp.length < 48) seenIp.push(ip);
  }
  const groups = new Map<string, string[]>();
  for (const ip of seenIp) {
    const info = ipInfo[ip] ?? {};
    const asn = info.asn ?? '', org = info.org ?? '';
    const gl = (asn || org) ? `${asn} ${org}`.trim() : 'Unknown provider';
    (groups.get(gl) ?? groups.set(gl, []).get(gl)!).push(ip);
  }

  // Give each host that links to an IP its own vertical lane so the host→IP
  // connectors never overlap into one ambiguous line. The channel widens with the
  // number of linked hosts so every line stays a clean, separately traceable path.
  const ipSet = new Set(seenIp);
  const linkedRows: number[] = [];
  rows.forEach((n, i) => { if ((n.ips ?? []).some(ip => ipSet.has(ip))) linkedRows.push(i); });
  const lanePos: Record<number, number> = {};
  linkedRows.forEach((i, k) => { lanePos[i] = k; });
  const laneStep = 14;
  const gap = Math.max(120, linkedRows.length * laneStep + 40);
  const xIpg = X_HOST + HOST_W + gap;
  const xIp = xIpg + GPAD;

  const hostStack = rows.length * HR;

  // Order groups + IPs by the mean row of connecting hosts (barycenter) so connectors
  // run roughly parallel rather than crisscrossing.
  const bary: Record<string, number> = {};
  for (const ip of seenIp) {
    const hs: number[] = [];
    rows.forEach((n, i) => { if ((n.ips ?? []).includes(ip)) hs.push(i); });
    bary[ip] = hs.length ? hs.reduce((a, b) => a + b, 0) / hs.length : rows.length;
  }
  for (const ips of groups.values()) ips.sort((a, b) => bary[a] - bary[b]);
  const meanBary = (ips: string[]) => ips.reduce((s, ip) => s + bary[ip], 0) / ips.length;
  const orderedGroups = [...groups.entries()].sort(([, a], [, b]) => meanBary(a) - meanBary(b));

  const ipY: Record<string, number> = {};
  const groupLayout: GroupLay[] = [];
  let cursor = 0;
  for (const [label, ips] of orderedGroups) {
    const gh = GLABEL_H + ips.length * IP_H + (ips.length - 1) * IP_GAP + 2 * GPAD;
    const members: Array<[string, number]> = ips.map((ip, k) => [ip, cursor + GPAD + k * (IP_H + IP_GAP) + IP_H / 2]);
    groupLayout.push({ label, top: cursor, h: gh, ips: members });
    cursor += gh + GROUP_GAP;
  }
  const ipStack = Math.max(0, cursor - GROUP_GAP);

  const contentH = Math.max(hostStack, ipStack, HR);
  const height = TOP + contentH + 16;
  const width = xIpg + GROUP_W + 16;
  const hostOff = TOP + (contentH - hostStack) / 2;
  const ipOff = TOP + (contentH - ipStack) / 2;
  const yHost = (i: number) => hostOff + i * HR + HR / 2;

  for (const gl of groupLayout) for (const [ip, yc] of gl.ips) ipY[ip] = ipOff + yc;

  const catY: Record<string, number> = {};
  for (const [label, s, e] of catRanges) catY[label] = (yHost(s) + yHost(e - 1)) / 2;
  const catLabels = Object.keys(catY);
  const rootY = catLabels.length ? catLabels.reduce((a, l) => a + catY[l], 0) / catLabels.length : TOP + contentH / 2;

  return { rows, catRanges, catY, rootY, groupLayout, ipY, ipOff, width, height, yHost, apex: g.apex ?? 'domain', ipInfo, xIpg, xIp, lanePos, laneStep };
}

export default function DnsMap({ data }: { data: DnsGraph }) {
  const L = useMemo(() => buildLayout(data), [data]);
  if (!L) return null;
  const { rows, catRanges, catY, rootY, groupLayout, ipY, ipOff, width, height, yHost, apex, ipInfo, xIpg, xIp, lanePos, laneStep } = L;

  const edges: React.ReactNode[] = [];
  for (const label of Object.keys(catY))
    edges.push(<path key={`rc-${label}`} d={elbow(ROOT_X2, rootY, X_CAT - CAT_R, catY[label])} fill="none" stroke="var(--border)" strokeWidth={1} opacity={0.9} />);
  for (const [label, s, e] of catRanges)
    for (let i = s; i < e; i++)
      edges.push(<path key={`ch-${i}`} d={elbow(X_CAT + CAT_R, catY[label], X_HOST, yHost(i))} fill="none" stroke="var(--border)" strokeWidth={1} opacity={0.7} />);
  // host → IP: each linked host turns at its own lane x so no two paths overlap.
  rows.forEach((n, i) => {
    const laneX = HOST_X2 + 20 + (lanePos[i] ?? 0) * laneStep;
    (n.ips ?? []).forEach(ip => {
      if (ip in ipY) edges.push(<path key={`hi-${i}-${ip}`} d={elbow(HOST_X2, yHost(i), xIp, ipY[ip], laneX)} fill="none" stroke="var(--purple)" strokeWidth={1} opacity={0.5} />);
    });
  });

  return (
    <div data-nogreek style={WRAP}>
      <svg viewBox={`0 0 ${width.toFixed(0)} ${height.toFixed(0)}`} width={width} height={height} style={{ fontFamily: 'var(--font-mono)' }} xmlns="http://www.w3.org/2000/svg">
        {edges}

        {([[X_ROOT, 'DOMAIN'], [X_CAT - CAT_R, 'RECORDS'], [X_HOST, 'HOSTS'], [xIpg, 'IP · PROVIDER (ASN)']] as Array<[number, string]>).map(([x, t]) =>
          <text key={t} x={x} y={22} fontSize={9} fill="var(--text-muted)">{t}</text>)}

        {/* root (apex) */}
        <rect x={X_ROOT} y={rootY - ROOT_H / 2} width={ROOT_W} height={ROOT_H} rx={6} fill="var(--bg-surface)" stroke="var(--purple)" strokeWidth={1.5} />
        <text x={X_ROOT + ROOT_W / 2} y={rootY + 4} textAnchor="middle" fontSize={11} fontWeight={600} fill="var(--purple-bright)">{trunc(apex, 18)}</text>

        {/* category circles */}
        {Object.keys(catY).map(label => (
          <g key={`cat-${label}`}>
            <circle cx={X_CAT} cy={catY[label]} r={CAT_R} fill="var(--bg-panel)" stroke="var(--border)" strokeWidth={1.2} />
            <text x={X_CAT} y={catY[label] + 3} textAnchor="middle" fontSize={9} fill="var(--text-primary)">{label}</text>
          </g>
        ))}

        {/* host boxes */}
        {rows.map((n, i) => {
          const yr = yHost(i), kind = n.kind || 'sub', stroke = KSTROKE[kind] ?? 'var(--green)';
          return (
            <g key={`host-${i}`}>
              <rect x={X_HOST} y={yr - HOST_H / 2} width={HOST_W} height={HOST_H} rx={4} fill="var(--bg-surface)" stroke={stroke} strokeWidth={1.3} />
              <text x={X_HOST + 8} y={yr + 3} fontSize={8} fill={stroke}>{KTAG[kind] ?? 'A'}</text>
              <text x={X_HOST + 26} y={yr + 3} fontSize={10} fill="var(--text-primary)">{trunc(n.host || '', 25)}</text>
            </g>
          );
        })}

        {/* IP group containers + IP boxes */}
        {groupLayout.map((gl, gi) => {
          const gtop = ipOff + gl.top;
          return (
            <g key={`grp-${gi}`}>
              <rect x={xIpg} y={gtop} width={GROUP_W} height={gl.h} rx={8} fill="none" stroke="var(--border)" strokeWidth={1} />
              {gl.ips.map(([ip, yc]) => {
                const yi = ipOff + yc, info = ipInfo[ip] ?? {}, ptr = info.ptr ?? '', net = info.prefix ?? '';
                return (
                  <g key={`ip-${ip}`}>
                    <title>{ptr || ip}</title>
                    <rect x={xIp} y={yi - IP_H / 2} width={IP_W} height={IP_H} rx={4} fill="var(--bg-surface)" stroke="var(--blue)" strokeWidth={1.2} />
                    <text x={xIp + IP_W / 2} y={yi - 3} textAnchor="middle" fontSize={10} fontWeight={600} fill="var(--blue)">{ip}</text>
                    <text x={xIp + IP_W / 2} y={yi + 10} textAnchor="middle" fontSize={8} fill="var(--text-muted)">net: {net || 'None'}</text>
                    {ptr && <text x={xIpg - 8} y={yi + 3} textAnchor="end" fontSize={8} fill="var(--text-muted)" opacity={0.7}>{trunc(ptr, 22)}</text>}
                  </g>
                );
              })}
              <text x={xIpg + GROUP_W / 2} y={gtop + gl.h - 6} textAnchor="middle" fontSize={8} fill="var(--text-muted)">{trunc(gl.label, 28)}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

const WRAP: CSSProperties = { overflowX: 'auto', overflowY: 'hidden', margin: '4px 0 6px 18px', border: '1px solid var(--border)', borderRadius: 6, background: 'var(--bg-black)', padding: 4 };
