import { useLayoutEffect, useRef, type ReactNode } from 'react';

/**
 * Sub-tab icon system — the "Engraved Duotone" set chosen for OSINT / Tools /
 * Reports sub-tabs (replacing the old bare Unicode glyphs). Each icon is drawn
 * as a soft `currentColor` fill (the body) under a crisp `currentColor` line, so
 * it reads as a two-tone engraving yet inherits the active tab's accent — when
 * the operator changes the theme accent, the icons follow. Hand-drawn 24×24
 * vector paths (no font glyphs) so they render identically everywhere.
 *
 * Companion to the god-emblem top-tab icons in `TabIcons.tsx`; same line weight.
 */

export type SubIconName =
  // OSINT
  | 'recon' | 'attrib' | 'asn' | 'screens' | 'dorks' | 'breach'
  // Reports
  | 'findings' | 'reports'
  // Tools categories
  | 'ai' | 'infogather' | 'vuln' | 'webapp' | 'database' | 'passwords'
  | 'wireless' | 'reveng' | 'exploit' | 'sniff' | 'postexploit' | 'forensics'
  | 'reporting' | 'social' | 'network' | 'cloud' | 'other'
  // Settings groups (AI Provider reuses the 'ai' chip motif above)
  | 'appearance' | 'locale' | 'security' | 'opsec' | 'medicus' | 'help';

// The soft filled body (drawn under the line). Omitted for icons whose form is
// essentially linear (fingerprints, code brackets), which read better as pure line.
const FILL: Partial<Record<SubIconName, ReactNode>> = {
  recon: <path fillRule="evenodd" d="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 2.6a6.4 6.4 0 1 1 0 12.8 6.4 6.4 0 0 1 0-12.8Z" />,
  attrib: <path fillRule="evenodd" d="M7.4 4.4h9.2a2.2 2.2 0 0 1 2.2 2.2v11.6a2.2 2.2 0 0 1-2.2 2.2H7.4a2.2 2.2 0 0 1-2.2-2.2V6.6a2.2 2.2 0 0 1 2.2-2.2Zm4.6 3.4a2.2 2.2 0 1 0 0 4.4 2.2 2.2 0 0 0 0-4.4Zm-3.8 9.5a3.8 3.8 0 0 1 7.6 0 .6.6 0 0 1-.6.6H8.8a.6.6 0 0 1-.6-.6Z" />,
  asn: <><circle cx="12" cy="5" r="2.7" /><circle cx="5" cy="18.4" r="2.7" /><circle cx="19" cy="18.4" r="2.7" /></>,
  screens: <path fillRule="evenodd" d="M3.4 5h17.2A1.4 1.4 0 0 1 22 6.4v11.2a1.4 1.4 0 0 1-1.4 1.4H3.4A1.4 1.4 0 0 1 2 17.6V6.4A1.4 1.4 0 0 1 3.4 5Zm1.6 3.2v6.6l3.7-3.3 2.9 2.4 3.4-3.4 4.4 4.3V8.2Z" />,
  dorks: <path fillRule="evenodd" d="M10.4 4a6.5 6.5 0 1 0 3.7 11.85l4.35 4.35 1.9-1.9-4.35-4.35A6.5 6.5 0 0 0 10.4 4Zm0 2.6a3.9 3.9 0 1 1 0 7.8 3.9 3.9 0 0 1 0-7.8Z" />,
  breach: <path d="M12 2.6 19 5.5v5c0 5.1-3.2 8.3-7 10.4-3.8-2.1-7-5.3-7-10.4v-5z" />,
  findings: <path d="M6.4 4.4h11l-2.4 3.9 2.4 3.9h-11z" />,
  reports: <path d="M7 2.8h6.5L18 7.2v12.9a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V3.8a1 1 0 0 1 1-1Z" />,
  ai: <rect x="7" y="7" width="10" height="10" rx="2.2" />,
  infogather: <circle cx="12" cy="12" r="2.7" />,
  vuln: <ellipse cx="12" cy="13.2" rx="4.2" ry="4.6" />,
  webapp: <path fillRule="evenodd" d="M3.3 4.6h17.4A1.3 1.3 0 0 1 22 5.9v12.2a1.3 1.3 0 0 1-1.3 1.3H3.3A1.3 1.3 0 0 1 2 18.1V5.9A1.3 1.3 0 0 1 3.3 4.6Zm1.2 4.7v8.4h15V9.3Z" />,
  database: <path d="M5 7c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7v11c0 1.5-3.1 2.7-7 2.7S5 19.5 5 18z" />,
  passwords: <circle cx="7.6" cy="12" r="4.2" />,
  wireless: <circle cx="12" cy="18.4" r="1.2" />,
  exploit: <circle cx="10.5" cy="15" r="6.3" />,
  postexploit: <rect x="3" y="4.6" width="18" height="14.8" rx="2" />,
  reporting: <rect x="5" y="4" width="14" height="17" rx="2" />,
  social: <path d="M4 5.2c0 7.6 3.1 12.6 8 12.6s8-5 8-12.6c-2.5 1-5.5 1.5-8 1.5S6.5 6.2 4 5.2Z" />,
  network: <circle cx="12" cy="12" r="8.4" />,
  forensics: <path d="M10 8.2 4.6 17.7A1.2 1.2 0 0 0 5.6 19.6h12.8a1.2 1.2 0 0 0 1-1.9L14 8.2z" />,
  cloud: <path d="M7.6 18h8.6a3.9 3.9 0 0 0 .4-7.8 5.4 5.4 0 0 0-10.3-1.4A3.6 3.6 0 0 0 7 18Z" />,
  // Settings groups — soft filled body under the crisp line (below).
  appearance: <path d="M12 3.5a8.5 8.5 0 0 0 0 17z" />,          // left half of the contrast disc
  locale: <circle cx="12" cy="12" r="8.5" />,                     // clock face body
  security: <rect x="4.6" y="10.4" width="14.8" height="9.6" rx="2.2" />, // padlock body
  opsec: <path d="M2.6 12S6 5.6 12 5.6 21.4 12 21.4 12 18 18.4 12 18.4 2.6 12 2.6 12Z" />, // eye almond
  medicus: <path d="M9.8 3.4h4.4v6h6v4.4h-6v6H9.8v-6h-6V9.4h6z" />, // medical cross
  help: <circle cx="12" cy="12" r="8.5" />,                       // help disc body
};

// The crisp line drawing.
const LINE: Record<SubIconName, ReactNode> = {
  recon: <><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="3.1" /><path d="M12 1.4V4.6M12 19.4V22.6M1.4 12H4.6M19.4 12H22.6" /></>,
  attrib: <><path d="M9.6 4.2V3.4a2.4 2.4 0 0 1 4.8 0v.8" /><rect x="5.2" y="4.2" width="13.6" height="16" rx="2.4" /><circle cx="12" cy="10" r="2.3" /><path d="M8.3 16.6a3.75 3.75 0 0 1 7.4 0" /></>,
  asn: <><circle cx="12" cy="5" r="2.2" /><circle cx="5" cy="18.4" r="2.2" /><circle cx="19" cy="18.4" r="2.2" /><path d="M10.5 6.6 6.3 16.4M13.5 6.6l4.2 9.8M7.2 18.4h9.6" /></>,
  screens: <><rect x="3.4" y="5" width="17.2" height="14" rx="2" /><circle cx="8.4" cy="10" r="1.5" /><path d="M4.4 16.4 9 12.4l3 2.5 3.5-3.5 4.1 4.1" /></>,
  dorks: <><circle cx="10.5" cy="10.5" r="6" /><path d="M14.8 14.8 20 20" /><path d="M9.4 8.7 7.5 10.5l1.9 1.9M11.6 8.7l1.9 1.8-1.9 1.9" /></>,
  breach: <><path d="M12 2.6 19 5.5v5c0 5.1-3.2 8.3-7 10.4-3.8-2.1-7-5.3-7-10.4v-5z" /><path d="M12.6 6.6 10 12h3l-1.8 5.2" /></>,
  findings: <><path d="M6.4 21.4V3" /><path d="M6.4 4.4h11l-2.4 3.9 2.4 3.9h-11" /></>,
  reports: <><path d="M7 2.8h6.6L18 7.1v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V3.8a1 1 0 0 1 1-1Z" /><path d="M13.5 2.9V7.2H18" /><path d="M9.4 11.6h5.2M9.4 14.6h5.2M9.4 17.6h3.6" /></>,
  ai: <><rect x="7" y="7" width="10" height="10" rx="2.2" /><circle cx="12" cy="12" r="2" /><path d="M9.5 3.6v3.4M14.5 3.6v3.4M9.5 17v3.4M14.5 17v3.4M3.6 9.5h3.4M3.6 14.5h3.4M17 9.5h3.4M17 14.5h3.4" /></>,
  infogather: <><path d="M2.6 12S6 5.6 12 5.6 21.4 12 21.4 12 18 18.4 12 18.4 2.6 12 2.6 12Z" /><circle cx="12" cy="12" r="2.7" /></>,
  vuln: <><ellipse cx="12" cy="13.2" rx="4.2" ry="4.6" /><path d="M12 8.6V6.4" /><path d="M10.5 5 12 6.4 13.5 5" /><path d="M7.9 11.4 5.3 10M7.8 14.4H5.2M8.1 17.2 5.7 18.8M16.1 11.4 18.7 10M16.2 14.4H18.8M15.9 17.2 18.3 18.8" /><path d="M8 13.4h8" /></>,
  webapp: <><rect x="3.3" y="4.6" width="17.4" height="14.8" rx="2" /><path d="M3.3 9.1h17.4" /><circle cx="6.3" cy="6.85" r=".55" fill="currentColor" stroke="none" /><circle cx="8.5" cy="6.85" r=".55" fill="currentColor" stroke="none" /></>,
  database: <><ellipse cx="12" cy="6" rx="7" ry="2.7" /><path d="M5 6v12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7V6" /><path d="M5 12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7" /></>,
  passwords: <><circle cx="7.6" cy="12" r="4.2" /><circle cx="7.6" cy="12" r="1.3" /><path d="M11.8 12H20.4" /><path d="M20.4 12v3M16.9 12v2.4" /></>,
  wireless: <><path d="M4.5 9.6a10.5 10.5 0 0 1 15 0" /><path d="M7.3 12.7a6.5 6.5 0 0 1 9.4 0" /><path d="M10 15.8a2.5 2.5 0 0 1 4 0" /><circle cx="12" cy="18.4" r="1" fill="currentColor" stroke="none" /></>,
  reveng: <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />,
  exploit: <><circle cx="10.5" cy="15" r="6.3" /><path d="M8.9 9.5h3.2v-1.9H8.9z" /><path d="M10.5 7.6C10.5 5.4 12.7 4.9 14 4.1" /><path d="M14 2.4V5.8M12.3 4.1h3.4M12.6 2.9l2.8 2.4M12.6 5.3l2.8-2.4" /></>,
  sniff: <><path d="M8.86 2.5C9.54 3.6 10.11 4.64 10.9 5.8C11.84 7.18 13.14 8.8 14.2 10.2C15.17 11.49 16.29 12.84 17 13.9C17.49 14.64 18.18 15.21 18.15 15.85C18.12 16.52 17.35 17.32 16.7 17.85C15.97 18.45 14.76 18.57 13.9 19.15C12.99 19.77 12.24 20.72 11.41 21.5" /><path d="M6.32 16.92C6.26 17.78 5.83 18.94 6.15 19.5C6.41 19.95 7.11 20.2 7.7 20.25C8.42 20.31 9.35 19.88 10.2 19.55C11.15 19.18 12.22 18.35 13.1 18.1C13.77 17.91 14.35 17.99 14.97 17.94" /></>,
  postexploit: <><rect x="3" y="4.6" width="18" height="14.8" rx="2" /><path d="M6.6 9.6 9.6 12l-3 2.4M12 14.4h5" /></>,
  forensics: <><path d="M10 2v6.2L4.6 17.7A1.2 1.2 0 0 0 5.6 19.6h12.8a1.2 1.2 0 0 0 1-1.9L14 8.2V2" /><path d="M8.5 2h7" /><path d="M7.2 15.4h9.6" /></>,
  reporting: <><rect x="5" y="4" width="14" height="17" rx="2" /><path d="M9 5.4V4.2a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v1.2z" /><path d="M8.6 10h6.8M8.6 13.4h6.8M8.6 16.8h4" /></>,
  social: <><path d="M4 5.2c0 7.6 3.1 12.6 8 12.6s8-5 8-12.6c-2.5 1-5.5 1.5-8 1.5S6.5 6.2 4 5.2Z" /><circle cx="9" cy="9.8" r="1" fill="currentColor" stroke="none" /><circle cx="15" cy="9.8" r="1" fill="currentColor" stroke="none" /><path d="M9.4 13.4c1.6 1.1 3.6 1.1 5.2 0" /></>,
  network: <><circle cx="12" cy="12" r="8.4" /><ellipse cx="12" cy="12" rx="3.6" ry="8.4" /><path d="M3.6 12h16.8M5.2 7h13.6M5.2 17h13.6" /></>,
  cloud: <path d="M7.6 18h8.6a3.9 3.9 0 0 0 .4-7.8 5.4 5.4 0 0 0-10.3-1.4A3.6 3.6 0 0 0 7 18Z" />,
  other: <><circle cx="5.5" cy="12" r="1.6" /><circle cx="12" cy="12" r="1.6" /><circle cx="18.5" cy="12" r="1.6" /></>,
  // Settings groups.
  // appearance — a contrast disc split down the middle (theme / light-dark).
  appearance: <><circle cx="12" cy="12" r="8.5" /><path d="M12 3.5V20.5" /></>,
  // locale — a clock face with hands (time & locale).
  locale: <><circle cx="12" cy="12" r="8.5" /><path d="M12 7v5l3.6 2.2" /></>,
  // security — a padlock (execution & security).
  security: <><rect x="4.6" y="10.4" width="14.8" height="9.6" rx="2.2" /><path d="M7.8 10.4V7.6a4.2 4.2 0 0 1 8.4 0v2.8" /><circle cx="12" cy="14.6" r="1.4" fill="currentColor" stroke="none" /><path d="M12 14.6v2.6" /></>,
  // opsec — an eye with a slash through it (stay hidden / OPSEC).
  opsec: <><path d="M2.6 12S6 5.6 12 5.6 21.4 12 21.4 12 18 18.4 12 18.4 2.6 12 2.6 12Z" /><circle cx="12" cy="12" r="2.7" /><path d="M4 4 20 20" /></>,
  // medicus — a medical cross (system health).
  medicus: <path d="M9.8 3.4h4.4v6h6v4.4h-6v6H9.8v-6h-6V9.4h6z" />,
  // help — a question mark inside a circle.
  help: <><circle cx="12" cy="12" r="8.5" /><path d="M9.3 9.4a2.8 2.8 0 0 1 5.4 1c0 1.9-2.7 2.4-2.7 4.1" /><circle cx="12" cy="17.6" r="1" fill="currentColor" stroke="none" /></>,
};

// Kali tool categories → icon name. Unknown categories fall back to 'other'.
const CAT_MAP: Record<string, SubIconName> = {
  'AI / LLM Testing': 'ai',
  'Information Gathering': 'infogather',
  'Vulnerability Analysis': 'vuln',
  'Web Application Analysis': 'webapp',
  'Database Assessment': 'database',
  'Password Attacks': 'passwords',
  'Wireless Attacks': 'wireless',
  'Reverse Engineering': 'reveng',
  'Exploitation Tools': 'exploit',
  'Sniffing & Spoofing': 'sniff',
  'Post Exploitation': 'postexploit',
  'Forensics': 'forensics',
  'Reporting': 'reporting',
  'Social Engineering': 'social',
  'Network Utilities': 'network',
  'Cloud Penetration Testing': 'cloud',
  'Other': 'other',
};
export function catIconName(category: string): SubIconName {
  return CAT_MAP[category] ?? 'other';
}

export default function SubtabIcon({ name, size = 15 }: { name: SubIconName; size?: number }) {
  // Each icon's drawn content fills a different slice of the 24×24 box, so raw they
  // look mis-sized next to each other. Measure the content and scale + centre every
  // icon to one optical footprint (≈18u, centred at 12,12). `non-scaling-stroke`
  // keeps the 1.7 line weight identical regardless of that per-icon scale.
  const g = useRef<SVGGElement>(null);
  useLayoutEffect(() => {
    const el = g.current;
    if (!el) return;
    el.querySelectorAll('*').forEach(s => s.setAttribute('vector-effect', 'non-scaling-stroke'));
    let bb: DOMRect;
    try { bb = el.getBBox(); } catch { return; }
    if (!bb.width || !bb.height) return;
    const s = 18 / Math.max(bb.width, bb.height);
    const cx = bb.x + bb.width / 2, cy = bb.y + bb.height / 2;
    el.setAttribute('transform',
      `translate(12 12) scale(${s.toFixed(4)}) translate(${(-cx).toFixed(3)} ${(-cy).toFixed(3)})`);
  }, [name]);
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true"
      style={{ display: 'block', flexShrink: 0 }}>
      <g ref={g}>
        {FILL[name] && (
          <g fill="currentColor" fillOpacity={0.22} stroke="none" fillRule="evenodd">{FILL[name]}</g>
        )}
        <g fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round">
          {LINE[name]}
        </g>
      </g>
    </svg>
  );
}
