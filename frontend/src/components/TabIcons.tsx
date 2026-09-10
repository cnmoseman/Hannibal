import { useLayoutEffect, useRef, type ReactNode } from 'react';

/**
 * Roman-god tab icons. Each workspace tab is represented by the emblem of the
 * god whose domain matches the tab's job:
 *   Laurel wreath          → Hannibal   — victory / the commander
 *   Jupiter (thunderbolt)  → Commands   — supreme authority
 *   Mercury (caduceus)     → OSINT      — the messenger, gathering intel
 *   Diana   (bow & arrow)  → Active     — the hunt
 *   Mars    (crossed swords) → Surus    — war
 *   Ceres   (wheat sheaf)  → Parser     — the harvest (raw output → grain)
 *   Vulcan  (hammer/anvil) → Tools      — the forge
 *   Apollo  (lyre)         → Report     — light, truth, the record
 *   Neptune (trident)      → Autopilot  — the deep autonomous voyage
 *   Janus   (two faces)    → Team Server — gates, connections, duality
 *
 * Hand-drawn vector paths (not font glyphs) so they render identically in every
 * browser/font — no tofu — and inherit the active tab colour via currentColor.
 */

export type GodName =
  | 'laurel' | 'jupiter' | 'mercury' | 'diana' | 'mars'
  | 'ceres' | 'vulcan' | 'apollo' | 'neptune' | 'janus';

const PATHS: Record<GodName, ReactNode> = {
  laurel: (
    <>
      <path d="M12 20.5C7.5 18.5 5.2 13.5 6.3 8" />
      <path d="M12 20.5C16.5 18.5 18.8 13.5 17.7 8" />
      <path d="M6.7 10.4 4.8 9.6M7.2 12.8 5.2 12.4M8.2 15 6.3 15M9.8 17 8.3 17.8" />
      <path d="M17.3 10.4 19.2 9.6M16.8 12.8 18.8 12.4M15.8 15 17.7 15M14.2 17 15.7 17.8" />
    </>
  ),
  jupiter: (
    <path d="M13.5 2.5 4.5 13.2H10l-1.3 8.3L19.5 10H13z" />
  ),
  mercury: (
    <>
      <circle cx="12" cy="4.6" r="1" />
      <path d="M12 5.6V19.4" />
      <path d="M12 7.6C10 6.2 7.8 6.4 6.4 7.8" />
      <path d="M12 9C10.4 8 8.8 8.2 7.6 9.2" />
      <path d="M12 7.6C14 6.2 16.2 6.4 17.6 7.8" />
      <path d="M12 9C13.6 8 15.2 8.2 16.4 9.2" />
      <path d="M12 10C9 10.4 9 12.4 12 12.8S15 14.8 12 15.2" />
      <path d="M12 10C15 10.4 15 12.4 12 12.8S9 14.8 12 15.2" />
    </>
  ),
  diana: (
    <>
      <path d="M8 3.5C13.5 8 13.5 16 8 20.5" />
      <path d="M8 3.5V20.5" />
      <path d="M4.5 12H19" />
      <path d="M15.8 8.8 19 12l-3.2 3.2" />
      <path d="M4.5 12 7 9.6M4.5 12 7 14.4" />
    </>
  ),
  mars: (
    // Two clashing swords (crossed). Each sword: a pointed blade, a short cross-guard,
    // grip and pommel; the two cross in the centre. Adapted from the Lucide "swords" glyph.
    <>
      <path d="M14.5 17.5 3 6V3H6L17.5 14.5" />
      <path d="M13 19 19 13" />
      <path d="M16 16 20 20" />
      <path d="M19 21 21 19" />
      <path d="M14.5 6.5 18 3H21V6L17.5 9.5" />
      <path d="M5 14 9 18" />
      <path d="M7 17 4 20" />
      <path d="M3 19 5 21" />
    </>
  ),
  ceres: (
    // An ear of wheat: a central stalk with a terminal grain and three symmetric pairs
    // of teardrop kernels angled up-and-out — reads clearly as wheat, not a bare stem.
    <>
      <path d="M12 20V7.2" />
      <path d="M12 7.2Q13 5.6 12 4Q11 5.6 12 7.2Z" />
      <path d="M12 9.6Q11 7.6 8.8 6.8Q9.8 8.8 12 9.6Z" />
      <path d="M12 9.6Q13 7.6 15.2 6.8Q14.2 8.8 12 9.6Z" />
      <path d="M12 12Q11 10 8.8 9.2Q9.8 11.2 12 12Z" />
      <path d="M12 12Q13 10 15.2 9.2Q14.2 11.2 12 12Z" />
      <path d="M12 14.4Q11 12.4 8.8 11.6Q9.8 13.6 12 14.4Z" />
      <path d="M12 14.4Q13 12.4 15.2 11.6Q14.2 13.6 12 14.4Z" />
    </>
  ),
  vulcan: (
    <>
      <path d="M3 12H16V13H13L12.5 14.5 13.5 17V18H7V17L8 14.5 7.5 13H6Z" />
      <rect x="6" y="7" width="3" height="4.4" rx="0.9" transform="rotate(-27 7.5 9.2)" />
      <path d="M8.8 8.5 17.3 4.2" strokeWidth={1.9} />
    </>
  ),
  apollo: (
    <>
      <path d="M8.5 20C4.5 16 4.3 9 7.2 4.8" />
      <path d="M15.5 20C19.5 16 19.7 9 16.8 4.8" />
      <path d="M7.2 4.8C9.4 6 14.6 6 16.8 4.8" />
      <path d="M8.5 20H15.5" />
      <path d="M9.6 18.4 10 6.6M12 18.4 12 6.1M14.4 18.4 14 6.6" />
    </>
  ),
  neptune: (
    <>
      <path d="M12 20.5V9" />
      <path d="M6 9V4.5M18 9V4.5M12 9V2.2" />
      <path d="M6 9H18" />
      <path d="M4.6 6 6 4 7.4 6M16.6 6 18 4 19.4 6M10.5 3.7 12 1.7 13.5 3.7" />
      <path d="M10 20.5H14" />
    </>
  ),
  janus: (
    <>
      <path d="M12 3V21" />
      <path d="M12 6C9.5 6 7.5 7.5 7.5 10C7.5 12.5 9.5 14 12 14" />
      <path d="M12 6C14.5 6 16.5 7.5 16.5 10C16.5 12.5 14.5 14 12 14" />
      <path d="M7.5 10H5M9 7 7.5 5.5M9 13 7.5 14.5" />
      <path d="M16.5 10H19M15 7 16.5 5.5M15 13 16.5 14.5" />
      <path d="M9.5 17H14.5" />
    </>
  ),
};

// Soft duotone fills — a translucent silhouette of each emblem's mass under the line, matching
// the engraved-duotone sub-tab icons so the top tabs read at the same weight. currentColor +
// fillOpacity, so they recolor with the active-tab accent.
const FILL: Record<GodName, ReactNode> = {
  laurel: <><path d="M12 20.5C7.6 18.6 5.4 13.7 6.4 8.2 6.6 13 8.6 17.4 12 19.3Z" /><path d="M12 20.5C16.4 18.6 18.6 13.7 17.6 8.2 17.4 13 15.4 17.4 12 19.3Z" /></>,
  jupiter: <path d="M13.5 2.5 4.5 13.2H10l-1.3 8.3L19.5 10H13z" />,
  mercury: <><path d="M12 9.9C9.2 10.3 9.2 12.5 12 12.9 14.8 12.5 14.8 10.3 12 9.9Z" /><path d="M12 12.9C9.2 13.3 9.2 15.5 12 15.9 14.8 15.5 14.8 13.3 12 12.9Z" /><circle cx="12" cy="4.6" r="1.4" /></>,
  diana: <path d="M8 3.5C13.5 8 13.5 16 8 20.5 8 15 8 8 8 3.5Z" />,
  mars: <><path d="M3 3H6L17.6 14.6 14.6 17.6 3 6Z" /><path d="M21 3H18L14 7 15.9 8.9 21 4Z" /></>,
  ceres: <><path d="M12 7.2Q13 5.6 12 4Q11 5.6 12 7.2Z" /><path d="M12 9.6Q11 7.6 8.8 6.8Q9.8 8.8 12 9.6Z" /><path d="M12 9.6Q13 7.6 15.2 6.8Q14.2 8.8 12 9.6Z" /><path d="M12 12Q11 10 8.8 9.2Q9.8 11.2 12 12Z" /><path d="M12 12Q13 10 15.2 9.2Q14.2 11.2 12 12Z" /><path d="M12 14.4Q11 12.4 8.8 11.6Q9.8 13.6 12 14.4Z" /><path d="M12 14.4Q13 12.4 15.2 11.6Q14.2 13.6 12 14.4Z" /></>,
  vulcan: <><path d="M3 12H16V13H13L12.5 14.5 13.5 17V18H7V17L8 14.5 7.5 13H6Z" /><rect x="6" y="7" width="3" height="4.4" rx="0.9" transform="rotate(-27 7.5 9.2)" /></>,
  apollo: <path d="M7.2 4.8C4.3 9 4.5 16 8.5 20H15.5C19.5 16 19.7 9 16.8 4.8 14.6 6 9.4 6 7.2 4.8Z" />,
  neptune: <path d="M4.4 6.2 6 3.6 7.6 6.2ZM16.4 6.2 18 3.6 19.6 6.2ZM10.3 3.9 12 1.4 13.7 3.9ZM6 8H18V10H6Z" />,
  janus: <><path d="M12 6C9.5 6 7.5 7.5 7.5 10 7.5 12.5 9.5 14 12 14Z" /><path d="M12 6C14.5 6 16.5 7.5 16.5 10 16.5 12.5 14.5 14 12 14Z" /></>,
};

/**
 * Per-icon normalization: each emblem's drawn content fills a different slice of
 * the 24×24 box, so raw they look mis-sized next to each other. These transforms
 * scale + centre every icon to the same optical footprint (largest content
 * dimension ≈ 17u, centred at 12,12). The `.tab-ico svg *{ vector-effect:
 * non-scaling-stroke }` rule (index.css) keeps the 1.7u line weight identical
 * regardless of the scale, so only the size is normalized — never the stroke.
 */
const NORM: Record<GodName, { s: number; tx: number; ty: number }> = {
  laurel:  { s: 1.181, tx: -2.17, ty: -4.83 },
  jupiter: { s: 0.895, tx: 1.26,  ty: 1.26 },
  mercury: { s: 1.076, tx: -0.91, ty: -0.37 },
  diana:   { s: 1.0,   tx: 0.25,  ty: 0 },
  mars:    { s: 0.83,  tx: 2.04,  ty: 2.04 },
  ceres:   { s: 1.06,  tx: -0.72, ty: -0.72 },
  vulcan:  { s: 1.189, tx: -0.07, ty: -1.2 },
  apollo:  { s: 1.104, tx: -1.25, ty: -1.69 },
  neptune: { s: 0.904, tx: 1.15,  ty: 1.97 },
  janus:   { s: 1.0,   tx: 0,     ty: 0 },
};

export default function TabIcon({ name, size = 15 }: { name: GodName; size?: number }) {
  const n = NORM[name];
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <g transform={`translate(${n.tx} ${n.ty}) scale(${n.s})`}>
        <g fill="currentColor" fillOpacity={0.22} stroke="none">{FILL[name]}</g>
        {PATHS[name]}
      </g>
    </svg>
  );
}

// Utility-tab glyphs (Tools panel inner tabs + top-bar Audit/Settings), same engraved-duotone
// language as the god emblems. Drawn to fill the 24-box, so no per-icon normalization is needed.
export type UtilIconName = 'toolbox' | 'apis' | 'proxy' | 'audit' | 'settings';

const UTIL_LINE: Record<UtilIconName, ReactNode> = {
  toolbox: <><rect x="3.2" y="9" width="17.6" height="10.4" rx="1.8" /><path d="M3.2 12.6h17.6" /><path d="M8.8 9V7.4A1.6 1.6 0 0 1 10.4 5.8h3.2A1.6 1.6 0 0 1 15.2 7.4V9" /><rect x="10.4" y="10.8" width="3.2" height="3.4" rx="0.6" /></>,
  apis: <><rect x="3.5" y="9.4" width="9.5" height="5.2" rx="2.6" /><path d="M13 11h3.4a2 2 0 0 1 0 4H13" /><path d="M16.4 9.4V7.2M19 9.4V7.2M16.4 16.6v2.2M19 16.6v2.2" /></>,
  proxy: <><circle cx="12" cy="12" r="3.1" /><path d="M4.6 8h3.8M4.6 8 6.5 6.3M4.6 8 6.5 9.7" /><path d="M19.4 16h-3.8M19.4 16 17.5 14.3M19.4 16 17.5 17.7" /><path d="M9.6 10.4 5.4 8M14.4 13.6 18.6 16" /></>,
  audit: <><path d="M3.4 12a8.6 8.6 0 1 0 3-6.6L3.4 8" /><path d="M3.4 4.2v4h4" /><path d="M12 8.2v4l3 1.9" /></>,
  settings: <><circle cx="12" cy="12" r="3.1" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" /></>,
};

const UTIL_FILL: Record<UtilIconName, ReactNode> = {
  toolbox: <><rect x="3.2" y="12.6" width="17.6" height="6.8" /><path d="M8.8 9V7.4A1.6 1.6 0 0 1 10.4 5.8h3.2A1.6 1.6 0 0 1 15.2 7.4V9Z" /></>,
  apis: <rect x="4.5" y="9.5" width="10" height="5" rx="2.5" />,
  proxy: <circle cx="12" cy="12" r="3.1" />,
  audit: <path d="M12 12 12 4A8 8 0 1 0 18.76 16.28Z" />,
  settings: <circle cx="12" cy="12" r="3.2" />,
};

export function UtilityIcon({ name, size = 15 }: { name: UtilIconName; size?: number }) {
  // Normalize every utility glyph to one optical footprint (largest content dim ≈ 18u, centred),
  // matching the sub-tab icons — so a sparse/short drawing (the plug, the relay) isn't rendered
  // visibly smaller than the toolbox. non-scaling-stroke keeps the 1.7u line weight through the
  // scale, so only size is normalized, never the stroke.
  const ref = useRef<SVGGElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.removeAttribute('transform');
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
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <g ref={ref}>
        <g fill="currentColor" fillOpacity={0.22} stroke="none">{UTIL_FILL[name]}</g>
        {UTIL_LINE[name]}
      </g>
    </svg>
  );
}
