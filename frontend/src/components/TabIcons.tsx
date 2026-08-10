import type { ReactNode } from 'react';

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
      <g transform={`translate(${n.tx} ${n.ty}) scale(${n.s})`}>{PATHS[name]}</g>
    </svg>
  );
}
