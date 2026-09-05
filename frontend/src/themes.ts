// Theme palette — 7 rainbow hues × 3 shade variants (light / normal / dark) = 21 themes.
// Each theme rebinds the existing --purple* CSS variables so the rest of the UI
// (which already uses those vars) follows along.

export interface Theme {
  id: string;         // "blue-normal"
  hue: string;        // "blue"
  shade: 'light' | 'normal' | 'dark';
  label: string;      // "Blue"
  primary: string;    // --purple
  bright: string;     // --purple-bright
  dim: string;        // --purple-dim
  bg: string;         // --purple-bg
  rgb: string;        // "59,130,246" — used for inline rgba(var(--purple-rgb), …)
  brightRgb: string;
}

// Each hue defines three full themes (light/normal/dark).
// Color stops borrowed from Tailwind's palette so the shades are visually consistent.
interface HueDef {
  hue: string;
  label: string;
  light:  { primary: string; bright: string; dim: string; bg: string; rgb: string; brightRgb: string };
  normal: { primary: string; bright: string; dim: string; bg: string; rgb: string; brightRgb: string };
  dark:   { primary: string; bright: string; dim: string; bg: string; rgb: string; brightRgb: string };
}

const HUES: HueDef[] = [
  // ── Antiquity palette — Carthage / classical Mediterranean world ──
  {
    hue: 'scarlet', label: 'Scarlet',   // war-banner red (brighter than oxblood)
    light:  { primary: '#ff6b4a', bright: '#ff9277', dim: '#c1331b', bg: '#2a0f0b', rgb: '255,107,74',  brightRgb: '255,146,119' },
    normal: { primary: '#e8482a', bright: '#ff6b4a', dim: '#9e2a16', bg: '#1f0a07', rgb: '232,72,42',   brightRgb: '255,107,74'  },
    dark:   { primary: '#b8351c', bright: '#e8482a', dim: '#7a2012', bg: '#170604', rgb: '184,53,28',   brightRgb: '232,72,42'   },
  },
  {
    hue: 'ember', label: 'Ember',        // forge fire / war beacon orange
    light:  { primary: '#f08a3c', bright: '#f7ab6b', dim: '#b35a16', bg: '#2a170a', rgb: '240,138,60',  brightRgb: '247,171,107' },
    normal: { primary: '#db6a1e', bright: '#f08a3c', dim: '#8f4512', bg: '#1f1006', rgb: '219,106,30',  brightRgb: '240,138,60'  },
    dark:   { primary: '#a8500f', bright: '#db6a1e', dim: '#6e360b', bg: '#170b04', rgb: '168,80,15',   brightRgb: '219,106,30'  },
  },
  {
    hue: 'saffron', label: 'Saffron',    // golden spice-trade yellow
    light:  { primary: '#f2c84b', bright: '#f8de86', dim: '#b8902a', bg: '#2a2009', rgb: '242,200,75',  brightRgb: '248,222,134' },
    normal: { primary: '#e0b02f', bright: '#f2c84b', dim: '#94701c', bg: '#1f1706', rgb: '224,176,47',  brightRgb: '242,200,75'  },
    dark:   { primary: '#b08820', bright: '#e0b02f', dim: '#6e5414', bg: '#171105', rgb: '176,136,32',  brightRgb: '224,176,47'  },
  },
  {
    hue: 'laurel', label: 'Laurel',      // olive / victory wreath green
    light:  { primary: '#9aad4e', bright: '#bccb7e', dim: '#5e6e26', bg: '#1a2009', rgb: '154,173,78',  brightRgb: '188,203,126' },
    normal: { primary: '#7c8f36', bright: '#9aad4e', dim: '#4a571f', bg: '#131806', rgb: '124,143,54',  brightRgb: '154,173,78'  },
    dark:   { primary: '#5e6e26', bright: '#7c8f36', dim: '#3a4518', bg: '#0d1104', rgb: '94,110,38',   brightRgb: '124,143,54'  },
  },
  {
    hue: 'aegean', label: 'Aegean',      // Mediterranean sea azure
    light:  { primary: '#45b0d6', bright: '#74cce8', dim: '#1f6e8c', bg: '#0a2330', rgb: '69,176,214',  brightRgb: '116,204,232' },
    normal: { primary: '#2693bd', bright: '#45b0d6', dim: '#185a73', bg: '#061824', rgb: '38,147,189',  brightRgb: '69,176,214'  },
    dark:   { primary: '#1c7196', bright: '#2693bd', dim: '#124a61', bg: '#04111c', rgb: '28,113,150',  brightRgb: '38,147,189'  },
  },
  {
    hue: 'lapis', label: 'Lapis',        // lapis lazuli royal blue
    light:  { primary: '#5a6fd6', bright: '#8593e6', dim: '#2e3a99', bg: '#0f1230', rgb: '90,111,214',  brightRgb: '133,147,230' },
    normal: { primary: '#3a4fbf', bright: '#5a6fd6', dim: '#232e8c', bg: '#0a0d24', rgb: '58,79,191',   brightRgb: '90,111,214'  },
    dark:   { primary: '#2c3c99', bright: '#3a4fbf', dim: '#1c2670', bg: '#06081c', rgb: '44,60,153',   brightRgb: '58,79,191'   },
  },
  {
    hue: 'amethyst', label: 'Amethyst',  // gemstone violet
    light:  { primary: '#a96fe0', bright: '#c39bec', dim: '#6d2db5', bg: '#1e1030', rgb: '169,111,224', brightRgb: '195,155,236' },
    normal: { primary: '#8c4fd1', bright: '#a96fe0', dim: '#56229e', bg: '#160a24', rgb: '140,79,209',  brightRgb: '169,111,224' },
    dark:   { primary: '#6d35b0', bright: '#8c4fd1', dim: '#431a7e', bg: '#0f061c', rgb: '109,53,176',  brightRgb: '140,79,209'  },
  },
  // ── Carthage palette — signature brand candidates for the default accent ──
  {
    hue: 'oxblood', label: 'Oxblood',
    light:  { primary: '#e35a52', bright: '#f08a82', dim: '#9b1c1c', bg: '#2a0f0f', rgb: '227,90,82',  brightRgb: '240,138,130' },
    normal: { primary: '#c0352f', bright: '#e35a52', dim: '#7f1d1d', bg: '#1f0808', rgb: '192,53,47',  brightRgb: '227,90,82'   },
    dark:   { primary: '#9b1c1c', bright: '#c0352f', dim: '#5e1212', bg: '#170505', rgb: '155,28,28',  brightRgb: '192,53,47'   },
  },
  {
    hue: 'bronze', label: 'Bronze',
    light:  { primary: '#e0b063', bright: '#efce93', dim: '#a9742f', bg: '#2a1d0a', rgb: '224,176,99', brightRgb: '239,206,147' },
    normal: { primary: '#c08a3e', bright: '#e0b063', dim: '#8a5e22', bg: '#1f1505', rgb: '192,138,62', brightRgb: '224,176,99'  },
    dark:   { primary: '#94692c', bright: '#c08a3e', dim: '#6b4a1c', bg: '#171005', rgb: '148,105,44', brightRgb: '192,138,62'  },
  },
  {
    hue: 'verdigris', label: 'Verdigris',
    light:  { primary: '#45c2b1', bright: '#73d6c8', dim: '#1f7a6b', bg: '#0a2a26', rgb: '69,194,177',  brightRgb: '115,214,200' },
    normal: { primary: '#239e8c', bright: '#45c2b1', dim: '#155a4f', bg: '#06201c', rgb: '35,158,140',  brightRgb: '69,194,177'  },
    dark:   { primary: '#1a7567', bright: '#239e8c', dim: '#0f4a40', bg: '#041814', rgb: '26,117,103',  brightRgb: '35,158,140'  },
  },
  {
    hue: 'tyrian', label: 'Tyrian',
    light:  { primary: '#cf5d9b', bright: '#e088b8', dim: '#9c2f6b', bg: '#2a0f20', rgb: '207,93,155',  brightRgb: '224,136,184' },
    normal: { primary: '#ad3a78', bright: '#cf5d9b', dim: '#74214f', bg: '#1f0a17', rgb: '173,58,120',  brightRgb: '207,93,155'  },
    dark:   { primary: '#84285a', bright: '#ad3a78', dim: '#531636', bg: '#170511', rgb: '132,40,90',   brightRgb: '173,58,120'  },
  },
  {
    hue: 'steel', label: 'Steel',
    light:  { primary: '#6f9fd1', bright: '#98bbe0', dim: '#3d6da3', bg: '#0d1830', rgb: '111,159,209', brightRgb: '152,187,224' },
    normal: { primary: '#487fbb', bright: '#6f9fd1', dim: '#2c5180', bg: '#0a1324', rgb: '72,127,187',  brightRgb: '111,159,209' },
    dark:   { primary: '#345f93', bright: '#487fbb', dim: '#1f4068', bg: '#060e1c', rgb: '52,95,147',   brightRgb: '72,127,187'  },
  },
];

function buildThemes(): Theme[] {
  const out: Theme[] = [];
  for (const h of HUES) {
    for (const shade of ['light', 'normal', 'dark'] as const) {
      const c = h[shade];
      const label = shade === 'normal' ? h.label : `${shade[0].toUpperCase()}${shade.slice(1)} ${h.label}`;
      out.push({
        id: `${h.hue}-${shade}`,
        hue: h.hue,
        shade,
        label,
        ...c,
      });
    }
  }
  return out;
}

export const THEMES: Theme[] = buildThemes();
export const DEFAULT_THEME_ID = 'bronze-normal';
const STORAGE_KEY = 'redteam.theme';

export function getThemeById(id: string): Theme {
  return THEMES.find(t => t.id === id) ?? THEMES.find(t => t.id === DEFAULT_THEME_ID)!;
}

// Foreground ink to place ON an accent-colored background (solid button, checked
// switch track, active swatch ring/check). White reads on a dark accent; near-black
// reads on a pale one. Chosen by the accent's WCAG relative luminance — the crossover
// (~0.179) is where white and black give equal contrast — so light hues (Light Saffron,
// Light Bronze, …) get dark ink instead of the old invisible white. rgb is the theme's
// "r,g,b" string.
export function onAccent(rgb: string): string {
  const parts = rgb.split(',').map(n => parseInt(n.trim(), 10) / 255);
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  const [r, g, b] = parts;
  const L = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
  return L > 0.179 ? '#111111' : '#ffffff';
}

export function applyTheme(theme: Theme): void {
  const r = document.documentElement.style;
  r.setProperty('--purple', theme.primary);
  r.setProperty('--purple-bright', theme.bright);
  r.setProperty('--purple-dim', theme.dim);
  // Foreground ink for text/glyphs sitting ON the accent (buttons, switch knob). Computed
  // from the accent luminance so it stays legible on both dark and pale accents.
  r.setProperty('--on-accent', onAccent(theme.rgb));
  r.setProperty('--on-accent-bright', onAccent(theme.brightRgb));
  // Highlight/selected background: a TRANSLUCENT tint of the accent (not the
  // theme's dark hex) so "selected" boxes read as a light accent tint in light
  // mode and a subtle accent tint in dark mode.
  r.setProperty('--purple-bg', `rgba(${theme.rgb}, 0.15)`);
  r.setProperty('--purple-bg-strong', `rgba(${theme.rgb}, 0.22)`);
  r.setProperty('--purple-rgb', theme.rgb);
  r.setProperty('--purple-bright-rgb', theme.brightRgb);
}

export function loadSavedTheme(): Theme {
  try {
    const id = localStorage.getItem(STORAGE_KEY);
    if (id) return getThemeById(id);
  } catch {}
  return getThemeById(DEFAULT_THEME_ID);
}

export function saveTheme(id: string): void {
  try { localStorage.setItem(STORAGE_KEY, id); } catch {}
}

// ── Beige mode — a locked "reward" appearance, unlocked via the Konami code.
// Beige (the parchment palette) is hidden from the mode picker until found.
const BEIGE_KEY = 'redteam.beigeUnlocked';
export function isBeigeUnlocked(): boolean {
  try { return localStorage.getItem(BEIGE_KEY) === '1'; } catch { return false; }
}
export function unlockBeige(): void {
  try { localStorage.setItem(BEIGE_KEY, '1'); } catch {}
}

// ── Light / dark mode (the neutral base palette; independent of accent hue) ──
export type Mode = 'light' | 'dark' | 'beige';
const MODE_KEY = 'redteam.mode';

export function applyMode(mode: Mode): void {
  document.documentElement.setAttribute('data-mode', mode);
}

export function loadSavedMode(): Mode {
  try {
    const m = localStorage.getItem(MODE_KEY);
    if (m === 'light' || m === 'dark') return m;
    if (m === 'beige') return isBeigeUnlocked() ? 'beige' : 'dark';   // locked reward
  } catch {}
  // default to dark (paired with the bronze-normal accent) regardless of OS preference
  return 'dark';
}

export function saveMode(mode: Mode): void {
  try { localStorage.setItem(MODE_KEY, mode); } catch {}
}
