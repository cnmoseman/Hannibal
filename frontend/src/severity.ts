// Single source of truth for finding-severity colour + grouping across every HC surface.
//
// Palette "Colorblind-Safe" (Okabe-Ito derived): five DISTINCT hues — critical = red,
// high = orange, medium = gold, low = bluish-green, info = blue — spaced by lightness as
// well as hue so they survive deuteranopia/protanopia. Each is a dedicated --sev-* token (defined
// per mode in styles/index.css, AA-verified against the Badge/StatTile color-mix formulas), so
// a finding reads the same hue wherever it appears (Findings/Report, Team, Active funnel,
// Parser, AI parser review) and matches the CP dashboard for HC<->CP parity. Critical and High
// are now separately coloured (they used to share red).
//
// Findings group into FIVE collapsible severity buckets — Info is its own group (not folded into Low).
//
// This is the per-FINDING scale only. The CVE CVSS-band scale (bandColor) and the priority-heat
// scale (scoreColor) in ActiveFunnelPanel are separate legends and intentionally keep their own maps.

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = typeof SEVERITY_ORDER[number];

export const SEVERITY_LABEL: Record<string, string> = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info',
};

const SEV_COLOR: Record<string, string> = {
  critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)',
  low: 'var(--sev-low)', info: 'var(--sev-info)',
};

/** Theme-var colour for a severity; unknown/blank → muted. */
export function severityColor(sev?: string): string {
  return SEV_COLOR[(sev || 'info').toLowerCase()] ?? 'var(--text-muted)';
}

/** Normalise any severity string to one of the five buckets; unrecognised → info. */
export function severityBucket(sev?: string): Severity {
  const s = (sev || 'info').toLowerCase();
  return (SEVERITY_ORDER as readonly string[]).includes(s) ? (s as Severity) : 'info';
}
