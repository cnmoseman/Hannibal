// Single source of truth for finding-severity colour + grouping across every HC surface.
//
// Palette ("Red-High / Green-Low"): critical & high = red, medium = amber, low = green, info = muted.
// Chosen so a finding reads the same hue wherever it appears (Findings/Report, Team, Active funnel,
// Parser, AI parser review). NOTE: critical and high deliberately share red.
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
  critical: 'var(--red)', high: 'var(--red)', medium: 'var(--yellow)',
  low: 'var(--green)', info: 'var(--text-muted)',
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
