// A link target is only safe as an href when it uses http(s). Content-derived URLs
// (LLM dork/attribution "sources", OSINT results) could be a javascript:/data: URL
// that executes in the app origin — which hosts the vault and authenticated APIs —
// when the operator clicks the "citation". React does NOT block such hrefs, so we
// gate them here. Returns the URL when safe, else undefined so React omits the href
// entirely and the anchor renders as inert text. See audit findings M13, L6.
export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  const trimmed = url.trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return undefined;
}
