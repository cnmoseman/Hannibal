// Brand cipher — restyle UI chrome text into the ĦΔΠΠΙΒΔŁ wordmark's letterforms.
//
// This walks rendered text nodes and swaps the six logo letters to their Greek/
// barred look-alikes. It is PURELY a display transform: React state, props, and
// the DOM's data attributes are never changed, so commands still copy/run and
// real data (domains, IPs, hashes, output) is never corrupted — because every
// data/functional surface is on the denylist below and is left untouched.

// Uppercase only — Title Case words keep their lowercase letters Latin (calm),
// while ALL-CAPS labels get the full wordmark treatment.
const GREEK: Record<string, string> = {
  A: 'Δ', N: 'Π', B: 'Β', I: 'Ι', H: 'Ħ', L: 'Ł',
};
const CIPHER_RE = /[ANBIHL]/g;

export function greekify(s: string): string {
  return s.replace(CIPHER_RE, c => GREEK[c] ?? c);
}

// The inverse cipher — recover the real word from the ciphered glyphs. The mapping is a
// bijection (Δ/Π/Β/Ι/Ħ/Ł are produced by exactly one Latin letter and never occur in this
// app's English chrome otherwise), so this is lossless for our purposes.
const UNGREEK: Record<string, string> = {
  'Δ': 'A', 'Π': 'N', 'Β': 'B', 'Ι': 'I', 'Ħ': 'H', 'Ł': 'L',
};
const UNCIPHER_RE = /[ΔΠΒΙĦŁ]/g;

export function ungreekify(s: string): string {
  return s.replace(UNCIPHER_RE, c => UNGREEK[c] ?? c);
}

// Elements whose ACCESSIBLE NAME is computed from their visible text — so once we cipher that
// text, a screen reader would announce meaningless glyphs (and may switch to Greek pronunciation).
// For these we mirror the real word into an aria-label so assistive tech reads the true text while
// sighted users keep the wordmark glyphs. Plain span/div are excluded (aria-label is ignored on
// them without a role, and they're rarely the accessible name anyway).
const NAME_TAGS = new Set(['BUTTON', 'A', 'SUMMARY', 'TH', 'LABEL', 'LEGEND', 'DT',
  'H1', 'H2', 'H3', 'H4', 'H5', 'H6']);

function labelTarget(el: Element | null): HTMLElement | null {
  // Walk up to the nearest naming element (semantic tag or an element with an explicit role),
  // but stop at the first block so we don't hang a label on a far-off ancestor.
  let steps = 0;
  while (el && steps < 4) {
    if (el instanceof HTMLElement && (NAME_TAGS.has(el.tagName) || el.hasAttribute('role'))) return el;
    el = el.parentElement;
    steps++;
  }
  return null;
}

// After a text node is ciphered, ensure its naming element exposes the real word to AT. Only sets
// aria-label when we don't already have one (never clobbers an intentional label), and only the
// ciphered (Greek) glyphs are reversed — any other text is left as-is.
function ensureAccessibleName(node: Text): void {
  const target = labelTarget(node.parentElement);
  if (!target || target.hasAttribute('aria-label')) return;
  const real = ungreekify(target.textContent || '').trim();
  if (real) target.setAttribute('aria-label', real);
}

// Elements whose text is DATA or FUNCTIONAL — never cipher inside these.
const DENY_TAGS = new Set(['INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'CODE', 'PRE', 'SCRIPT', 'STYLE', 'SVG', 'PATH']);
const DENY_CLASSES = [
  'message-content',     // chat: assistant prose, command blocks, outputs
  'terminal-output',     // command output
  'chat-input',          // composer
  'audit-entry',         // audit log rows (command + timestamp)
  'audit-command',
  'engagement-card',     // engagement names, meta, scope values
  'logo',                // already the wordmark
];

function isExcluded(el: Element | null): boolean {
  while (el) {
    if (DENY_TAGS.has(el.tagName)) return true;
    if (el instanceof HTMLElement) {
      // Explicit opt-in: re-enable the cipher for chrome text nested inside a
      // data-nogreek region (e.g. the Proxy tab's prose within the Tools body).
      // DENY_TAGS is checked first each level, so data (input/textarea/code/select)
      // under a data-greek region still stays Latin.
      if (el.dataset.greek !== undefined) return false;
      if (el.dataset.nogreek !== undefined) return true;
      for (const c of DENY_CLASSES) if (el.classList.contains(c)) return true;
    }
    el = el.parentElement;
  }
  return false;
}

function processTextNode(node: Text): void {
  const v = node.nodeValue;
  if (!v) return;
  if (isExcluded(node.parentElement)) return;
  const next = greekify(v); // idempotent: re-runs are no-ops, so the observer can't loop
  if (next !== v) {
    node.nodeValue = next;
    // Mirror the real word into the naming element's aria-label so screen readers announce it
    // (the visible glyphs stay). Attribute writes aren't observed, so this can't loop.
    ensureAccessibleName(node);
  }
}

function walk(root: Node): void {
  if (root.nodeType === Node.TEXT_NODE) { processTextNode(root as Text); return; }
  if (root.nodeType !== Node.ELEMENT_NODE) return;
  if (isExcluded(root as Element)) return;
  const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const texts: Text[] = [];
  for (let n = tw.nextNode(); n; n = tw.nextNode()) texts.push(n as Text);
  texts.forEach(processTextNode);
}

let installed = false;

export function installGreekify(): void {
  if (installed) return;
  installed = true;
  walk(document.body);

  // Coalesce mutation bursts into ONE pass per animation frame. Streaming chat and live
  // scan tables emit hundreds of characterData/childList mutations a second; running the
  // transform synchronously per mutation (each walking a node's ancestor chain through the
  // denylist) is what made typing and streaming feel heavy. Batching keeps the exact same
  // visual result — the transform is idempotent — but pays for it at most once per frame,
  // and not at all while the tab is backgrounded (rAF doesn't fire when hidden).
  const pendingRoots = new Set<Node>();   // added subtrees to walk
  const pendingText = new Set<Text>();    // characterData targets to re-check
  let scheduled = false;

  const flush = (): void => {
    scheduled = false;
    const roots = [...pendingRoots];
    const texts = [...pendingText];
    pendingRoots.clear();
    pendingText.clear();
    roots.forEach(walk);
    // Skip text nodes already covered by a walked root (walk handles their subtree).
    texts.forEach(n => { if (!pendingRoots.has(n)) processTextNode(n); });
  };

  const schedule = (): void => {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(flush);
  };

  const obs = new MutationObserver(records => {
    for (const r of records) {
      if (r.type === 'characterData') pendingText.add(r.target as Text);
      else r.addedNodes.forEach(n => pendingRoots.add(n));
    }
    schedule();
  });
  obs.observe(document.body, { childList: true, characterData: true, subtree: true });
}
