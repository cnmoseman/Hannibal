import { useState, useEffect, useRef, useMemo } from 'react';
import { Modal } from './ui';

export interface PaletteAction {
  id: string;
  label: string;
  hint?: string;            // right-aligned hint (e.g. shortcut, group)
  keywords?: string;        // extra search terms
  run: () => void;
}

interface Props {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
}

// Lightweight subsequence fuzzy match: every char of the query appears in order.
function matches(q: string, hay: string): boolean {
  if (!q) return true;
  let i = 0;
  for (const c of hay) if (c === q[i]) { if (++i === q.length) return true; }
  return i === q.length;
}

/** Command palette (Ctrl/Cmd+K). Fuzzy-filterable action list with full keyboard nav. */
export function CommandPalette({ open, onClose, actions }: Props) {
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  // Reset and focus whenever it opens.
  useEffect(() => {
    if (open) { setQ(''); setSel(0); requestAnimationFrame(() => inputRef.current?.focus()); }
  }, [open]);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return actions;
    return actions.filter(a => matches(needle, (a.label + ' ' + (a.keywords ?? '')).toLowerCase()));
  }, [q, actions]);

  // Keep selection in range as the filter narrows.
  useEffect(() => { setSel(s => Math.min(s, Math.max(0, filtered.length - 1))); }, [filtered.length]);

  // Scroll the active row into view.
  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-idx="${sel}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [sel]);

  if (!open) return null;

  const run = (a?: PaletteAction) => { if (a) { onClose(); a.run(); } };

  function onKey(e: React.KeyboardEvent) {
    if (e.key === 'ArrowDown') { e.preventDefault(); setSel(s => Math.min(s + 1, filtered.length - 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setSel(s => Math.max(s - 1, 0)); }
    else if (e.key === 'Enter') { e.preventDefault(); run(filtered[sel]); }
    else if (e.key === 'Escape') { e.preventDefault(); onClose(); }
    // Focus trap: the input is the sole focusable control, so keep Tab from
    // leaking to the app mounted behind the modal.
    else if (e.key === 'Tab') { e.preventDefault(); }
  }

  const hasResults = filtered.length > 0;
  const activeId = hasResults ? `palette-opt-${sel}` : undefined;

  // Shared <Modal> owns the backdrop, click-outside, scroll-lock, LIFO stacking and
  // enter/exit animation. It does NOT intercept Arrow/Enter, so the combobox's roving
  // keyboard nav on the input below survives untouched. The `.palette` flex-column +
  // max-height layout is reproduced via `card` so the input stays pinned while the
  // list scrolls internally (what scrollIntoView relies on).
  return (
    <Modal
      dismissable
      onClose={onClose}
      ariaLabel="Command palette"
      align="top"
      maxWidth={560}
      accent={false}
      padding="0"
      card={{ display: 'flex', flexDirection: 'column', maxHeight: '60vh', overflow: 'hidden',
        background: 'var(--bg-surface)', borderRadius: 'var(--radius-lg)' }}
      overlay={{ padding: '14vh 16px 24px',
        background: 'color-mix(in srgb, var(--bg-black) 55%, transparent)',
        backdropFilter: 'blur(2px)', WebkitBackdropFilter: 'blur(2px)' }}
    >
      <input
        ref={inputRef}
        className="palette-input"
        type="text"
        role="combobox"
        aria-expanded="true"
        aria-controls="palette-listbox"
        aria-activedescendant={activeId}
        aria-autocomplete="list"
        aria-label="Type a command or search"
        placeholder="Type a command or search…"
        value={q}
        onChange={e => { setQ(e.target.value); setSel(0); }}
        onKeyDown={onKey}
      />
      <div className="palette-list" id="palette-listbox" role="listbox" aria-label="Commands" data-nogreek ref={listRef}>
        {filtered.length === 0 && <div className="palette-empty">No matching commands</div>}
        {filtered.map((a, i) => (
          <div
            key={a.id}
            id={`palette-opt-${i}`}
            data-idx={i}
            role="option"
            aria-selected={i === sel}
            className={`palette-item${i === sel ? ' active' : ''}`}
            onMouseEnter={() => setSel(i)}
            onClick={() => run(a)}
          >
            <span className="palette-label">{a.label}</span>
            {a.hint && <span className="palette-hint">{a.hint}</span>}
          </div>
        ))}
      </div>
    </Modal>
  );
}
