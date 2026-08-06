import { useState, useEffect, useRef, useMemo } from 'react';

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
  }

  return (
    <div className="palette-backdrop" data-nogreek onMouseDown={onClose}>
      <div className="palette" role="dialog" aria-label="Command palette" onMouseDown={e => e.stopPropagation()}>
        <input
          ref={inputRef}
          className="palette-input"
          type="text"
          placeholder="Type a command or search…"
          value={q}
          onChange={e => { setQ(e.target.value); setSel(0); }}
          onKeyDown={onKey}
        />
        <div className="palette-list" ref={listRef}>
          {filtered.length === 0 && <div className="palette-empty">No matching commands</div>}
          {filtered.map((a, i) => (
            <div
              key={a.id}
              data-idx={i}
              className={`palette-item${i === sel ? ' active' : ''}`}
              onMouseEnter={() => setSel(i)}
              onClick={() => run(a)}
            >
              <span className="palette-label">{a.label}</span>
              {a.hint && <span className="palette-hint">{a.hint}</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
