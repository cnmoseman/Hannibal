// Command palette (§6.5): one fuzzy launcher over catalog commands, snippets,
// history, open tabs and console actions. It never executes a command — it
// fills the input or invokes a UI action.

import { useEffect, useMemo, useRef, useState } from "react";
import { fuzzyFilter } from "../lib/fuzzy";

export interface PaletteItem {
  id: string;
  group: "Actions" | "Tabs" | "Commands" | "Snippets" | "History";
  label: string;
  detail?: string;
  run: () => void;
}

export function CommandPalette({ items, onClose }: { items: PaletteItem[]; onClose: () => void }) {
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const list = useRef<HTMLUListElement>(null);

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  const results = useMemo(() => fuzzyFilter(items, query, (i) => `${i.label} ${i.detail ?? ""}`, 60).map((r) => r.item), [items, query]);

  useEffect(() => setIndex(0), [query]);
  useEffect(() => {
    list.current?.querySelector(".is-active")?.scrollIntoView({ block: "nearest" });
  }, [index]);

  const choose = (item?: PaletteItem) => {
    if (!item) return;
    onClose();
    item.run();
  };

  let lastGroup = "";
  return (
    <dialog
      ref={dialog}
      className="palette"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => {
        if (e.target === dialog.current) onClose();
      }}
    >
      <input
        autoFocus
        className="palette-input"
        placeholder="Search commands, snippets, history, tabs, actions…"
        aria-label="Command palette"
        aria-controls="palette-list"
        aria-activedescendant={results[index] ? `pal-${results[index].id}` : undefined}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            setIndex((i) => Math.min(i + 1, results.length - 1));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setIndex((i) => Math.max(i - 1, 0));
          } else if (e.key === "Enter") {
            e.preventDefault();
            choose(results[index]);
          }
        }}
      />
      <ul className="palette-list" id="palette-list" role="listbox" ref={list}>
        {results.length === 0 && <li className="muted palette-empty">Nothing matches.</li>}
        {results.map((item, i) => {
          const header = !query && item.group !== lastGroup ? item.group : null;
          lastGroup = item.group;
          return (
            <li key={item.id} role="presentation">
              {header && <div className="palette-group">{header}</div>}
              <div
                id={`pal-${item.id}`}
                role="option"
                aria-selected={i === index}
                className={`palette-item ${i === index ? "is-active" : ""}`}
                onMouseMove={() => setIndex(i)}
                onMouseDown={(e) => {
                  e.preventDefault();
                  choose(item);
                }}
              >
                <span className="palette-label">{item.label}</span>
                {item.detail && <span className="palette-detail">{item.detail}</span>}
                {query && <span className="palette-tag">{item.group}</span>}
              </div>
            </li>
          );
        })}
      </ul>
      <div className="palette-foot muted">
        <kbd>↑</kbd>
        <kbd>↓</kbd> move · <kbd>Enter</kbd> choose · <kbd>Esc</kbd> close — nothing here runs a command
      </div>
    </dialog>
  );
}
