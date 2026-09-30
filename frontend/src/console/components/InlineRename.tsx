// The one shared inline-rename control (§3.4), used by the tab strip and the
// pane header. Double-click to edit; a focusable parent can bump `editRequest`
// (e.g. on F2) to start editing from the keyboard.

import { memo, useEffect, useRef, useState } from "react";

interface Props {
  value: string;
  onRename: (title: string) => void;
  className?: string;
  label?: string;
  editRequest?: number;
}

export const InlineRename = memo(function InlineRename({ value, onRename, className, label, editRequest = 0 }: Props) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  const input = useRef<HTMLInputElement>(null);
  const done = useRef(false);
  const lastRequest = useRef(editRequest);

  const start = () => {
    done.current = false;
    setDraft(value);
    setEditing(true);
  };
  const finish = (save: boolean) => {
    if (done.current) return; // blur after Enter/Escape
    done.current = true;
    setEditing(false);
    if (save && draft !== value) onRename(draft);
  };

  useEffect(() => {
    if (editing) {
      input.current?.focus();
      input.current?.select();
    }
  }, [editing]);

  useEffect(() => {
    if (editRequest !== lastRequest.current) {
      lastRequest.current = editRequest;
      start();
    }
  });

  if (editing) {
    return (
      <input
        ref={input}
        className={`rename-input ${className ?? ""}`}
        value={draft}
        aria-label={label ?? "Rename"}
        maxLength={60}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => finish(true)}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === "Enter") finish(true);
          else if (e.key === "Escape") finish(false);
        }}
      />
    );
  }
  return (
    <span
      className={`rename-label ${className ?? ""}`}
      title="Double-click to rename (F2)"
      onDoubleClick={(e) => {
        e.stopPropagation();
        start();
      }}
    >
      {value}
    </span>
  );
});
