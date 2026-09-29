import { useState, type CSSProperties } from 'react';

interface Props {
  value: string;                       // the current label
  onCommit: (next: string) => void;    // called with the edited text (blank reverts to the auto-name upstream)
  displayStyle?: CSSProperties;        // styling for the read-only label
  inputStyle?: CSSProperties;          // styling for the edit input
}

// One inline-rename control shared by the command tab strip and the pane header:
// a label you double-click to edit in place. Enter or blur commits, Escape cancels.
// Mouse events on the input are stopped so editing doesn't bubble to a parent that
// treats a click as "focus this pane" or "close this tab".
export function InlineRename({ value, onCommit, displayStyle, inputStyle }: Props) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');

  if (editing) {
    const commit = () => { setEditing(false); onCommit(draft); };
    return (
      <input
        autoFocus
        data-nogreek
        value={draft}
        onMouseDown={e => e.stopPropagation()}
        onClick={e => e.stopPropagation()}
        onChange={e => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={e => {
          if (e.key === 'Enter') { e.preventDefault(); commit(); }
          else if (e.key === 'Escape') { e.preventDefault(); setEditing(false); }
        }}
        style={inputStyle}
      />
    );
  }

  return (
    <span
      data-nogreek
      title="Double-click to rename"
      onDoubleClick={e => { e.stopPropagation(); setDraft(value); setEditing(true); }}
      style={{ cursor: 'text', ...displayStyle }}
    >
      {value}
    </span>
  );
}
