import { useState, type CSSProperties, type ReactNode } from 'react';
import { copyText } from '../clipboard';

interface Props {
  value: string;            // text to copy
  label?: string;           // toast label (e.g. "Copied command")
  title?: string;           // tooltip
  className?: string;
  style?: CSSProperties;
  children?: ReactNode;     // custom content; defaults to the ⧉ / ✓ glyph
}

/** Reusable copy affordance: copies `value`, flips to ✓ for a beat, raises a toast.
 *  Stops click propagation so it can sit inside clickable rows/cards. */
export function CopyButton({ value, label = 'Copied', title = 'Copy', className, style, children }: Props) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title={title}
      aria-label={title}
      className={`copy-btn${className ? ' ' + className : ''}`}
      data-nogreek
      onClick={async (e) => {
        e.stopPropagation();
        if (await copyText(value, label)) {
          setDone(true);
          window.setTimeout(() => setDone(false), 1200);
        }
      }}
      style={style}
    >
      {children ?? (done ? '✓' : '⧉')}
    </button>
  );
}
