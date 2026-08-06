import { useEffect, useRef } from 'react';

interface Props {
  side: 'left' | 'right';        // which panel edge it sits on (for cursor/position)
  onDelta: (dx: number) => void; // pointer x-movement since the last frame
  onReset?: () => void;          // double-click to reset to default width
}

/** Thin draggable divider for resizing a side panel. Uses pointer capture so the
 *  drag keeps tracking even if the cursor outruns the 6px hit area. */
export function ResizeHandle({ side, onDelta, onReset }: Props) {
  // If the handle unmounts mid-drag (panel closes, engagement switch), the pointerup that
  // normally removes these window listeners never fires — tear them down on unmount too, and
  // restore the body cursor/selection so the page isn't left stuck in col-resize / unselectable.
  const teardownRef = useRef<(() => void) | null>(null);
  useEffect(() => () => teardownRef.current?.(), []);
  function onPointerDown(e: React.PointerEvent) {
    e.preventDefault();
    let last = e.clientX;
    const move = (ev: PointerEvent) => { onDelta(ev.clientX - last); last = ev.clientX; };
    const up = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', up);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      teardownRef.current = null;
    };
    teardownRef.current = up;
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
  }
  return (
    <div
      className={`resize-handle ${side}`}
      onPointerDown={onPointerDown}
      onDoubleClick={onReset}
      role="separator"
      aria-orientation="vertical"
      title="Drag to resize · double-click to reset"
    />
  );
}
