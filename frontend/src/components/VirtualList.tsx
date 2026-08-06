import { useRef, useState, useLayoutEffect, useCallback, type ReactNode, type CSSProperties } from 'react';

// Dependency-free windowed list for long collections (e.g. thousands of parser
// targets): only the rows in view (+ overscan) are mounted. Heights are measured
// per row via ResizeObserver, so variable-height rows work without pre-config;
// `estimateHeight` is just the placeholder used until a row is first measured.
interface Props<T> {
  items: T[];
  renderItem: (item: T, index: number) => ReactNode;
  itemKey: (item: T, index: number) => string | number;
  estimateHeight?: number;
  overscan?: number;
  style?: CSSProperties;
  className?: string;
}

export function VirtualList<T>({
  items, renderItem, itemKey, estimateHeight = 48, overscan = 6, style, className,
}: Props<T>) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(0);
  // Measured heights by item key; missing keys fall back to estimateHeight.
  const heights = useRef<Map<string | number, number>>(new Map());
  const [, force] = useState(0);
  const rerender = useCallback(() => force(n => n + 1), []);

  // Track viewport height.
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setViewport(el.clientHeight));
    ro.observe(el);
    setViewport(el.clientHeight);
    return () => ro.disconnect();
  }, []);

  const h = (i: number) => heights.current.get(itemKey(items[i], i)) ?? estimateHeight;

  // Prefix offsets (cheap for typical list sizes; recomputed each render).
  let total = 0;
  const offsets: number[] = new Array(items.length);
  for (let i = 0; i < items.length; i++) { offsets[i] = total; total += h(i); }

  // First/last visible index for the current scroll position.
  let start = 0;
  while (start < items.length - 1 && offsets[start + 1] <= scrollTop) start++;
  let end = start;
  while (end < items.length - 1 && offsets[end] < scrollTop + viewport) end++;
  start = Math.max(0, start - overscan);
  end = Math.min(items.length - 1, end + overscan);

  const visible = items.length === 0 ? [] : items.slice(start, end + 1);

  return (
    <div
      ref={scrollRef}
      className={className}
      style={{ overflowY: 'auto', position: 'relative', ...style }}
      onScroll={e => setScrollTop((e.target as HTMLDivElement).scrollTop)}
    >
      <div style={{ height: total, position: 'relative' }}>
        {visible.map((item, vi) => {
          const i = start + vi;
          const key = itemKey(item, i);
          return (
            <Row key={key} top={offsets[i]} onHeight={(px) => {
              if (heights.current.get(key) !== px) { heights.current.set(key, px); rerender(); }
            }}>
              {renderItem(item, i)}
            </Row>
          );
        })}
      </div>
    </div>
  );
}

function Row({ top, onHeight, children }: { top: number; onHeight: (px: number) => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  // Keep the latest onHeight in a ref so the observer is created ONCE, not re-created on
  // every render (which thrashed a ResizeObserver per visible row on each scroll/re-render).
  const onHeightRef = useRef(onHeight);
  onHeightRef.current = onHeight;
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const report = () => onHeightRef.current(el.offsetHeight);
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return (
    <div ref={ref} style={{ position: 'absolute', top, left: 0, right: 0 }}>
      {children}
    </div>
  );
}
