/**
 * Roman/Greek decorative ornament band. Several classical variants; the active
 * one rotates on each page load (persisted index), so the header + splash friezes
 * cycle through the set over successive visits. Pure geometric SVG in
 * `currentColor`; tinted + faded + mirrored by the header/splash CSS.
 */
import { type ReactNode } from 'react';

const W = 600;

// ── path helpers ─────────────────────────────────────────────────────────────

// Interlocking Greek-key (meander) row.
function keyRow(y: number, h: number, step = 18): string {
  let d = '';
  const w = step - 4;
  const n = Math.ceil(W / step) + 1;
  for (let i = 0; i < n; i++) {
    const x = i * step;
    d += `M${x} ${y + h} V${y} H${x + w} V${y + h - 4} H${x + 4} V${y + 4} H${x + w - 4} `;
  }
  return d.trim();
}

// Running wave (Vitruvian scroll) — alternating up/down humps.
function waveRow(y: number, amp: number, step = 24): string {
  let d = `M0 ${y}`;
  const n = Math.ceil(W / step) + 1;
  for (let i = 0; i < n; i++) {
    d += ` q ${step / 4} ${-amp} ${step / 2} 0 q ${step / 4} ${amp} ${step / 2} 0`;
  }
  return d;
}

// Smooth running wave from half-period humps; `phase` flips the start direction
// so two calls interweave into a guilloche braid.
function smoothWave(y: number, amp: number, step: number, phase: boolean): string {
  let d = `M0 ${y}`;
  const n = Math.ceil(W / step) + 1;
  let up = phase;
  for (let i = 0; i < n; i++) { d += ` q ${step / 2} ${up ? -amp : amp} ${step} 0`; up = !up; }
  return d;
}

// Crenellated battlement square-wave (merlons + crenels).
function battlement(yTop: number, yBot: number, step: number, mW: number): string {
  let d = `M0 ${yBot}`;
  const n = Math.ceil(W / step) + 1;
  for (let i = 0; i < n; i++) {
    const x = i * step;
    d += ` V${yTop} H${x + mW} V${yBot} H${x + step}`;
  }
  return d;
}

function rules(...ys: number[]): ReactNode {
  return (
    <g stroke="currentColor" strokeWidth="1.5">
      {ys.map(y => <line key={y} x1="0" y1={y} x2={W} y2={y} />)}
    </g>
  );
}

// ── variants — each returns the inner SVG content (drawn in a 0 0 600 50 box) ──

function eggAndDart(): ReactNode {
  const step = 30, n = Math.ceil(W / step) + 1;
  const beadStep = 12, beads = Math.ceil(W / beadStep) + 1;
  return (
    <>
      {rules(2, 26, 47)}
      <g stroke="currentColor" fill="none" strokeWidth="1.5">
        {Array.from({ length: n }).map((_, i) => (
          <ellipse key={i} cx={i * step + step / 2} cy={14} rx={8.5} ry={9.5} />
        ))}
      </g>
      <g fill="currentColor">
        {Array.from({ length: n + 1 }).map((_, i) => (
          <path key={i} d={`M${i * step - 2.5} 5 L${i * step + 2.5} 5 L${i * step} 17 Z`} />
        ))}
      </g>
      <g fill="currentColor">
        {Array.from({ length: beads }).map((_, i) => {
          const cx = i * beadStep + 6;
          return i % 2 === 0
            ? <circle key={i} cx={cx} cy={37} r={3.1} />
            : <ellipse key={i} cx={cx} cy={37} rx={1.6} ry={5} />;
        })}
      </g>
    </>
  );
}

function steppedFret(): ReactNode {
  return (
    <>
      {rules(2, 26, 47)}
      {/* crenellated battlement */}
      <path d={battlement(7, 21, 26, 13)} stroke="currentColor" fill="none" strokeWidth="1.5"
        strokeLinejoin="miter" strokeLinecap="square" />
      {/* stepped key fret */}
      <path d={keyRow(30, 14, 20)} stroke="currentColor" fill="none" strokeWidth="1.5"
        strokeLinejoin="miter" strokeLinecap="square" />
    </>
  );
}

function guillocheDentils(): ReactNode {
  const dentStep = 16, dents = Math.ceil(W / dentStep) + 1;
  return (
    <>
      {rules(2, 26, 47)}
      <g stroke="currentColor" fill="none" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
        <path d={smoothWave(14, 7, 26, true)} />
        <path d={smoothWave(14, 7, 26, false)} />
      </g>
      <g fill="currentColor">
        {Array.from({ length: dents }).map((_, i) => (
          <rect key={i} x={i * dentStep + 3} y={31} width={9} height={10} rx={1} />
        ))}
      </g>
    </>
  );
}

function greekKey(): ReactNode {
  const beadStep = 13, beads = Math.ceil(W / beadStep) + 1;
  return (
    <>
      <g stroke="currentColor" fill="none" strokeWidth="1.5" strokeLinecap="square" strokeLinejoin="miter">
        <line x1="0" y1="2" x2={W} y2="2" />
        <path d={keyRow(6, 16)} />
        <line x1="0" y1="26" x2={W} y2="26" />
        <path d={waveRow(37, 4.5)} />
        <line x1="0" y1="48" x2={W} y2="48" />
      </g>
      <g fill="currentColor">
        {Array.from({ length: beads }).map((_, i) => (
          <circle key={i} cx={i * beadStep + 4} cy="48" r="1.5" />
        ))}
      </g>
    </>
  );
}

// ── rotation — advance the variant on each page load ─────────────────────────

const VARIANTS = [eggAndDart, steppedFret, guillocheDentils, greekKey];

// Picker metadata (consumed by the Settings frieze selector).
export const FRIEZE_KEY = 'redteam.friezeIdx';        // last auto-rotated index
export const FRIEZE_CHOICE_KEY = 'redteam.friezeChoice'; // 'auto' | '0'..'3'
export const FRIEZE_OPTIONS = [
  { id: '0', label: 'Egg & Dart' },
  { id: '1', label: 'Battlement Fret' },
  { id: '2', label: 'Guilloche' },
  { id: '3', label: 'Greek Key' },
];

const ACTIVE = (() => {
  try {
    // A locked choice wins — render that variant and don't advance.
    const choice = localStorage.getItem(FRIEZE_CHOICE_KEY);
    if (choice && choice !== 'auto') {
      const n = parseInt(choice, 10);
      if (!Number.isNaN(n) && n >= 0 && n < VARIANTS.length) return n;
    }
    // Auto: rotate to the next variant on each page load.
    const prev = parseInt(localStorage.getItem(FRIEZE_KEY) ?? '-1', 10);
    const idx = ((Number.isNaN(prev) ? -1 : prev) + 1 + VARIANTS.length) % VARIANTS.length;
    localStorage.setItem(FRIEZE_KEY, String(idx));
    return idx;
  } catch {
    return 0;
  }
})();

export function Meander({ fill = false }: { fill?: boolean } = {}) {
  // `fill` stretches the frieze to the container's full width (preserveAspectRatio none) instead
  // of scale-to-fit — for a full-bleed band that spans a wide panel edge to edge. Default keeps
  // the aspect-preserving behaviour the header/splash friezes rely on.
  return (
    <svg viewBox={`0 0 ${W} 50`} fill="none" preserveAspectRatio={fill ? 'none' : 'xMinYMid meet'}
      aria-hidden="true" focusable="false" style={{ height: 46, width: '100%', display: 'block' }}>
      {VARIANTS[ACTIVE]()}
    </svg>
  );
}
