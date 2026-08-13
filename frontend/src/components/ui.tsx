// [audit:extract] Shared control vocabulary so features stop re-inventing inline-styled
// primitives. The design-system layer for the uniformity initiative (see
// docs/handoff / memory project_design_system_uniformity): Button/Card/StatTile/Alert/
// Badge/IconButton. Buttons wrap the existing .btn-* CSS (drop-in, identical look); the
// rest are token-based (--space-*/--text-*/--radius-*). Migrate panels onto these.
import { forwardRef, useEffect, useId, useRef, type ButtonHTMLAttributes, type CSSProperties, type HTMLAttributes, type InputHTMLAttributes, type MouseEvent, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';
import { createPortal } from 'react-dom';
import { disclosureRegionId } from './disclosure';

// A small uppercase mono chip in the same filled-tint format as the engagement
// tags: `color` is the hue — a translucent fill + border, with the label blended
// toward the foreground ink so it stays readable in every mode. inline-flex +
// centered so the text sits centered in the box (not pinned to the top).
export function Badge({ color = 'var(--text-muted)', title, filled = false, children, style }: {
  color?: string;
  title?: string;
  filled?: boolean;   // solid fill — reserved for the single "loudest" chip (e.g. CRITICAL),
                      // so it reads as a distinct treatment, not just another tinted hue. The
                      // default tint is for every other chip.
  children: ReactNode;
  style?: CSSProperties;
}) {
  const skin: CSSProperties = filled
    ? {
        background: `color-mix(in srgb, ${color} 90%, black)`, color: '#fff', fontWeight: 700,
        border: `1px solid color-mix(in srgb, ${color} 70%, black)`,
      }
    : {
        background: `color-mix(in srgb, ${color} 14%, transparent)`,
        color: `color-mix(in srgb, ${color} 64%, var(--text-primary))`,
        border: `1px solid color-mix(in srgb, ${color} 42%, transparent)`,
      };
  return (
    <span
      title={title}
      style={{
        display: 'inline-flex', alignItems: 'center', lineHeight: 1,
        fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '0.05em',
        textTransform: 'uppercase', whiteSpace: 'nowrap', borderRadius: 3, padding: '3px 7px',
        cursor: title ? 'help' : undefined, ...skin, ...style,
      }}
    >
      {children}
    </span>
  );
}

// A labelled button. Wraps the existing .btn-* CSS classes so it's a drop-in replacement
// for `<button className="btn-primary">` with no visual change; `variant` picks the class,
// `size='sm'` adds .btn-sm. All native button props (onClick, disabled, type, title…) pass
// through. Use IconButton for borderless glyph buttons.
type ButtonVariant = 'primary' | 'secondary' | 'success' | 'danger' | 'ghost' | 'tool';
const _VARIANT_CLASS: Record<ButtonVariant, string> = {
  primary: 'btn-primary', secondary: 'btn-secondary',
  success: 'btn-success', danger: 'btn-danger', ghost: 'btn-ghost', tool: 'btn-tool',
};
export const Button = forwardRef<HTMLButtonElement, ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: 'sm' | 'md';
  active?: boolean;   // toggle/pressed state — for variant="tool" toolbar toggles (sets aria-pressed + the active fill)
}>(function Button({ variant = 'secondary', size = 'md', active, type = 'button', className, children, ...rest }, ref) {
  const cls = [_VARIANT_CLASS[variant], size === 'sm' ? 'btn-sm' : '', active ? 'is-active' : '', className].filter(Boolean).join(' ');
  return <button ref={ref} type={type} className={cls} aria-pressed={active === undefined ? undefined : active} {...rest}>{children}</button>;
});

// A surface card: the recurring `bg-surface + 1px border + --radius + padding` pattern in
// one place, on tokens. `padding` overridable (defaults to --space-4). Not a mandatory
// wrapper — use it where a panel currently hand-rolls this exact block.
export function Card({ padding = 'var(--space-4)', className, style, children, ...rest }: {
  padding?: string;
  className?: string;
  style?: CSSProperties;
  children: ReactNode;
} & HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={className}
      style={{
        background: 'var(--bg-surface)', border: '1px solid var(--border)',
        borderRadius: 'var(--radius)', padding, ...style,
      }}
      {...rest}
    >
      {children}
    </div>
  );
}

// A compact stat tile: big value over a small uppercase label, on tokens. The severity-
// rollup / posture tiles standardised (small labelled tile, NOT a hero-metric block).
export function StatTile({ value, label, color = 'var(--text-primary)', valueSize = 'var(--text-xl)', style }: {
  value: ReactNode;
  label: ReactNode;
  color?: string;
  valueSize?: string;   // override for word-valued tiles (e.g. a posture label vs a count)
  style?: CSSProperties;
}) {
  return (
    <div style={{
      flex: '1 1 60px', textAlign: 'center',
      padding: 'var(--space-1-5) var(--space-2)',
      border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', ...style,
    }}>
      <div style={{ fontSize: valueSize, fontWeight: 700, lineHeight: 'var(--leading-tight)', color, fontVariantNumeric: 'tabular-nums',
        // Consistent value-row height + vertical centering so tiles of mixed value size (a
        // big count vs a shorter word like the "posture" tile) share one baseline in a row.
        // The floor is the DEFAULT valueSize (--text-xl) line box; this keeps a row aligned as
        // long as no tile overrides valueSize LARGER than --text-xl (current call sites use the
        // default and --text-md). A larger override would still not clip (minHeight is a floor),
        // it would just make that one tile taller — align a row of larger tiles by giving them
        // all the same valueSize.
        minHeight: 'calc(var(--text-xl) * var(--leading-tight))', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>{value}</div>
      <div className="eyebrow" style={{ marginTop: 'var(--space-0-5)' }}>{label}</div>
    </div>
  );
}

// An inline alert / error block: full border + tinted fill (never a side-stripe). `tone`
// picks the semantic hue. `role='alert'` on errors so screen readers announce them. This
// is the shared home for the ad-hoc inline error blocks scattered across panels.
type AlertTone = 'error' | 'warning' | 'success' | 'info';
const _TONE_COLOR: Record<AlertTone, string> = {
  error: 'var(--red)', warning: 'var(--orange)', success: 'var(--green)', info: 'var(--blue)',
};
export function Alert({ tone = 'info', title, children, style }: {
  tone?: AlertTone;
  title?: ReactNode;
  children?: ReactNode;
  style?: CSSProperties;
}) {
  const c = _TONE_COLOR[tone];
  return (
    <div
      role={tone === 'error' ? 'alert' : undefined}
      style={{
        display: 'flex', flexDirection: 'column', gap: 'var(--space-0-5)',
        padding: 'var(--space-2) var(--space-2-5)',
        fontSize: 'var(--text-sm)', lineHeight: 'var(--leading-normal)',
        background: `color-mix(in srgb, ${c} 10%, var(--bg-surface))`,
        border: `1px solid color-mix(in srgb, ${c} 35%, transparent)`,
        borderRadius: 'var(--radius-sm)', color: 'var(--text-secondary)', ...style,
      }}
    >
      {title && <strong style={{ color: `color-mix(in srgb, ${c} 55%, var(--text-primary))`, fontWeight: 600 }}>{title}</strong>}
      {children}
    </div>
  );
}

// The shared modal/dialog. Replaces the hand-rolled fixed-overlay + card blocks scattered
// across the panels (each re-coded Esc, click-outside, z-index and padding). Rendered through a
// portal to <body> so it can't be clipped by an ancestor's overflow/transform; handles Esc,
// click-outside, Tab focus-trap (+ restores focus to the trigger on close) and background
// scroll-lock, and reuses the modalBackdropIn/modalPanelIn animations. Mount to open, unmount to
// close (matches the existing `{show && <Modal…>}` call sites). Callers own the inner content
// (header, body, buttons); this owns the shell.
//
// Not for the full-bleed screenshot lightbox or the spotlight tour — those aren't card dialogs.
// LIFO stack of open modals (see the Esc/Tab handler): only the topmost reacts to keys, so a
// stacked confirmation dialog dismisses one layer at a time instead of also closing the modal
// beneath it. Tokens are pushed on mount and removed on unmount.
const _modalStack: symbol[] = [];

export function Modal({
  onClose, ariaLabel, labelledById, children,
  maxWidth = 460, width = '100%', align = 'top', accent = true,
  padding = '18px 20px', scroll = false, dismissable = true,
  card, overlay,
}: {
  onClose: () => void;
  ariaLabel?: string;            // accessible name (provide this or labelledById)
  labelledById?: string;         // id of an element inside that titles the dialog
  children: ReactNode;
  maxWidth?: number | string;
  width?: number | string;
  align?: 'top' | 'center';      // vertical placement of the card
  accent?: boolean;              // 3px accent top-border (the house style)
  padding?: string;              // card padding
  scroll?: boolean;              // cap height and scroll the card body
  dismissable?: boolean;         // Esc + click-outside close (off for must-answer dialogs)
  card?: CSSProperties;          // extra card style overrides
  overlay?: CSSProperties;       // extra overlay style overrides
}) {
  const cardRef = useRef<HTMLDivElement>(null);
  const overlayRef = useRef<HTMLDivElement>(null);
  // Read the latest onClose/dismissable from refs so the mount effect below can run
  // ONCE ([] deps). Depending on onClose meant a caller's fresh function identity each
  // render tore the effect down and re-ran it, whose cleanup refocused the mount-time
  // element (an autoFocus'd field at the top) — scrolling long modals back to the top
  // on every interaction (e.g. toggling a tool in the engagement editor).
  const onCloseRef = useRef(onClose);
  const dismissableRef = useRef(dismissable);
  onCloseRef.current = onClose;
  dismissableRef.current = dismissable;

  // Esc to close + Tab focus-trap; restore focus to the trigger on unmount; lock background scroll.
  useEffect(() => {
    const prevFocus = document.activeElement as HTMLElement | null;
    const prevOverflow = document.body.style.overflow;
    const overlayNode = overlayRef.current;   // captured for the exit-clone on unmount
    document.body.style.overflow = 'hidden';

    // Only the TOPMOST modal reacts to Esc / Tab, so a stacked confirmation dismisses one
    // layer at a time instead of also closing the modal beneath it. (These are same-target
    // capture-phase listeners, which fire in registration order, so stopPropagation alone
    // can't stop the underlying modal's listener — hence the explicit LIFO stack.)
    const token = Symbol('modal');
    _modalStack.push(token);
    const isTop = () => _modalStack[_modalStack.length - 1] === token;

    const onKey = (e: KeyboardEvent) => {
      if (!isTop()) return;
      if (e.key === 'Escape' && dismissableRef.current) {
        e.stopPropagation(); e.stopImmediatePropagation(); onCloseRef.current(); return;
      }
      if (e.key !== 'Tab') return;
      const el = cardRef.current;
      if (!el) return;
      const f = el.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey, true);

    // Pull focus into the dialog if a child didn't already claim it (e.g. an autoFocus input).
    const t = window.setTimeout(() => {
      const el = cardRef.current;
      if (el && !el.contains(document.activeElement)) el.focus();
    }, 0);

    return () => {
      const i = _modalStack.indexOf(token);
      if (i >= 0) _modalStack.splice(i, 1);
      document.removeEventListener('keydown', onKey, true);
      document.body.style.overflow = prevOverflow;
      window.clearTimeout(t);
      prevFocus?.focus?.();
      // Exit animation: the parent unmounts this modal ({show && <Modal>}), so no element is
      // left to transition. Clone the overlay into <body> and animate the clone out — backdrop
      // fades, panel scales down + fades — using the same ease-out/180ms vocabulary as the
      // toast exit, so the two feel like one motion system. Skipped under reduced motion.
      if (overlayNode && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
        const clone = overlayNode.cloneNode(true) as HTMLElement;
        clone.style.pointerEvents = 'none';
        clone.setAttribute('aria-hidden', 'true');   // it's a non-interactive exit snapshot —
        clone.setAttribute('inert', '');              // hide it from AT and tab order
        clone.style.animation = 'modalBackdropOut 180ms var(--ease-out) both';
        const card = clone.firstElementChild as HTMLElement | null;
        if (card) card.style.animation = 'modalPanelOut 180ms var(--ease-out) both';
        document.body.appendChild(clone);
        window.setTimeout(() => clone.remove(), 210);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return createPortal(
    <div
      ref={overlayRef}
      onMouseDown={e => { if (dismissable && e.target === e.currentTarget) onClose(); }}
      style={{
        position: 'fixed', inset: 0, zIndex: 'var(--z-modal)' as unknown as number,
        background: 'rgba(0,0,0,0.6)',
        display: 'flex', justifyContent: 'center',
        alignItems: align === 'center' ? 'center' : 'flex-start',
        padding: align === 'center' ? '16px' : '8vh 16px 24px',
        overflowY: 'auto',
        animation: 'modalBackdropIn var(--t-fast) var(--ease-out) both',
        ...overlay,
      }}
    >
      <div
        ref={cardRef}
        role="dialog"
        aria-modal="true"
        aria-label={labelledById ? undefined : ariaLabel}
        aria-labelledby={labelledById}
        tabIndex={-1}
        onMouseDown={e => e.stopPropagation()}
        style={{
          width, maxWidth,
          background: 'var(--bg-panel)', border: '1px solid var(--border)',
          borderTop: accent ? '3px solid var(--bronze-bright)' : '1px solid var(--border)',
          borderRadius: 8, padding, outline: 'none',
          boxShadow: '0 20px 60px rgba(0,0,0,0.5)',
          animation: 'modalPanelIn 0.18s var(--ease-out) both',
          ...(scroll ? { maxHeight: 'calc(100vh - 16vh)', overflowY: 'auto' } : {}),
          ...card,
        }}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
}

// Pure id/keyboard helpers live in a React-free module (unit-testable in the node test env);
// re-exported here so callers can pull them from the shared ui barrel alongside <Disclosure>.
export { disclosureRegionId, isActivationKey } from './disclosure';

// The one expand/collapse disclosure. Replaces the many hand-rolled `<div onClick>` section
// headers that had no keyboard access and no ARIA. Renders a real <button> trigger (so Enter/
// Space and focus come for free) carrying aria-expanded + aria-controls, and — while open — a
// content region with the matching id. The trigger's native button chrome is neutralized so it
// looks byte-for-byte like the old clickable div; pass `summaryStyle`/`regionStyle` to reproduce
// the exact header/body styling. Body renders only when `open` (matches the old `{open && …}`).
export function Disclosure({
  open, onToggle, summary, children, id,
  summaryStyle, summaryTitle, regionStyle, className,
}: {
  open: boolean;
  onToggle: () => void;
  summary: ReactNode;            // header content (chevron + label)
  children?: ReactNode;          // body, rendered only when open
  id?: string;                   // base id; the region gets `${id}-region`
  summaryStyle?: CSSProperties;  // styles for the trigger, to match the old header div
  summaryTitle?: string;         // native tooltip on the trigger
  regionStyle?: CSSProperties;   // styles for the content region wrapper
  className?: string;            // optional class on the trigger
}) {
  const autoId = useId();
  const regionId = disclosureRegionId(id ?? autoId);
  return (
    <>
      <button
        type="button"
        // `.disclosure-trigger` (index.css) neutralizes the global button chrome so the trigger
        // is a byte-for-byte stand-in for the old clickable <div>. Kept as a class (not inline)
        // so a consumer `className` — e.g. the shared `.eyebrow` token — can override font/colour;
        // per-site `summaryStyle` (inline) still wins over both.
        className={['disclosure-trigger', className].filter(Boolean).join(' ')}
        aria-expanded={open}
        aria-controls={open ? regionId : undefined}
        onClick={onToggle}
        title={summaryTitle}
        style={summaryStyle}
      >
        {summary}
      </button>
      {open && children != null && (
        // With no regionStyle the wrapper is layout-transparent (display:contents), so children
        // stay direct children of the parent exactly as when a caller rendered them bare — the
        // extra div carries only the aria-controls id, not a box that could shift spacing/sizing.
        <div id={regionId} style={regionStyle ?? { display: 'contents' }}>{children}</div>
      )}
    </>
  );
}

// A borderless icon/glyph button. `title` doubles as the accessible name. When `disabled`,
// the native disabled attr is set, onClick is suppressed, and it dims to a not-allowed cursor.
export const IconButton = forwardRef<HTMLButtonElement, {
  title?: string;
  onClick?: (e: MouseEvent<HTMLButtonElement>) => void;
  onMouseDown?: (e: MouseEvent<HTMLButtonElement>) => void;   // e.g. preventDefault() to keep an input focused when clearing it
  color?: string;
  disabled?: boolean;
  children: ReactNode;
  style?: CSSProperties;
}>(function IconButton({ title, onClick, onMouseDown, color = 'var(--text-muted)', disabled = false, children, style }, ref) {
  return (
    <button
      ref={ref}
      type="button"
      title={title}
      aria-label={title}
      disabled={disabled}
      onMouseDown={onMouseDown}
      onClick={disabled ? undefined : onClick}
      style={{
        background: 'none', border: 'none', color,
        cursor: disabled ? 'not-allowed' : 'pointer', opacity: disabled ? 0.4 : 1,
        fontSize: 'var(--text-md)', lineHeight: 1, padding: '0 4px', flexShrink: 0, ...style,
      }}
    >
      {children}
    </button>
  );
});

// The one expand/collapse chevron. Replaces the ad-hoc idioms (text glyphs ▸/▾/▴, a rotated ▸,
// a ✎/▾ swap) scattered across the panels: a single right-pointing SVG that rotates 90deg to
// point down when open. Decorative (aria-hidden) — the trigger it sits in owns the label. The
// rotation transitions unless the viewer prefers reduced motion.
const _chevronReduceMotion = typeof window !== 'undefined'
  && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
export function Chevron({ open, size = 14, color = 'currentColor', style, className }: {
  open: boolean;                 // rotate to point down when true
  size?: number;                 // px, applied to both width/height
  color?: string;
  style?: CSSProperties;
  className?: string;
}) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{
        flexShrink: 0, verticalAlign: 'middle',
        transform: open ? 'rotate(90deg)' : 'rotate(0deg)',
        transition: _chevronReduceMotion ? undefined : 'transform var(--t-fast) var(--ease-out)',
        ...style,
      }}
    >
      <path d="M9 6l6 6-6 6" />
    </svg>
  );
}

// The one switch. Replaces the ~5 hand-rolled `<label><input type=checkbox>…</label>`
// grammars for labelled on/off options. Wraps a real checkbox (native keyboard + SR
// semantics) restyled as a track+knob via `.ui-switch` CSS (:has() drives the on-state,
// reduced-motion-safe). Use for boolean options with a label (+ optional description);
// keep native checkboxes for data-grid row selection, which isn't a switch.
export function Toggle({ checked, onChange, label, description, disabled = false, ariaLabel, style }: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  ariaLabel?: string;    // accessible name when there's no visible `label` (icon-only switch)
  style?: CSSProperties;
}) {
  return (
    <label
      style={{
        display: 'flex', alignItems: 'flex-start', gap: 'var(--space-2)',
        cursor: disabled ? 'not-allowed' : 'pointer', opacity: disabled ? 0.5 : 1,
        fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', ...style,
      }}
    >
      <span className="ui-switch">
        <input type="checkbox" role="switch" aria-label={ariaLabel} checked={checked} disabled={disabled}
          onChange={e => onChange(e.target.checked)} />
        <span className="ui-switch-knob" aria-hidden="true" />
      </span>
      {(label || description) && (
        <span>
          {label}
          {description && (
            <span style={{ display: 'block', fontSize: 'var(--text-2xs)', color: 'var(--text-muted)',
              lineHeight: 1.5, marginTop: 'var(--space-0-5)' }}>{description}</span>
          )}
        </span>
      )}
    </label>
  );
}

// ---- Form controls -------------------------------------------------------------------
// Input / Select / Textarea are thin label+error+a11y wrappers around the SAME native
// element the global stylesheet (`input, select, textarea` in index.css) already styles —
// so they are true drop-ins: the box (bg-elevated fill, 1px --border, --radius-sm, --font-
// mono 12px, 8px 11px padding, width:100%, the purple focus ring) still comes from the CSS,
// NOT from here. These add only what CSS can't: a linked <label>, error/hint helper text
// with the aria wiring, a compact `sm` size, and the background split (`surface`) — the ONE
// box property they own, to converge the ad-hoc elevated/black/surface backgrounds panels
// set by hand. The label look is the shared `.eyebrow` token (uppercase mono muted 0.08em),
// the dominant field-label idiom (AutoConfigFields/HannibalPanel/AttributionPanel); the
// global `label` rule adds display:block + the 4px gap. Every native prop + className/style
// + ref pass straight through to the control, so per-site style tweaks still work verbatim.
export interface FieldProps {
  label?: ReactNode;                            // <label htmlFor={id}> above the control
  error?: ReactNode;                            // red helper below; sets aria-invalid + a red border
  hint?: ReactNode;                             // muted helper below (existing muted sub-labels)
  size?: 'sm' | 'md';                           // md = global default; sm = --text-sm + ~4px 8px padding
  surface?: 'elevated' | 'black' | 'surface';   // background only — the sole box style this sets
  wrapClassName?: string;                       // class on the wrapping <div> (e.g. "form-group" for outer spacing)
  wrapStyle?: CSSProperties;                    // style on the wrapping <div> — carry flex/width sizing so the field-group can be a flex item
  labelPosition?: 'top' | 'left';               // 'top' (default) stacks the label above; 'left' puts it inline beside the control (compact rows)
}

const _SURFACE_BG: Record<NonNullable<FieldProps['surface']>, string> = {
  elevated: 'var(--bg-elevated)', black: 'var(--bg-black)', surface: 'var(--bg-surface)',
};

// The style the primitive puts on the native control: background (its one box property),
// the compact `sm` size, and a red border when invalid. Caller `style` is spread LAST so
// per-site fontSize/padding/width tweaks still win verbatim.
function _controlStyle(size: 'sm' | 'md', surface: NonNullable<FieldProps['surface']>, invalid: boolean, style?: CSSProperties): CSSProperties {
  return {
    background: _SURFACE_BG[surface],
    ...(size === 'sm' ? { fontSize: 'var(--text-sm)', padding: '4px 8px' } : null),
    ...(invalid ? { borderColor: 'var(--red)' } : null),
    ...style,
  };
}

// Derive the hint/error ids + the aria-describedby list that links them, and build the
// shared label + helper-text markup. `id` is the already-resolved control id.
function _field(id: string, label: ReactNode, hint: ReactNode, error: ReactNode, labelPosition: 'top' | 'left' = 'top') {
  const hintId = hint != null ? `${id}-hint` : undefined;
  const errId = error != null ? `${id}-error` : undefined;
  const describedBy = [hintId, errId].filter(Boolean).join(' ') || undefined;
  const help: CSSProperties = { fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', marginTop: 'var(--space-1)', lineHeight: 'var(--leading-normal)' };
  return {
    describedBy,
    invalid: error != null,
    // In 'left' mode the label sits inline beside the control, so drop the block bottom-margin the global `label` rule adds.
    labelEl: label != null ? <label htmlFor={id} className="eyebrow" style={labelPosition === 'left' ? { marginBottom: 0 } : undefined}>{label}</label> : null,
    helpEl: (
      <>
        {hint != null && <div id={hintId} style={{ ...help, color: 'var(--text-muted)' }}>{hint}</div>}
        {error != null && <div id={errId} role="alert" style={{ ...help, color: 'var(--red)' }}>{error}</div>}
      </>
    ),
  };
}

// Wrap the control with its label/help. BARE (no wrapper) when there is nothing to stack and no
// wrapper styling was requested, so a placeholder-only control stays a direct flex/grid child and
// its own `style` (flex/width) is preserved — the common toolbar / edit-in-place case. A caller
// that needs the field-group itself to be a flex item passes `wrapStyle`; `labelPosition='left'`
// renders an inline label-beside-control row.
function _wrap(
  bare: boolean, labelPosition: 'top' | 'left', wrapClassName: string | undefined, wrapStyle: CSSProperties | undefined,
  labelEl: ReactNode, control: ReactNode, helpEl: ReactNode,
): ReactNode {
  if (bare) return control;
  if (labelPosition === 'left') {
    return <div className={wrapClassName} style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)', ...wrapStyle }}>{labelEl}{control}{helpEl}</div>;
  }
  return <div className={wrapClassName} style={wrapStyle}>{labelEl}{control}{helpEl}</div>;
}

// A labelled <input>. Renders the native element the global CSS styles; adds label/error/
// hint + a11y only. All native input props (value, onChange, placeholder, type, disabled,
// autoFocus, name, onKeyDown, ref…) pass through.
export const Input = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, 'size'> & FieldProps>(
  function Input({ label, error, hint, size = 'md', surface = 'elevated', wrapClassName, wrapStyle, labelPosition = 'top', id, className, style, ...rest }, ref) {
    const autoId = useId();
    const fieldId = id ?? autoId;
    const bare = label == null && error == null && hint == null && wrapClassName == null && wrapStyle == null;
    const { describedBy, invalid, labelEl, helpEl } = _field(fieldId, label, hint, error, labelPosition);
    const control = (
      <input
        ref={ref} id={fieldId} className={className}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        style={_controlStyle(size, surface, invalid, style)}
        {...rest}
      />
    );
    return _wrap(bare, labelPosition, wrapClassName, wrapStyle, labelEl, control, helpEl);
  },
);

// A labelled <select>; `children` are the <option>s. Same wrapper/passthrough as Input.
export const Select = forwardRef<HTMLSelectElement, Omit<SelectHTMLAttributes<HTMLSelectElement>, 'size'> & FieldProps>(
  function Select({ label, error, hint, size = 'md', surface = 'elevated', wrapClassName, wrapStyle, labelPosition = 'top', id, className, style, children, ...rest }, ref) {
    const autoId = useId();
    const fieldId = id ?? autoId;
    const bare = label == null && error == null && hint == null && wrapClassName == null && wrapStyle == null;
    const { describedBy, invalid, labelEl, helpEl } = _field(fieldId, label, hint, error, labelPosition);
    const control = (
      <select
        ref={ref} id={fieldId} className={className}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        style={_controlStyle(size, surface, invalid, style)}
        {...rest}
      >
        {children}
      </select>
    );
    return _wrap(bare, labelPosition, wrapClassName, wrapStyle, labelEl, control, helpEl);
  },
);

// A labelled <textarea>. `rows` and every other native prop pass through; vertical resize +
// min-height come from the global `textarea` CSS rule.
export const Textarea = forwardRef<HTMLTextAreaElement, Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, 'size'> & FieldProps>(
  function Textarea({ label, error, hint, size = 'md', surface = 'elevated', wrapClassName, wrapStyle, labelPosition = 'top', id, className, style, ...rest }, ref) {
    const autoId = useId();
    const fieldId = id ?? autoId;
    const bare = label == null && error == null && hint == null && wrapClassName == null && wrapStyle == null;
    const { describedBy, invalid, labelEl, helpEl } = _field(fieldId, label, hint, error, labelPosition);
    const control = (
      <textarea
        ref={ref} id={fieldId} className={className}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        style={_controlStyle(size, surface, invalid, style)}
        {...rest}
      />
    );
    return _wrap(bare, labelPosition, wrapClassName, wrapStyle, labelEl, control, helpEl);
  },
);
