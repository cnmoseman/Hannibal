import { useEffect, useRef, useState } from 'react';
import { Meander } from './Phalanx';

const SPLASH_KEY = 'redteam.splashSeen';

// Ships as designed: the intro plays once ever per browser (first visit), then
// stays out of the way. `?intro=<variant>` still forces a replay for testing, and
// `?intro=off` skips it. Set true only to preview the intro on every refresh.
const ALWAYS_SHOW = false;

// ── Landing → tool transition TRIALS ────────────────────────────────────────
// Pick the default here, or switch live in the browser with a query param —
// no rebuild needed:  ?intro=boot | forge | zoom | cinematic
//   boot      — system-init terminal boot log that glitches/powers into the tool (concept 4)
//   forge     — a single bronze "ingot of light" sweeps down and forges splash→tool (concept 6)
//   zoom      — the camera pushes through the bust into the workspace (concept 7)
//   cinematic — the original emerge / bronze-sweep / wordmark-gleam intro
type Variant = 'cinematic' | 'boot' | 'forge' | 'zoom';
const VARIANT: Variant = 'cinematic';

const VARIANTS: Variant[] = ['cinematic', 'boot', 'forge', 'zoom'];

// Persisted picker (Settings → next to "Replay intro"). URL param still wins so
// quick A/B testing with ?intro=… overrides whatever is saved.
export const INTRO_CHOICE_KEY = 'redteam.introVariant';
export const INTRO_OPTIONS: { id: Variant; label: string }[] = [
  { id: 'cinematic', label: 'Cinematic (original)' },
  { id: 'zoom', label: 'Zoom-through' },
  { id: 'boot', label: 'Boot sequence' },
  { id: 'forge', label: 'Bronze forge' },
];

function resolveVariant(): Variant {
  try {
    const u = new URLSearchParams(window.location.search).get('intro');
    if (u && (VARIANTS as string[]).includes(u)) return u as Variant;
    const saved = localStorage.getItem(INTRO_CHOICE_KEY);
    if (saved && (VARIANTS as string[]).includes(saved)) return saved as Variant;
  } catch { /* ignore */ }
  return VARIANT;
}

// Values that explicitly SKIP the intro: `?intro=off` (and friends) turns it off.
const INTRO_OFF_VALUES = new Set(['off', 'no', '0', 'false', 'none', 'skip']);

/**
 * First-run intro plays once ever per browser. `?intro=<variant>` (or any other
 * non-off value) forces a replay; `?intro=off` (or no/0/false/none/skip) skips it,
 * overriding even the ALWAYS_SHOW testing flag.
 */
export function shouldShowSplash(): boolean {
  try {
    const intro = new URLSearchParams(window.location.search).get('intro');
    if (intro !== null && INTRO_OFF_VALUES.has(intro.toLowerCase())) return false;
    if (ALWAYS_SHOW) return true;
    if (intro !== null) return true;   // any non-off value forces a replay
    return localStorage.getItem(SPLASH_KEY) !== '1';
  } catch {
    return false;
  }
}

// Boot-log lines (concept 4). Lowercase stays as authored; the block is
// data-nogreek so the runtime cipher leaves the log crisp.
const BOOT_LINES = [
  'ĦΔΠΠΙΒΔŁ war core .......... online',
  'mustering war elephants .... 37 ready',
  'arming Carthaginian guard .. 47 modules',
  'breach intel providers ..... linked',
  'scouting the alpine pass ... clear',
  'phalanx formation .......... locked',
  'engagement context ......... ready',
];

export function Splash({ onDone }: { onDone: () => void }) {
  const [leaving, setLeaving] = useState(false);
  const variant = useRef(resolveVariant()).current;
  const doneRef = useRef(false);

  useEffect(() => {
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    // Boot types out a log so it holds a touch longer; the rest are ~2.2–2.3s.
    const base = variant === 'boot' ? 3500 : variant === 'zoom' ? 2200 : 2300;
    const hold = reduce ? 400 : base;

    function dismiss() {
      if (doneRef.current) return;
      doneRef.current = true;
      setLeaving(true);
      try { localStorage.setItem(SPLASH_KEY, '1'); } catch { /* ignore */ }
      // Leave (transition-into-tool) durations — kept in sync with the CSS below.
      const out = variant === 'zoom' ? 640 : variant === 'forge' ? 580 : variant === 'boot' ? 460 : 420;
      window.setTimeout(onDone, out);
    }

    const timer = window.setTimeout(dismiss, hold);
    window.addEventListener('keydown', dismiss);
    window.addEventListener('pointerdown', dismiss);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', dismiss);
      window.removeEventListener('pointerdown', dismiss);
    };
  }, [onDone, variant]);

  return (
    <div className={`splash ${variant} ${leaving ? 'leaving' : ''}`} role="presentation" data-variant={variant}>
      <div className="header-frieze left splash-frieze" aria-hidden="true"><Meander /></div>
      <div className="header-frieze right splash-frieze" aria-hidden="true"><Meander /></div>

      <div className="splash-core">
        <div className="splash-hero" aria-hidden="true" />

        {variant === 'boot' ? (
          <div className="splash-boot" data-nogreek aria-hidden="true">
            {BOOT_LINES.map((l, i) => (
              <div className="boot-line" style={{ animationDelay: `${0.5 + i * 0.32}s` }} key={i}>
                <span className="boot-ok">›</span> {l}
              </div>
            ))}
            <div className="boot-ready" style={{ animationDelay: `${0.5 + BOOT_LINES.length * 0.32}s` }}>
              READY<span className="boot-cursor">▊</span>
            </div>
          </div>
        ) : (
          <div className="splash-bar" aria-hidden="true"><span /></div>
        )}
      </div>

      <div className="splash-skip">click or press any key to skip</div>
      {variant === 'boot' && <div className="splash-scanlines" aria-hidden="true" />}
    </div>
  );
}
