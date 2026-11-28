import { useEffect, useLayoutEffect, useState, useCallback, useRef, type CSSProperties } from 'react';
import { Button } from './ui';

// A lightweight, self-contained guided tour. Each step optionally switches the center
// tab and spotlights a target element (found by a [data-tour="…"] attribute), showing a
// coach card beside it. Rides on the shipped Cannae demo engagement so a first-time
// evaluator sees the whole workspace, one stop per tab: engagement, chat, commands, recon,
// funnel, Surus, parser, tools, report, team server, settings.

interface Step {
  tab?: string;         // switch the center tab before showing this step
  openLeft?: boolean;   // ensure the collapsible Engagements panel is expanded first
  selector?: string;    // element to spotlight; absent → a centered card
  eyebrow: string;
  title: string;
  body: string;
}

const STEPS: Step[] = [
  {
    eyebrow: 'Guided tour',
    title: 'Welcome to Hannibal',
    body: 'A quick walk through the workspace, one stop per tab. A demo engagement called Cannae ' +
      'is already loaded with fictional data, so nothing here touches a real target. Move with ' +
      'the buttons or the ← → arrows, click a dot to jump to any step, and press Esc to leave ' +
      'whenever you want.',
  },
  {
    openLeft: true,
    selector: '[data-tour="engagements"]',
    eyebrow: 'Step 1 · Engagements',
    title: 'Start with a campaign',
    body: 'Every session is scoped to one engagement. The demo one, Cannae, is a fictional ' +
      'external pentest of a mid-size shipping company, and its tabs are already filled with ' +
      'recon, findings, and a report. Whichever engagement you select is the one every tab ' +
      'follows. When you want to do real work, create your own from here, then pin or switch ' +
      'between them any time.',
  },
  {
    tab: 'hannibal', selector: '[data-tour="tab-hannibal"]',
    eyebrow: 'Step 2 · Hannibal',
    title: 'Ask Hannibal anything',
    body: 'A chat that already knows the engagement. Every host, finding, and command that has ' +
      'run is in its context, so it answers from this engagement’s own data instead of guessing. ' +
      'Ask it "what are my biggest risks?", have it draft the next command, or get it to explain ' +
      'a result. It can hand a runnable command straight to the Commands tab.',
  },
  {
    tab: 'command', selector: '[data-tour="tab-command"]',
    eyebrow: 'Step 3 · Commands',
    title: 'Run tools by hand',
    body: 'The manual console. Type a command such as nmap -sV target and it runs on the Kali ' +
      'host with output streamed back live. Every command is scope-checked before it fires and ' +
      'recorded in the audit log, so hands-on work stays as accountable as the automated passes.',
  },
  {
    tab: 'osint', selector: '[data-tour="tab-osint"]',
    eyebrow: 'Step 4 · OSINT',
    title: 'Passive reconnaissance',
    body: 'Passive collection that never sends a packet to the target: subdomains, certificates, ' +
      'breach credentials, exposed services, Google dorks, and screenshots. The sub-tabs group ' +
      'it into recon, attribution, screenshots, dorks, and breach data. Most engagements start ' +
      'here.',
  },
  {
    tab: 'active', selector: '[data-tour="tab-active"]',
    eyebrow: 'Step 5 · Active funnel',
    title: 'Narrow the surface',
    body: 'Take the large passive surface and narrow it one stage at a time (resolve, liveness, ' +
      'visual, fingerprint) down to the handful of live hosts worth attention. Each host that ' +
      'survives is scored, CVE-graded, and explained, so you can see what to hit first and why.',
  },
  {
    tab: 'surus', selector: '[data-tour="tab-surus"]',
    eyebrow: 'Step 6 · Surus',
    title: 'The recon engine',
    body: 'Named after Hannibal’s war elephant. Surus runs passive OSINT and the active funnel ' +
      'as one supervised recon run on an in-scope target. Pick passive or active, set how often ' +
      'it pauses for you, and type the oath to start. It never does anything louder than the funnel.',
  },
  {
    tab: 'parser', selector: '[data-tour="tab-parser"]',
    eyebrow: 'Step 7 · Parser',
    title: 'Import outside tooling',
    body: 'Drop in output from other tools (Nmap, Nessus, Nuclei, BloodHound, RoadRecon, Certipy, ' +
      'PingCastle, and a dozen more formats). Hannibal turns it into ranked targets and ' +
      'attack-path graphs, then folds them into the engagement’s findings and chat context. ' +
      'You can also turn on AI extraction: point it at any file, and the model pulls out ' +
      'candidates you review, edit, and approve before they save to the engagement.',
  },
  {
    tab: 'tools', selector: '[data-tour="tab-tools"]',
    eyebrow: 'Step 8 · Tools',
    title: 'The arsenal and its plumbing',
    body: 'Turn the 100-plus integrated tools on or off, add OSINT API keys (Shodan, Censys, ' +
      'Hunter, and others), and route traffic through an egress-proxy pool, all without leaving ' +
      'the app. Set what Hannibal can reach for before you let it loose.',
  },
  {
    tab: 'report', selector: '[data-tour="tab-report"]',
    eyebrow: 'Step 9 · Report',
    title: 'The deliverable',
    body: 'A themed, client-ready report in executive and technical versions, exportable to PDF. ' +
      'It pulls together everything above: findings, recon, Surus runs, and the full command ' +
      'audit trail. This is the deliverable you hand to the client at the end.',
  },
  {
    tab: 'teamserver', selector: '[data-tour="tab-teamserver"]',
    eyebrow: 'Step 10 · Team Server',
    title: 'Work as a team',
    body: 'Connect this client to a Command Post, the shared team server, and run an engagement ' +
      'alongside other operators. Once you are enrolled, your findings sync up to the team and ' +
      'theirs come back, so everyone works from one picture. Enrollment and the operator roster ' +
      'live on the Command Post. From here you connect, set per-engagement sync, and push or pull ' +
      'whenever you want.',
  },
  {
    selector: '[data-tour="audit-toggle"]',
    eyebrow: 'Step 11 · Audit log',
    title: 'Every command, recorded',
    body: 'The clock icon opens the audit log: a timestamped, append-only record of every ' +
      'command the workspace runs, whether you type it by hand or Hannibal and Surus fire it. ' +
      'It records the command, its target, the executing host’s egress IP, and the outcome, so ' +
      'the engagement stays accountable and you can show exactly what touched the target and when.',
  },
  {
    selector: '[data-tour="sidepanel-toggle"]',
    eyebrow: 'Step 12 · Hannibal side panel',
    title: 'Keep Hannibal at hand',
    body: 'The laurel icon docks Hannibal as a side panel on the right of any tab, sharing the ' +
      'same conversation as the ĦΔΠΠΙΒΔŁ tab. Read your recon or a draft report on the left while ' +
      'you ask Hannibal about it on the right, without leaving the tab you’re on. It’s opt-in, ' +
      'so toggle it whenever you want a second pair of hands alongside the work.',
  },
  {
    tab: 'settings', selector: '[data-tour="tab-settings"]',
    eyebrow: 'Step 13 · Settings',
    title: 'Wire up the engine',
    body: 'Choose your LLM provider (a cloud model or a local Ollama one), set the theme, toggle ' +
      'the completion chime, and manage scope enforcement and the safety guardrails. Set it once ' +
      'and every tab respects it. That is the end of the tour.',
  },
];

export function TourOverlay({ setTab, setLeftCollapsed, onClose }: { setTab: (t: string) => void; setLeftCollapsed: (v: boolean) => void; onClose: () => void }) {
  const [i, setI] = useState(0);
  const [rect, setRect] = useState<DOMRect | null>(null);
  const step = STEPS[i];
  const last = i === STEPS.length - 1;
  const CARD_W = 340;
  const cardRef = useRef<HTMLDivElement>(null);
  const titleId = 'tour-title';

  const measure = useCallback(() => {
    const sel = STEPS[i].selector;
    if (!sel) { setRect(null); return; }
    const el = document.querySelector(sel) as HTMLElement | null;
    setRect(el ? el.getBoundingClientRect() : null);
  }, [i]);

  // Expand the Engagements panel / switch the center tab for the step, then measure
  // once the DOM has updated (a collapsed panel or unopened tab has no target to spotlight).
  useLayoutEffect(() => {
    if (step.openLeft) setLeftCollapsed(false);
    if (step.tab) setTab(step.tab);
    const t = setTimeout(measure, 70);
    return () => clearTimeout(t);
  }, [i]);  // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const on = () => measure();
    window.addEventListener('resize', on);
    window.addEventListener('scroll', on, true);
    return () => { window.removeEventListener('resize', on); window.removeEventListener('scroll', on, true); };
  }, [measure]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      else if (e.key === 'ArrowRight') setI(x => Math.min(x + 1, STEPS.length - 1));
      else if (e.key === 'ArrowLeft') setI(x => Math.max(x - 1, 0));
      else if (e.key === 'Tab') {
        // Focus trap: contain Tab within the coach card so it can't reach the
        // app dimmed behind the spotlight.
        const root = cardRef.current;
        if (!root) return;
        const f = root.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
        if (!f.length) return;
        const first = f[0], lastEl = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); lastEl.focus(); }
        else if (!e.shiftKey && document.activeElement === lastEl) { e.preventDefault(); first.focus(); }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  // Pull focus into the coach card on open so the dialog is announced and the
  // keyboard controls (Esc, ← →, Tab) act on it rather than whatever was focused.
  useEffect(() => {
    const el = cardRef.current;
    if (el && !el.contains(document.activeElement)) el.focus();
  }, []);

  // Card placement: prefer below the target, then above. For a TALL target with no room
  // either way (e.g. the full-height engagements panel) place the card BESIDE it, vertically
  // centered — otherwise it gets crammed against the top edge with its buttons at the very top.
  // Falls back to screen-centered.
  const M = 12;
  const CARD_H = 280;   // rough card height, for vertical clamping
  let cardStyle: CSSProperties;
  if (rect) {
    const clampX = (x: number) => Math.min(Math.max(x, M), window.innerWidth - CARD_W - M);
    const clampY = (y: number) => Math.min(Math.max(y, M), window.innerHeight - CARD_H - M);
    const beside = clampY(rect.top + rect.height / 2 - CARD_H / 2);   // centered on the target
    if (window.innerHeight - rect.bottom > 240) {
      cardStyle = { top: rect.bottom + M, left: clampX(rect.left) };            // below
    } else if (rect.top > 240) {
      cardStyle = { bottom: window.innerHeight - rect.top + M, left: clampX(rect.left) };  // above
    } else if (window.innerWidth - rect.right > CARD_W + M) {
      cardStyle = { top: beside, left: rect.right + M };                        // beside (right)
    } else if (rect.left > CARD_W + M) {
      cardStyle = { top: beside, left: rect.left - CARD_W - M };                // beside (left)
    } else {
      cardStyle = { top: '50%', left: '50%', transform: 'translate(-50%,-50%)' };
    }
  } else {
    cardStyle = { top: '50%', left: '50%', transform: 'translate(-50%,-50%)' };
  }

  return (
    <div style={{ position: 'fixed', inset: 0, zIndex: 10000 }}>
      {/* spotlight ring — its huge box-shadow dims everything except the target */}
      {rect ? (
        <div style={{
          position: 'fixed', top: rect.top - 8, left: rect.left - 8,
          width: rect.width + 16, height: rect.height + 16,
          border: '2px solid var(--bronze-bright)', borderRadius: 8,
          boxShadow: '0 0 0 9999px rgba(8,6,14,0.66)', pointerEvents: 'none',
          transition: 'top .22s ease, left .22s ease, width .22s ease, height .22s ease',
        }} />
      ) : (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(8,6,14,0.72)' }} onClick={onClose} />
      )}

      {/* coach card */}
      <div ref={cardRef} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} style={{
        position: 'fixed', width: CARD_W, maxWidth: 'calc(100vw - 24px)', outline: 'none',
        background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 10,
        padding: '16px 18px', boxShadow: '0 12px 40px rgba(0,0,0,0.5)', ...cardStyle,
      }}>
        <div style={{
          fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', letterSpacing: '0.08em',
          textTransform: 'uppercase', color: 'var(--bronze-bright)', marginBottom: 6,
        }}>{step.eyebrow}</div>
        <div id={titleId} style={{ fontSize: 15, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>{step.title}</div>
        <div style={{ fontSize: 'var(--text-md)', lineHeight: 1.55, color: 'var(--text-secondary)' }}>{step.body}</div>

        {/* progress dots */}
        <div style={{ display: 'flex', gap: 5, margin: '14px 0' }}>
          {STEPS.map((_, k) => (
            <span key={k} onClick={() => setI(k)} style={{
              width: 7, height: 7, borderRadius: '50%', cursor: 'pointer',
              background: k === i ? 'var(--bronze-bright)' : 'var(--border)',
            }} />
          ))}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button type="button" onClick={onClose} style={{
            background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer',
            fontSize: 'var(--text-base)', padding: 0, marginRight: 'auto',
          }}>Skip tour</button>
          {i > 0 && <Button variant="secondary" size="sm" onClick={() => setI(x => x - 1)}>Back</Button>}
          <Button size="sm" onClick={() => (last ? onClose() : setI(x => x + 1))}>
            {last ? 'Finish' : 'Next'}
          </Button>
        </div>
      </div>
    </div>
  );
}
