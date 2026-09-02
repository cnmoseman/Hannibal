import { useState, useEffect, useRef, useCallback, useMemo, useSyncExternalStore, Component, type ReactNode, type ErrorInfo } from 'react';
import type { Engagement } from './types';
import TabIcon from './components/TabIcons';
import { EngagementPanel } from './components/EngagementPanel';
import { HannibalPanel } from './components/HannibalPanel';
import { SurusPanel } from './components/SurusPanel';
import { ChatConsole } from './components/ChatConsole';
import { ChatSidePanel } from './components/ChatSidePanel';
import { CommandPane } from './components/CommandPane';
import { AuditLog } from './components/AuditLog';
import { OSINTPanel } from './components/OSINTPanel';
import { ActiveFunnelPanel } from './components/ActiveFunnelPanel';
import { ToolsPanel } from './components/ToolsPanel';
import { ReportPanel } from './components/ReportPanel';
import { ParserPanel } from './components/ParserPanel';
import { SettingsPanel } from './components/SettingsPanel';
import { TeamServerPanel } from './components/TeamServerPanel';
import { Meander } from './components/Phalanx';
import { Splash, shouldShowSplash } from './components/Splash';
import { ToastHost } from './components/ToastHost';
import { CommandPalette, type PaletteAction } from './components/CommandPalette';
import { TourOverlay } from './components/TourOverlay';
import { VaultGate } from './components/VaultGate';
import { Unlock } from './components/Unlock';
import { ResizeHandle } from './components/ResizeHandle';
import { useAppEvent } from './appEvents';
import { subscribeBadges, getBadges, clearBadge } from './tabBadges';
import { subscribeSidePanel, isSidePanelOpen, setSidePanelOpen, toggleSidePanel } from './sidepanel';
import { onPivot } from './pivot';
import { onChatPrefill } from './chatPrefill';
import { updateEngagement, fetchEngagements, getAuthStatus } from './api';
import { scrubErrorTurns, pruneOrphanThreads, migrateMsgIds } from './chatThreads';
import { toast } from './toast';
import { applyTheme, loadSavedTheme, applyMode, loadSavedMode, saveMode, isBeigeUnlocked, unlockBeige, type Mode } from './themes';

type TabId = 'hannibal' | 'command' | 'osint' | 'active' | 'surus' | 'parser' | 'tools' | 'report' | 'teamserver' | 'settings' | 'autopilot';

// The legacy autonomous-pentest console is hidden by default (repositioned away from
// "auto-pentest"). Set localStorage 'redteam.showAutopilot'='1' to bring it back.
const SHOW_AUTOPILOT = (() => {
  try { return localStorage.getItem('redteam.showAutopilot') === '1'; } catch { return false; }
})();
// Order matters: Alt+1..8 map to TAB_IDS[0..7] (Ctrl/Cmd+number is browser-reserved).
const TAB_IDS: TabId[] = [
  'hannibal', 'command', 'osint', 'active', 'surus', 'parser', 'tools', 'report', 'teamserver', 'settings',
  ...(SHOW_AUTOPILOT ? ['autopilot' as TabId] : []),
];
const TAB_LABELS: Record<TabId, string> = {
  hannibal: 'ĦΔΠΠΙΒΔŁ', command: 'Commands', osint: 'OSINT', active: 'Active', surus: 'Surus',
  parser: 'Parser', tools: 'Tools', report: 'Report', teamserver: 'Team Server',
  settings: 'Settings', autopilot: 'Autopilot',
};
const TAB_KEY = 'redteam.activeTab';
const ENG_KEY = 'redteam.activeEngagement';

// Resizable side panels — persisted widths + collapse state, with sane clamps.
const LEFT_W_KEY = 'redteam.leftWidth';
const RIGHT_W_KEY = 'redteam.rightWidth';
const DOCK_W_KEY = 'redteam.dockWidth';
const LEFT_COLLAPSED_KEY = 'redteam.leftCollapsed';
const LEFT_DEFAULT = 280, RIGHT_DEFAULT = 320, DOCK_DEFAULT = 380;
const LEFT_MIN = 210, LEFT_MAX = 520;
const RIGHT_MIN = 240, RIGHT_MAX = 560;
const DOCK_MIN = 300, DOCK_MAX = 620;
const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
function loadNum(key: string, def: number): number {
  try { const v = parseInt(localStorage.getItem(key) ?? '', 10); return Number.isFinite(v) ? v : def; } catch { return def; }
}

class PanelBoundary extends Component<{ label: string; children: ReactNode }, { error: string | null }> {
  state = { error: null };
  static getDerivedStateFromError(e: Error) { return { error: e.message }; }
  componentDidCatch(e: Error, info: ErrorInfo) { console.error('[PanelBoundary]', e, info); }
  render() {
    if (this.state.error) {
      return (
        <div style={{ padding: 20, fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--red)' }}>
          <div style={{ marginBottom: 6, color: 'var(--text-muted)' }}>{this.props.label} crashed</div>
          <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: 'var(--red)' }}>{this.state.error}</pre>
          <button
            style={{ marginTop: 10, background: 'none', border: '1px solid var(--border)', color: 'var(--text-muted)', cursor: 'pointer', padding: '3px 8px', borderRadius: 3 }}
            onClick={() => this.setState({ error: null })}
          >retry</button>
        </div>
      );
    }
    return this.props.children;
  }
}

// Blank tabs (no engagement) — uniform centred message over the watermark.
const BLANK_TAB_MSG: Record<string, string> = {
  hannibal: 'Select an engagement to brief ĦΔΠΠΙΒΔŁ.',
  command: 'Select an engagement to issue commands.',
  osint: 'Select an engagement to begin reconnaissance.',
  active: 'Select an engagement to run the active-recon funnel.',
  surus: 'Select an engagement to unleash Surus on a target.',
  parser: 'Select an engagement to parse files into a target list.',
  report: 'Select an engagement to assemble the report.',
};

export default function App() {
  const [activeEngagement, setActiveEngagement] = useState<Engagement | null>(null);
  // Kept current so the once-registered pivot listener reads the live engagement.
  const activeEngagementRef = useRef<Engagement | null>(null);
  activeEngagementRef.current = activeEngagement;

  // Local-API auth gate. The API authenticates this browser with a same-origin
  // HttpOnly cookie (hb_auth); on mount we ask the server whether we carry a valid
  // one. undefined = probing (render nothing), false = show the Unlock boot gate,
  // true = render the app as usual. When auth is disabled server-side, /auth/status
  // returns true, so this is a no-op in that mode.
  const [authOk, setAuthOk] = useState<boolean | undefined>(undefined);
  useEffect(() => {
    let cancelled = false;
    getAuthStatus().then(ok => { if (!cancelled) setAuthOk(ok); });
    return () => { cancelled = true; };
  }, []);
  const [auditRefresh, setAuditRefresh] = useState(0);
  const [centerTab, setCenterTab] = useState<TabId>(() => {
    try { const s = localStorage.getItem(TAB_KEY) as TabId | null; if (s && TAB_IDS.includes(s)) return s; } catch { /* ignore */ }
    return 'hannibal';
  });
  // P4: lazy-mount tab panels. A panel is rendered only once its tab has been
  // visited, then kept mounted (hidden) so its in-flight state survives later tab
  // switches. A never-visited tab pays zero render/effect cost, and on boot only
  // the active (restored) tab mounts. We keep-alive rather than unmount-on-switch
  // because several panels hold live work that unmounting would abort — chat
  // streaming, OSINT/Active scans, Surus autonomous runs, the Report AI Scribe,
  // and (when enabled) a running Autopilot.
  const [mountedTabs, setMountedTabs] = useState<Set<TabId>>(() => new Set([centerTab]));
  const [themeId, setThemeId] = useState<string>(() => {
    const t = loadSavedTheme();
    applyTheme(t);
    return t.id;
  });
  const [beigeUnlocked, setBeigeUnlocked] = useState<boolean>(isBeigeUnlocked);
  const [ackOpen, setAckOpen] = useState(false);
  const [mode, setMode] = useState<Mode>(() => {
    const m = loadSavedMode();
    applyMode(m);
    return m;
  });
  const [auditOpen, setAuditOpen] = useState(false);
  const [glitch, setGlitch] = useState(false);
  // The intro splash now plays AFTER the vault gate clears (unlock, or "continue
  // without a passphrase"), not before it. Decide once at mount whether it's
  // pending (lazily — the value never changes); the gate arms it via onGateSettled
  // once the operator is through.
  const splashPendingRef = useRef<boolean>();
  if (splashPendingRef.current === undefined) splashPendingRef.current = shouldShowSplash();
  const [showSplash, setShowSplash] = useState(false);
  // Until the gate resolves, an opaque boot cover masks the app so its content can't
  // flash (or take focus) behind the async vault-status probe, before the gate paints.
  const [gateSettled, setGateSettled] = useState(false);
  const onGateSettled = useCallback(() => {
    setGateSettled(true);
    if (splashPendingRef.current) {
      splashPendingRef.current = false;
      setShowSplash(true);
    }
  }, []);

  // Easter egg — the Konami code (↑↑↓↓←→←→ B A) unlocks the hidden beige mode.
  const konamiRef = useRef(0);
  useEffect(() => {
    const SEQ = ['arrowup', 'arrowup', 'arrowdown', 'arrowdown', 'arrowleft', 'arrowright', 'arrowleft', 'arrowright', 'b', 'a'];
    function onKey(e: KeyboardEvent) {
      const k = e.key.toLowerCase();
      konamiRef.current = k === SEQ[konamiRef.current] ? konamiRef.current + 1 : (k === SEQ[0] ? 1 : 0);
      if (konamiRef.current < SEQ.length) return;
      konamiRef.current = 0;
      if (isBeigeUnlocked()) return;   // already found — don't nag
      unlockBeige();
      setBeigeUnlocked(true);
      setAckOpen(true);
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);

  // Guided tour: relaunch on request (Settings button), and auto-offer once on first run
  // after the splash clears — the demo engagements make it a live walkthrough.
  useAppEvent('start-tour', () => setTourOpen(true));
  // "Replay intro" (Settings) plays the splash again in place — no reload, so it
  // works regardless of vault state or a lingering ?intro=off in the URL.
  useAppEvent('replay-intro', () => setShowSplash(true));
  useEffect(() => {
    // Wait for the whole intro to clear: the gate first, then the splash.
    if (!gateSettled || showSplash) return;
    let seen = true;
    try { seen = localStorage.getItem('hannibal.tourSeen') === '1'; } catch { /* ignore */ }
    if (seen) return;
    const t = setTimeout(() => setTourOpen(true), 700);
    return () => clearTimeout(t);
  }, [gateSettled, showSplash]);
  const closeTour = useCallback(() => {
    setTourOpen(false);
    try { localStorage.setItem('hannibal.tourSeen', '1'); } catch { /* ignore */ }
  }, []);
  const [leftWidth, setLeftWidth] = useState(() => clamp(loadNum(LEFT_W_KEY, LEFT_DEFAULT), LEFT_MIN, LEFT_MAX));
  const [rightWidth, setRightWidth] = useState(() => clamp(loadNum(RIGHT_W_KEY, RIGHT_DEFAULT), RIGHT_MIN, RIGHT_MAX));
  const [dockWidth, setDockWidth] = useState(() => clamp(loadNum(DOCK_W_KEY, DOCK_DEFAULT), DOCK_MIN, DOCK_MAX));
  const [leftCollapsed, setLeftCollapsed] = useState(() => {
    try { return localStorage.getItem(LEFT_COLLAPSED_KEY) === '1'; } catch { return false; }
  });

  // Random glitch bursts on the banner logo.
  useEffect(() => {
    let on: ReturnType<typeof setTimeout>;
    let off: ReturnType<typeof setTimeout>;
    const tick = () => {
      on = setTimeout(() => {
        setGlitch(true);
        off = setTimeout(() => { setGlitch(false); tick(); }, 430);
      }, 20000 + Math.random() * 40000);
    };
    tick();
    return () => { clearTimeout(on); clearTimeout(off); };
  }, []);

  // Tab notification badges (e.g. OSINT scan finished while on another tab).
  const badges = useSyncExternalStore(subscribeBadges, getBadges, getBadges);
  // Opt-in Hannibal side-panel visibility (off by default; shown on any tab except
  // HANNIBAL, which already IS the full chat). Driven by the ✦ header button, the
  // panel's › handle, and the Settings row — all one persisted boolean.
  const panelOpen = useSyncExternalStore(subscribeSidePanel, isSidePanelOpen, isSidePanelOpen);
  // Viewing a tab clears its badge.
  useEffect(() => { clearBadge(centerTab); }, [centerTab, badges]);

  // Persist the active tab so a reload returns you to where you were.
  useEffect(() => { try { localStorage.setItem(TAB_KEY, centerTab); } catch { /* ignore */ } }, [centerTab]);

  // Mark the active tab mounted the first time it's shown (keep-alive; see mountedTabs
  // above). Done during render, not in an effect, so a newly-visited panel mounts in
  // the same commit as the tab switch — no blank frame between switch and paint.
  if (!mountedTabs.has(centerTab)) setMountedTabs(prev => new Set(prev).add(centerTab));

  // Pivot a host (from an OSINT finding) → switch to Commands (CommandPane prefills
  // the scan itself) and fold the host into the engagement scope so it becomes a
  // tracked target. Classify by shape; dedupe; PATCH only the changed bucket
  // (backend merges scope field-wise, so other scope data is preserved).
  useEffect(() => onPivot(async ({ host }) => {
    setCenterTab('command');
    const eng = activeEngagementRef.current;
    if (!eng) return;
    const bucket: 'cidrs' | 'ips' | 'domains' =
      host.includes('/') ? 'cidrs' : /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ? 'ips' : 'domains';
    const existing = eng.scope[bucket] ?? [];
    if (existing.includes(host)) { toast.info(`${host} already in scope`); return; }
    try {
      const updated = await updateEngagement(eng.id, { scope: { [bucket]: [...existing, host] } });
      setActiveEngagement(updated);
      toast.success(`Added ${host} to scope`);
    } catch (err) {
      toast.error(`Couldn't add ${host} to scope: ${err instanceof Error ? err.message : String(err)}`);
    }
  }), []);

  // A prefill from another tab (e.g. the Parser's "⇢ Chat" top-targets briefing)
  // drops text into the chat input — switch to the ĦΔΠΠΙΒΔŁ (chat) tab so the
  // operator sees it land. ChatConsole owns actually filling/sending the box.
  useEffect(() => onChatPrefill(() => setCenterTab('hannibal')), []);

  // Chat-thread localStorage hygiene (self-healing, runs once on mount):
  //  1. Scrub any failed-turn assistant messages the backend persisted
  //     ("Agent error: …") so they never render in a thread again.
  //  2. Prune threads/active pointers for engagements that no longer exist
  //     (stale demo ids, UUIDs from old testing). We fetch the live engagement
  //     list here because App holds only the active engagement — EngagementPanel
  //     owns the list — and prune is guarded to no-op on an empty list.
  useEffect(() => {
    scrubErrorTurns();
    migrateMsgIds();
    let cancelled = false;
    fetchEngagements()
      .then(list => {
        if (cancelled) return;
        pruneOrphanThreads(list.map(e => e.id));
        // Resume the engagement that was active before a reload. Done here at the App
        // level (not in EngagementPanel) so it works even when the engagements side
        // panel starts collapsed: the panel isn't mounted then, so its own restore never
        // ran and the app looked engagement-less until you expanded it (then it "jumped").
        if (!activeEngagementRef.current) {
          let saved: string | null = null;
          try { saved = localStorage.getItem(ENG_KEY); } catch { /* ignore */ }
          const match = saved ? list.find(e => e.id === saved) : undefined;
          if (match) { setActiveEngagement(match); toast.info(`Resumed ${match.name}`); }
        }
      })
      .catch(() => { /* leave threads untouched if the list can't be loaded */ });
    return () => { cancelled = true; };
  }, []);

  // Persist panel widths + left-collapse so the layout survives reloads.
  useEffect(() => { try { localStorage.setItem(LEFT_W_KEY, String(leftWidth)); } catch { /* ignore */ } }, [leftWidth]);
  useEffect(() => { try { localStorage.setItem(RIGHT_W_KEY, String(rightWidth)); } catch { /* ignore */ } }, [rightWidth]);
  useEffect(() => { try { localStorage.setItem(DOCK_W_KEY, String(dockWidth)); } catch { /* ignore */ } }, [dockWidth]);
  useEffect(() => { try { localStorage.setItem(LEFT_COLLAPSED_KEY, leftCollapsed ? '1' : '0'); } catch { /* ignore */ } }, [leftCollapsed]);

  // Persist the active engagement so it can be resumed on reload. Restore happens in the
  // mount effect above (panel-independent). Only write on non-null so the initial null
  // render can't clobber the saved id before the list loads.
  useEffect(() => {
    if (activeEngagement) { try { localStorage.setItem(ENG_KEY, activeEngagement.id); } catch { /* ignore */ } }
  }, [activeEngagement]);

  // Global keyboard shortcuts: Alt+1..8 switch tabs, Esc closes the audit log,
  // "/" focuses the active panel's search box.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const el = e.target as HTMLElement | null;
      const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
      // Ctrl/Cmd+K — command palette. Works even while typing in a field.
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault(); setPaletteOpen(o => !o); return;
      }
      // Use e.code (layout-independent) — Alt can remap e.key on some keyboards.
      if (e.altKey && !e.ctrlKey && !e.metaKey && /^Digit[1-8]$/.test(e.code)) {
        e.preventDefault(); setCenterTab(TAB_IDS[Number(e.code.slice(5)) - 1]); return;
      }
      if (typing) return;
      if (e.key === 'Escape' && auditOpen) { setAuditOpen(false); return; }
      if (e.key === '/') {
        const s = document.querySelector('.tab-panel.active input[type="search"]') as HTMLInputElement | null;
        if (s) { e.preventDefault(); s.focus(); }
      }
    }
    // Capture phase so nothing downstream can swallow the shortcut first.
    window.addEventListener('keydown', onKey, { capture: true });
    return () => window.removeEventListener('keydown', onKey, { capture: true });
  }, [auditOpen]);

  const selectMode = useCallback((m: Mode) => {
    setMode(m);
    applyMode(m);
    saveMode(m);
  }, []);

  const handleCommandRun = useCallback(() => {
    setAuditRefresh(n => n + 1);
  }, []);

  // Command palette actions — tab switches + the global layout/appearance toggles.
  const paletteActions: PaletteAction[] = useMemo(() => {
    const acts: PaletteAction[] = TAB_IDS.map((id, i) => ({
      id: `tab:${id}`,
      label: `Go to ${TAB_LABELS[id]}`,
      hint: `Alt+${i + 1}`,
      keywords: 'tab switch view ' + id,
      run: () => setCenterTab(id),
    }));
    acts.push(
      { id: 'audit', label: auditOpen ? 'Hide audit log' : 'Show audit log', keywords: 'history commands', run: () => setAuditOpen(o => !o) },
      { id: 'left', label: leftCollapsed ? 'Show engagements panel' : 'Hide engagements panel', keywords: 'sidebar collapse', run: () => setLeftCollapsed(c => !c) },
    );
    // One action per appearance mode (skip the current one).
    (['dark', 'light', 'beige'] as Mode[]).filter(m => m !== mode && (m !== 'beige' || beigeUnlocked)).forEach(m => {
      acts.push({ id: `mode:${m}`, label: `Switch to ${m} mode`, keywords: 'theme appearance color', run: () => selectMode(m) });
    });
    acts.push(
      { id: 'reset-layout', label: 'Reset panel widths', keywords: 'resize default', run: () => { setLeftWidth(LEFT_DEFAULT); setRightWidth(RIGHT_DEFAULT); setLeftCollapsed(false); } },
    );
    return acts;
  }, [auditOpen, leftCollapsed, mode, selectMode, beigeUnlocked]);

  const gridCols = `${leftCollapsed ? 22 : leftWidth}px 1fr ${auditOpen ? rightWidth : 0}px`;

  // Auth boot gate (single top-level gate): while probing render nothing; without a
  // valid auth cookie show <Unlock/>; only render the app once authenticated.
  if (authOk === undefined) return null;
  if (!authOk) return <Unlock />;

  return (
    <>
      {!gateSettled && <div className="boot-cover" aria-hidden="true" />}
      {showSplash && <Splash onDone={() => setShowSplash(false)} />}
      {tourOpen && <TourOverlay setTab={(t) => setCenterTab(t as TabId)} setLeftCollapsed={setLeftCollapsed} onClose={closeTour} />}
    <div className={`app-layout ${auditOpen ? '' : 'audit-collapsed'} ${leftCollapsed ? 'left-collapsed' : ''}`}
      style={{ gridTemplateColumns: gridCols }}>
      {/* Header */}
      <header className="app-header">
        <div className="header-frieze left" aria-hidden><Meander /></div>
        <div className="header-frieze right" aria-hidden><Meander /></div>
        <div className="app-title">
          <div className="app-title-row">
            <span className={`logo ${glitch ? 'glitching' : ''}`} data-text="ĦΔΠΠΙΒΔŁ" role="img" aria-label="Hannibal">ĦΔΠΠΙΒΔŁ</span>
          </div>
          <span className="status-text">OFFEΠSΙVE SECURΙTY ΔSSΙSTΔΠT · v1.25.9</span>
        </div>
      </header>
      {/* Left: Engagement Panel (collapsible + resizable) */}
      {leftCollapsed ? (
        <button className="panel-rail left" onClick={() => setLeftCollapsed(false)}
          title="Show engagements" aria-label="Show engagements panel">›</button>
      ) : (
        <aside className="panel" style={{ position: 'relative' }} data-tour="engagements">
          <PanelBoundary label="Engagements">
            <EngagementPanel
              activeId={activeEngagement?.id ?? null}
              onSelect={setActiveEngagement}
              onUpdate={setActiveEngagement}
              onCollapse={() => setLeftCollapsed(true)}
            />
          </PanelBoundary>
          <ResizeHandle side="left"
            onDelta={dx => setLeftWidth(w => clamp(w + dx, LEFT_MIN, LEFT_MAX))}
            onReset={() => setLeftWidth(LEFT_DEFAULT)} />
        </aside>
      )}

      {/* Center: Chat + Command */}
      <main style={{ display: 'flex', flexDirection: 'column', background: 'var(--bg-black)', borderRight: '1px solid var(--border)', overflow: 'hidden' }}>
        <div className="tab-bar" role="tablist" aria-label="Workspace tabs">
          <button type="button" role="tab" id="tab-hannibal" aria-controls="panel-hannibal" data-tour="tab-hannibal" aria-label="Hannibal" aria-selected={centerTab === 'hannibal'} className={`tab ${centerTab === 'hannibal' ? 'active' : ''}`} onClick={() => setCenterTab('hannibal')}><span className="tab-ico"><TabIcon name="laurel" /></span>ĦΔΠΠΙΒΔŁ</button>
          <button type="button" role="tab" id="tab-command" aria-controls="panel-command" data-tour="tab-command" aria-selected={centerTab === 'command'} className={`tab ${centerTab === 'command' ? 'active' : ''}`} onClick={() => setCenterTab('command')}><span className="tab-ico"><TabIcon name="jupiter" /></span>COMMANDS</button>
          <button type="button" role="tab" id="tab-osint" aria-controls="panel-osint" data-tour="tab-osint" aria-selected={centerTab === 'osint'} className={`tab ${centerTab === 'osint' ? 'active' : ''}`} onClick={() => setCenterTab('osint')}>
            <span className="tab-ico"><TabIcon name="mercury" /></span>OSINT{badges.osint ? <span className="tab-badge" aria-label="scan finished" /> : null}
          </button>
          <button type="button" role="tab" id="tab-active" aria-controls="panel-active" data-tour="tab-active" aria-selected={centerTab === 'active'} className={`tab ${centerTab === 'active' ? 'active' : ''}`} onClick={() => setCenterTab('active')}><span className="tab-ico"><TabIcon name="diana" /></span>ACTIVE</button>
          <button type="button" role="tab" id="tab-surus" aria-controls="panel-surus" data-tour="tab-surus" aria-selected={centerTab === 'surus'} className={`tab ${centerTab === 'surus' ? 'active' : ''}`} onClick={() => setCenterTab('surus')}><span className="tab-ico"><TabIcon name="mars" /></span>SURUS</button>
          <button type="button" role="tab" id="tab-parser" aria-controls="panel-parser" data-tour="tab-parser" aria-selected={centerTab === 'parser'} className={`tab ${centerTab === 'parser' ? 'active' : ''}`} onClick={() => setCenterTab('parser')}><span className="tab-ico"><TabIcon name="ceres" /></span>PARSER</button>
          <button type="button" role="tab" id="tab-tools" aria-controls="panel-tools" data-tour="tab-tools" aria-selected={centerTab === 'tools'} className={`tab ${centerTab === 'tools' ? 'active' : ''}`} onClick={() => setCenterTab('tools')}><span className="tab-ico"><TabIcon name="vulcan" /></span>TOOLS</button>
          <button type="button" role="tab" id="tab-report" aria-controls="panel-report" data-tour="tab-report" aria-selected={centerTab === 'report'} className={`tab ${centerTab === 'report' ? 'active' : ''}`} onClick={() => setCenterTab('report')}><span className="tab-ico"><TabIcon name="apollo" /></span>REPORT</button>
          <button type="button" role="tab" id="tab-teamserver" aria-controls="panel-teamserver" data-tour="tab-teamserver" aria-selected={centerTab === 'teamserver'} className={`tab ${centerTab === 'teamserver' ? 'active' : ''}`} onClick={() => setCenterTab('teamserver')}><span className="tab-ico"><TabIcon name="janus" /></span>TEΔM</button>
          {SHOW_AUTOPILOT && (
            <button type="button" role="tab" id="tab-autopilot" aria-controls="panel-autopilot" aria-selected={centerTab === 'autopilot'} className={`tab ${centerTab === 'autopilot' ? 'active' : ''}`} onClick={() => setCenterTab('autopilot')}><span className="tab-ico"><TabIcon name="neptune" /></span>AUTOPILOT</button>
          )}
          <button type="button" data-tour="audit-toggle" className={`tab tab-icon ${auditOpen ? 'active' : ''}`} onClick={() => setAuditOpen(o => !o)}
            style={{ marginLeft: 'auto' }} title={auditOpen ? 'Hide audit log' : 'Show audit log'} aria-label="Toggle audit log" aria-pressed={auditOpen}>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M3 12a9 9 0 1 0 3-6.7L3 8" /><path d="M3 4v4h4" /><path d="M12 8v4l3 2" />
            </svg>
          </button>
          <button type="button" data-tour="sidepanel-toggle" className={`tab tab-icon ${panelOpen ? 'active' : ''}`} onClick={() => toggleSidePanel()}
            title={panelOpen ? 'Hide ĦΔΠΠΙΒΔŁ panel' : 'Show ĦΔΠΠΙΒΔŁ on any tab'} aria-label="Toggle ĦΔΠΠΙΒΔŁ panel" aria-pressed={panelOpen}>
            <span className="tab-ico"><TabIcon name="laurel" /></span>
          </button>
          <button type="button" role="tab" id="tab-settings" aria-controls="panel-settings" data-tour="tab-settings" aria-selected={centerTab === 'settings'} className={`tab tab-icon ${centerTab === 'settings' ? 'active' : ''}`} onClick={() => setCenterTab('settings')} title="Settings" aria-label="Settings">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </button>
        </div>

        <div className="center-row" style={{ display: 'flex', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div className="tab-deck" style={{ flex: 1, minWidth: 0 }}>
          {mountedTabs.has('hannibal') && (
          <div id="panel-hannibal" role="tabpanel" aria-labelledby="tab-hannibal" className={`tab-panel ${centerTab === 'hannibal' ? 'active' : ''}`}>
            <PanelBoundary label="ĦΔΠΠΙΒΔŁ">
              <ChatConsole engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {SHOW_AUTOPILOT && mountedTabs.has('autopilot') && (
            <div id="panel-autopilot" role="tabpanel" aria-labelledby="tab-autopilot" className={`tab-panel ${centerTab === 'autopilot' ? 'active' : ''}`}>
              <PanelBoundary label="Autopilot">
                <HannibalPanel engagement={activeEngagement} />
              </PanelBoundary>
            </div>
          )}
          {mountedTabs.has('command') && (
          <div id="panel-command" role="tabpanel" aria-labelledby="tab-command" className={`tab-panel ${centerTab === 'command' ? 'active' : ''}`}>
            <PanelBoundary label="Command">
              <CommandPane engagement={activeEngagement} onCommandRun={handleCommandRun} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('osint') && (
          <div id="panel-osint" role="tabpanel" aria-labelledby="tab-osint" className={`tab-panel ${centerTab === 'osint' ? 'active' : ''}`}>
            <PanelBoundary label="OSINT">
              <OSINTPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('active') && (
          <div id="panel-active" role="tabpanel" aria-labelledby="tab-active" className={`tab-panel ${centerTab === 'active' ? 'active' : ''}`}>
            <PanelBoundary label="Active">
              {/* ActiveFunnelPanel stays content-sized and relies on its parent for the
                  scroll container + padding (it was lifted out of the OSINT sub-tab, which
                  provided exactly this wrapper). */}
              <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', minHeight: 0 }}>
                <ActiveFunnelPanel engagement={activeEngagement} />
              </div>
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('surus') && (
          <div id="panel-surus" role="tabpanel" aria-labelledby="tab-surus" className={`tab-panel ${centerTab === 'surus' ? 'active' : ''}`}>
            <PanelBoundary label="Surus">
              <SurusPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('parser') && (
          <div id="panel-parser" role="tabpanel" aria-labelledby="tab-parser" className={`tab-panel ${centerTab === 'parser' ? 'active' : ''}`}>
            <PanelBoundary label="Parser">
              <ParserPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('tools') && (
          <div id="panel-tools" role="tabpanel" aria-labelledby="tab-tools" className={`tab-panel ${centerTab === 'tools' ? 'active' : ''}`}>
            <PanelBoundary label="Tools">
              <ToolsPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('report') && (
          <div id="panel-report" role="tabpanel" aria-labelledby="tab-report" className={`tab-panel scroll ${centerTab === 'report' ? 'active' : ''}`}>
            <PanelBoundary label="Report">
              <ReportPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('teamserver') && (
          <div id="panel-teamserver" role="tabpanel" aria-labelledby="tab-teamserver" className={`tab-panel scroll ${centerTab === 'teamserver' ? 'active' : ''}`}>
            <PanelBoundary label="Team Server">
              <TeamServerPanel engagement={activeEngagement} />
            </PanelBoundary>
          </div>
          )}
          {mountedTabs.has('settings') && (
          <div id="panel-settings" role="tabpanel" aria-labelledby="tab-settings" className={`tab-panel ${centerTab === 'settings' ? 'active' : ''}`}>
            <PanelBoundary label="Settings">
              <SettingsPanel currentThemeId={themeId} onThemeChange={setThemeId} mode={mode} onModeChange={selectMode} beigeUnlocked={beigeUnlocked} />
            </PanelBoundary>
          </div>
          )}
          {!activeEngagement && BLANK_TAB_MSG[centerTab] && (
            <div className="center-blank">
              <span className="center-blank-text">{BLANK_TAB_MSG[centerTab]}</span>
            </div>
          )}
          {/* Persistent brand watermark — faint elephant over every tab. Hidden while
              the AI Scribe report popout is open (body.scribe-open). */}
          <div className="center-watermark" aria-hidden="true" />
        </div>
        {/* Opt-in Hannibal co-pilot dock — the SAME conversation as the HANNIBAL tab
            (shared chatSession store). Hidden on the HANNIBAL tab itself, which is
            already the full chat. */}
        {panelOpen && centerTab !== 'hannibal' && centerTab !== 'settings' && activeEngagement && (
          <div style={{ flex: `0 0 ${dockWidth}px`, minWidth: 0, display: 'flex', position: 'relative' }}>
            <ResizeHandle side="right"
              onDelta={dx => setDockWidth(w => clamp(w - dx, DOCK_MIN, DOCK_MAX))}
              onReset={() => setDockWidth(DOCK_DEFAULT)} />
            <ChatSidePanel engagement={activeEngagement} onCollapse={() => setSidePanelOpen(false)} />
          </div>
        )}
        </div>
      </main>

      {/* Right: Audit Log (collapsible via the tab-bar clock, resizable) */}
      <aside className="panel" style={{ borderLeft: '1px solid var(--border)', borderRight: 'none', position: 'relative' }}>
        <ResizeHandle side="right"
          onDelta={dx => setRightWidth(w => clamp(w - dx, RIGHT_MIN, RIGHT_MAX))}
          onReset={() => setRightWidth(RIGHT_DEFAULT)} />
        <PanelBoundary label="Audit Log">
          <AuditLog engagement={activeEngagement} refreshSignal={auditRefresh} active={auditOpen} />
        </PanelBoundary>
      </aside>
    </div>
    <ToastHost />
    <VaultGate onSettled={onGateSettled} />
    <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} actions={paletteActions} />
    {ackOpen && (
      <div role="dialog" aria-modal="true" aria-label="Secret unlocked" onClick={() => setAckOpen(false)}
        style={{ position: 'fixed', inset: 0, zIndex: 'var(--z-modal)' as unknown as number, display: 'grid', placeItems: 'center', background: 'rgba(0,0,0,0.55)', backdropFilter: 'blur(2px)' }}>
        <div onClick={e => e.stopPropagation()} style={{
          background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: 'var(--radius)',
          boxShadow: 'var(--shadow-lg)', padding: '28px 30px', maxWidth: 420, width: 'calc(100% - 48px)', textAlign: 'center',
        }}>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, letterSpacing: '0.18em', color: 'var(--purple)', textTransform: 'uppercase', marginBottom: 10 }}>Secret unlocked</div>
          <div style={{ fontFamily: "'Cinzel', Georgia, serif", fontSize: 21, fontWeight: 600, color: 'var(--text-primary)', marginBottom: 12 }}>Hannibal ad portas</div>
          <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.7, margin: '0 0 18px', display: 'grid', gap: 5 }}>
            <div>You entered the old war-code.</div>
            <div><strong style={{ color: 'var(--text-primary)' }}>Beige mode</strong>, the parchment palette, is now yours.</div>
            <div>Find it under <strong style={{ color: 'var(--text-primary)' }}>Settings, Appearance</strong>.</div>
          </div>
          <div style={{
            borderTop: '1px solid var(--border)', paddingTop: 14, margin: '0 0 20px',
            fontSize: 12.5, fontStyle: 'italic', color: 'var(--text-muted)', lineHeight: 1.7,
          }}>
            Thank you for exploring Hannibal, and for looking closely enough to find this.
            Thank you to everyone who helped build it, especially waffleboy124, bentobox737,
            blindedcustodian, bread.panda and paulnbe, and to discoverscripts for his mentorship.
            It means a lot that you're here. Now go take the city.
          </div>
          <button className="btn-primary" autoFocus onClick={() => setAckOpen(false)}>Acknowledge</button>
        </div>
      </div>
    )}
    </>
  );
}
