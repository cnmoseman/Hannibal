import { useState, useEffect, useSyncExternalStore } from 'react';
import { THEMES, applyTheme, saveTheme, onAccent, type Theme, type Mode } from '../themes';
import { TIMEZONES, DATE_FORMATS, AUDIT_PAGE_SIZES, getHourFormat, getTimeZone, getDateFormat, getAuditPageSize, setHourFormat, setTimeZone, setDateFormat, setAuditPageSize, formatTs, useTimePrefVersion, type DateFormat } from '../time';
import { chimeEnabled, setChimeEnabled } from '../chime';
import { subscribeSidePanel, isSidePanelOpen, setSidePanelOpen } from '../sidepanel';
import { emitAppEvent } from '../appEvents';
import { FRIEZE_CHOICE_KEY, FRIEZE_OPTIONS } from './Phalanx';
import { INTRO_CHOICE_KEY, INTRO_OPTIONS } from './Splash';
import { fetchLLMSettings, updateLLMSettings, testLLMConnection, fetchExecutionSettings, updateExecutionSettings, fetchReconSettings, updateReconSettings, fetchOperatorSettings, updateOperatorSettings, fetchUserAgentStatus, refreshUserAgents, regenerateRecoveryCode, type LLMSettings, type LLMTestResult, type ReconSettings, type ReconAutonomy, type UserAgentStatus } from '../api';
import { Alert, Button, Chevron, Input, Select, Toggle } from './ui';
import { DoctorPanel } from './DoctorPanel';
import SubtabIcon, { type SubIconName } from './SubtabIcon';
import { toast } from '../toast';

interface Props {
  currentThemeId: string;
  onThemeChange: (id: string) => void;
  mode: Mode;
  onModeChange: (m: Mode) => void;
  beigeUnlocked: boolean;
}

const PROVIDERS: Array<{ value: string; label: string; defaultEnv: string; defaultModel: string; needsBaseUrl: boolean }> = [
  { value: 'claude_code',       label: 'Claude Code (Pro / Max subscription)',     defaultEnv: '',                  defaultModel: 'sonnet',            needsBaseUrl: false },
  { value: 'anthropic',         label: 'Anthropic (Claude)',                       defaultEnv: 'ANTHROPIC_API_KEY', defaultModel: 'claude-sonnet-4-6', needsBaseUrl: false },
  { value: 'openai',            label: 'OpenAI',                                   defaultEnv: 'OPENAI_API_KEY',    defaultModel: 'gpt-4o',            needsBaseUrl: false },
  { value: 'openai_compatible', label: 'OpenAI-compatible (Ollama / vLLM / etc.)', defaultEnv: 'OLLAMA_API_KEY',    defaultModel: 'granite4:7b-a1b-h', needsBaseUrl: true  },
  { value: 'bedrock',           label: 'AWS Bedrock',                              defaultEnv: '',                   defaultModel: 'anthropic.claude-3-5-sonnet-20241022-v2:0', needsBaseUrl: false },
  { value: 'grok',              label: 'Grok (xAI)',                               defaultEnv: 'XAI_API_KEY',        defaultModel: 'grok-4',                           needsBaseUrl: false },
  { value: 'gemini',            label: 'Google Gemini',                            defaultEnv: 'GEMINI_API_KEY',     defaultModel: 'gemini-2.0-flash',                 needsBaseUrl: false },
  { value: 'openrouter',        label: 'OpenRouter',                               defaultEnv: 'OPENROUTER_API_KEY', defaultModel: 'meta-llama/llama-3.3-70b-instruct:free', needsBaseUrl: false },
];

const TEMPERATURE_HELP =
  'Temperature controls how random the model’s replies are. 0 = focused and deterministic ' +
  '(the same prompt gives the same answer, best for precise, repeatable commands). Higher, ' +
  'up to 2, makes replies more varied and creative. ~0.1-0.3 suits offensive tooling.';

const MAX_TOKENS_HELP =
  'Max tokens is the longest reply the model may produce, measured in tokens (~4 characters each). ' +
  'Higher allows longer answers but costs more. Cloud providers clamp a value beyond their model’s ' +
  'limit automatically, but a local/self-hosted model (Ollama, vLLM) takes it literally, so a very ' +
  'large value on a slow model can generate for many minutes with no visible output (chat is not ' +
  'streamed). Keep it modest (≈2048-4096) for local endpoints.';

const HUE_ORDER = [
  // warm → cool, antiquity-themed palette
  'oxblood', 'scarlet', 'ember', 'bronze', 'saffron', 'laurel',
  'verdigris', 'aegean', 'lapis', 'amethyst', 'tyrian', 'steel',
];
const HUE_LABEL: Record<string, string> = {
  oxblood: 'Oxblood', scarlet: 'Scarlet', ember: 'Ember', bronze: 'Bronze',
  saffron: 'Saffron', laurel: 'Laurel', verdigris: 'Verdigris', aegean: 'Aegean',
  lapis: 'Lapis', amethyst: 'Amethyst', tyrian: 'Tyrian', steel: 'Steel',
};

// Sub-tab groups. Each id gates which section cards render below the bar;
// only one group is visible at a time. Icons are engraved-duotone SubtabIcons
// (SubtabIcon.tsx), matching the OSINT / Tools / Reports sub-tab bars.
const GROUPS: Array<{ id: string; label: string; icon: SubIconName }> = [
  { id: 'appearance', label: 'APPEARANCE',           icon: 'appearance' },
  { id: 'locale',     label: 'TIME & LOCALE',        icon: 'locale' },
  { id: 'ai',         label: 'AI PROVIDER',          icon: 'ai' },
  { id: 'security',   label: 'EXECUTION & SECURITY', icon: 'security' },
  { id: 'network',    label: 'OPSEC',                icon: 'opsec' },
  { id: 'system',     label: 'MEDICUS',              icon: 'medicus' },
  { id: 'help',       label: 'HELP',                 icon: 'help' },
];

type LLMDraft = LLMSettings & { api_key: string };

// The write payload for a draft — shared by Save and Test. Test persists the draft first
// so the probe reflects the in-progress values, not the last-saved config. api_key is only
// sent when the user typed one (blank leaves the current key untouched).
function buildLlmPayload(draft: LLMDraft): Partial<LLMSettings> & { api_key?: string } {
  const payload: Partial<LLMSettings> & { api_key?: string } = {
    provider: draft.provider,
    model: draft.model,
    api_key_env: draft.api_key_env,
    base_url: draft.base_url ?? '',
    verify_ssl: draft.verify_ssl,
    aws_region: draft.aws_region ?? '',
    aws_profile: draft.aws_profile ?? '',
    temperature: draft.temperature,
    max_tokens: draft.max_tokens,
    compact_context: draft.compact_context,
  };
  if (draft.api_key) payload.api_key = draft.api_key;
  return payload;
}

// Appearance-mode icons: sun (Light / Sol), moon (Dark / Luna), scroll (Beige).
function ModeIcon({ m }: { m: Mode }) {
  const p = { width: 15, height: 15, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
    strokeWidth: 2, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true };
  if (m === 'light') return (
    <svg {...p}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M2 12h2M20 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4" />
    </svg>
  );
  if (m === 'dark') return (
    <svg {...p}><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>
  );
  return ( // beige → a scroll of parchment
    <svg {...p}>
      <path d="M19 17V5a2 2 0 0 0-2-2H4" />
      <path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3" />
    </svg>
  );
}

// Vault recovery code: regenerate a fresh one-time code while unlocked. The escape hatch for when
// the code was never saved (an interrupted first-run create, or a reload on the reveal panel). Self-
// contained state so it doesn't touch the main panel. data-nogreek keeps the brand cipher off the code.
function VaultRecoveryCard() {
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function regenerate() {
    setBusy(true); setErr(null);
    try {
      const s = await regenerateRecoveryCode();
      if (s.recovery_code) { setCode(s.recovery_code); setSaved(false); }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Could not regenerate recovery code');
    } finally { setBusy(false); }
  }
  async function copy() {
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true); window.setTimeout(() => setCopied(false), 1500);
      toast.success('Recovery code copied');
    } catch { toast.error('Copy failed. Select the code and copy it manually.'); }
  }

  return (
    <section style={{ background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 8, padding: 20, marginBottom: 16 }}>
      <div style={{ fontFamily: 'var(--font-sans)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)', fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em' }}>
        Recovery code
      </div>
      <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
        A recovery code lets you back into the vault if you forget your passphrase. Regenerate one if
        you never saved it or misplaced it. This invalidates the previous code, and it is shown only once.
      </div>
      {err && <Alert tone="error">{err}</Alert>}
      {!code ? (
        <Button variant="secondary" size="sm" onClick={() => void regenerate()} disabled={busy}>
          {busy ? 'Working…' : 'Regenerate recovery code'}
        </Button>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Alert tone="warning" title="Save this now">
            Store it somewhere safe and treat it exactly like your passphrase. It will not be shown again.
          </Alert>
          <div data-nogreek style={{ position: 'relative', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', letterSpacing: '0.06em', wordBreak: 'break-all', userSelect: 'all', background: 'var(--bg-black)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 6, padding: '14px 46px 14px 16px' }}>
            {code}
            <button type="button" onClick={() => void copy()} aria-label={copied ? 'Recovery code copied' : 'Copy recovery code'} title="Copy recovery code"
              style={{ position: 'absolute', top: 8, right: 8, width: 30, height: 30, display: 'inline-flex', alignItems: 'center', justifyContent: 'center', background: 'var(--bg-elevated)', color: copied ? 'var(--bronze-bright)' : 'var(--text-secondary)', border: '1px solid var(--border)', borderRadius: 6, cursor: 'pointer', padding: 0 }}>
              {copied ? (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5" /></svg>
              ) : (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V5a2 2 0 0 1 2-2h10" /></svg>
              )}
            </button>
          </div>
          <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input type="checkbox" checked={saved} onChange={e => setSaved(e.target.checked)} style={{ marginTop: 3, flexShrink: 0 }} />
            <span>I have saved my recovery code.</span>
          </label>
          <Button variant="primary" size="sm" onClick={() => { setCode(null); setSaved(false); }} disabled={!saved}>
            Done
          </Button>
        </div>
      )}
    </section>
  );
}

export function SettingsPanel({ currentThemeId, onThemeChange, mode, onModeChange, beigeUnlocked }: Props) {
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [llm, setLlm] = useState<LLMSettings | null>(null);
  const [llmDraft, setLlmDraft] = useState<LLMDraft | null>(null);
  const [llmSaving, setLlmSaving] = useState(false);
  const [llmError, setLlmError] = useState<string | null>(null);
  const [llmSavedAt, setLlmSavedAt] = useState<number>(0);
  const [llmTesting, setLlmTesting] = useState(false);
  const [llmTest, setLlmTest] = useState<LLMTestResult | null>(null);
  const [enforceScope, setEnforceScope] = useState<boolean | null>(null);
  const [scopeSaving, setScopeSaving] = useState(false);
  const [scopeError, setScopeError] = useState<string | null>(null);
  const [recon, setRecon] = useState<ReconSettings | null>(null);
  const [reconSaving, setReconSaving] = useState(false);
  const [reconError, setReconError] = useState<string | null>(null);
  // Editable text for the top-N cap, kept separate from the persisted number so the field
  // can be cleared/retyped mid-edit without snapping back to 1. Re-synced whenever the
  // persisted value changes (load or a successful save).
  const [topNDraft, setTopNDraft] = useState<string>('');
  const [operatorDraft, setOperatorDraft] = useState<string | null>(null);
  const [operatorSaving, setOperatorSaving] = useState(false);
  const [operatorSavedAt, setOperatorSavedAt] = useState(0);
  const [operatorError, setOperatorError] = useState<string | null>(null);
  const [ua, setUa] = useState<UserAgentStatus | null>(null);
  const [uaRefreshing, setUaRefreshing] = useState(false);
  const [uaListOpen, setUaListOpen] = useState(false);
  const [activeGroup, setActiveGroup] = useState<string>('appearance');
  // Side-panel visibility — controlled so it stays in sync with the ✦ header toggle.
  const sidePanelOpen = useSyncExternalStore(subscribeSidePanel, isSidePanelOpen, isSidePanelOpen);
  const [chime, setChime] = useState(chimeEnabled());
  // Re-render when the user's time zone / format preference changes so displayed timestamps update live.
  useTimePrefVersion();

  useEffect(() => {
    fetchLLMSettings()
      .then(s => { setLlm(s); setLlmDraft({ ...s, api_key: '' }); })
      .catch(err => setLlmError(String(err)));
    fetchExecutionSettings()
      .then(s => setEnforceScope(s.enforce_scope))
      .catch(err => setScopeError(String(err)));
    fetchReconSettings()
      .then(setRecon)
      .catch(err => setReconError(String(err)));
    fetchOperatorSettings().then(s => setOperatorDraft(s.name)).catch(() => setOperatorDraft('operator'));
    fetchUserAgentStatus().then(setUa).catch(() => {});
  }, []);

  // Keep the top-N draft in sync with the persisted cap (initial load + successful/optimistic
  // save). During editing only the draft changes, so this never fights an in-progress edit.
  useEffect(() => {
    if (recon) setTopNDraft(String(recon.select_top_n));
  }, [recon?.select_top_n]);

  // Auto-dismiss the "✓ Saved" confirmation — it's a render-time comparison, so without a
  // timer to force a re-render it lingers on screen until the next unrelated interaction.
  useEffect(() => {
    if (!llmSavedAt) return;
    const t = window.setTimeout(() => setLlmSavedAt(0), 4000);
    return () => window.clearTimeout(t);
  }, [llmSavedAt]);

  async function saveOperator() {
    if (operatorDraft === null) return;
    setOperatorSaving(true);
    setOperatorError(null);
    try {
      const updated = await updateOperatorSettings(operatorDraft.trim());
      setOperatorDraft(updated.name);
      setOperatorSavedAt(Date.now());
    } catch (err) {
      // Surface it — most often the backend hasn't been restarted since this endpoint
      // was added, so the PATCH 404s. Don't fail silently.
      setOperatorError(`Couldn't save: ${err instanceof Error ? err.message : String(err)}. If you just updated, restart the ĦΔΠΠΙΒΔŁ backend.`);
    } finally { setOperatorSaving(false); }
  }

  async function pullUserAgents() {
    setUaRefreshing(true);
    try {
      const res = await refreshUserAgents();
      setUa(await fetchUserAgentStatus());
      toast.success(`Pulled ${res.count} current browser User-Agents`);
    } catch (err) {
      toast.error(`User-Agent refresh failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUaRefreshing(false);
    }
  }

  async function toggleScope(next: boolean) {
    setScopeSaving(true);
    setScopeError(null);
    const prev = enforceScope;
    setEnforceScope(next);                       // optimistic
    try {
      const updated = await updateExecutionSettings({ enforce_scope: next });
      setEnforceScope(updated.enforce_scope);
    } catch (err) {
      setEnforceScope(prev);                     // revert on failure
      setScopeError(String(err));
    } finally {
      setScopeSaving(false);
    }
  }

  async function saveRecon(patch: Partial<ReconSettings>) {
    if (recon === null) return;
    setReconSaving(true);
    setReconError(null);
    const prev = recon;
    setRecon({ ...recon, ...patch });             // optimistic
    try {
      setRecon(await updateReconSettings(patch));
    } catch (err) {
      setRecon(prev);                             // revert on failure
      setReconError(String(err));
    } finally {
      setReconSaving(false);
    }
  }

  function pick(t: Theme) {
    applyTheme(t);
    saveTheme(t.id);
    onThemeChange(t.id);
  }

  function updateDraft<K extends keyof LLMDraft>(key: K, val: LLMDraft[K]) {
    setLlmDraft(d => d ? { ...d, [key]: val } : d);
  }

  function switchProvider(value: string) {
    const p = PROVIDERS.find(x => x.value === value);
    if (!p) return;
    setLlmDraft(d => d ? {
      ...d,
      provider: value,
      api_key_env: d.api_key_env || p.defaultEnv,
      model: d.model || p.defaultModel,
      base_url: p.needsBaseUrl ? (d.base_url ?? 'http://localhost:11434/v1') : null,
    } : d);
  }

  async function saveLlm() {
    if (!llmDraft) return;
    setLlmSaving(true);
    setLlmError(null);
    try {
      const updated = await updateLLMSettings(buildLlmPayload(llmDraft));
      setLlm(updated);
      setLlmDraft({ ...updated, api_key: '' });
      setLlmSavedAt(Date.now());
    } catch (err) {
      setLlmError((err as Error).message);
    } finally {
      setLlmSaving(false);
    }
  }

  async function testLlm() {
    if (!llmDraft) return;
    setLlmTesting(true);
    setLlmTest(null);
    setLlmError(null);
    try {
      // Probe the DRAFT the user is editing, not the last-saved config: the /test endpoint
      // checks the saved config, so this SAVES the in-progress values first, then probes. The
      // save is durable and intentional (the button says "Save & test"), so surface the same
      // "✓ Saved" confirmation as an explicit Save — the persistence must never be invisible.
      const updated = await updateLLMSettings(buildLlmPayload(llmDraft));
      setLlm(updated);
      setLlmDraft({ ...updated, api_key: '' });
      setLlmSavedAt(Date.now());
      setLlmTest(await testLLMConnection());
    } catch (err) {
      // Transport/HTTP failure (backend unreachable). Model-side failures come back
      // as ok:false from the endpoint, not a throw.
      setLlmTest({ ok: false, provider: '', model: '', latency_ms: null, reply: null,
        error: (err as Error).message });
    } finally {
      setLlmTesting(false);
    }
  }

  const justSaved = llmSavedAt > 0 && Date.now() - llmSavedAt < 4000;
  // "Local" = an OpenAI-compatible endpoint on this host (Ollama). Everything else —
  // cloud APIs and claude_code (sends to Anthropic) — leaves the machine.
  const isLocalLLM = !!llmDraft && llmDraft.provider === 'openai_compatible'
    && /(localhost|127\.0\.0\.1|0\.0\.0\.0)/.test((llmDraft.base_url || '').toLowerCase());
  const currentProvider = llmDraft ? (PROVIDERS.find(p => p.value === llmDraft.provider) ?? PROVIDERS[0]) : PROVIDERS[0];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', overflow: 'hidden' }}>
      {/* Horizontal sub-tab bar — one group at a time. Same chrome (.tab-bar / .tab /
          .tab-ico) as the OSINT / Tools / Reports sub-tab bars. */}
      <div className="tab-bar" role="tablist" aria-label="Settings" style={{ flexShrink: 0, paddingTop: 'var(--space-3)', alignItems: 'center' }}>
        {GROUPS.map(g => {
          const on = g.id === activeGroup;
          return (
            <button
              type="button"
              key={g.id}
              role="tab"
              id={`settings-tab-${g.id}`}
              aria-selected={on}
              aria-controls={`settings-panel-${g.id}`}
              className={`tab ${on ? 'active' : ''}`}
              onClick={() => setActiveGroup(g.id)}
            >
              <span className="tab-ico"><SubtabIcon name={g.icon} /></span>{g.label}
            </button>
          );
        })}
      </div>

      {/* Content pane — renders only the active group's section card(s), full width.
          role=tabpanel + aria-labelledby links it back to the active tab (matches ReportPanel). */}
      <div role="tabpanel" id={`settings-panel-${activeGroup}`} aria-labelledby={`settings-tab-${activeGroup}`}
        style={{ flex: 1, padding: 24, overflowY: 'auto', minHeight: 0 }}>
        <div style={{ maxWidth: 720 }}>

          {activeGroup === 'appearance' && (<>
        {/* Appearance / mode section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-sans)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Appearance
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            Light, beige (parchment), or dark mode for the whole interface.
          </div>
          <div style={{ display: 'inline-flex', gap: 6, padding: 4, borderRadius: 10, background: 'var(--bg-elevated)', border: '1px solid var(--border)' }}>
            {(['light', 'beige', 'dark'] as Mode[]).map(m => {
              const active = mode === m;
              const label = { light: 'Light', beige: 'Beige', dark: 'Dark' }[m];
              // Beige is a locked reward until the Konami code unlocks it.
              if (m === 'beige' && !beigeUnlocked) {
                return (
                  <button key={m} disabled title="Locked. An old war-code opens this mode."
                    style={{
                      display: 'flex', alignItems: 'center', gap: 7, padding: '7px 16px', borderRadius: 7,
                      border: 'none', cursor: 'default', fontSize: 'var(--text-base)', fontWeight: 600,
                      background: 'transparent', color: 'var(--text-muted)', opacity: 0.7,
                    }}>
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <rect x="5" y="11" width="14" height="10" rx="2" />
                      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
                    </svg>
                    Beige
                  </button>
                );
              }
              return (
                <button key={m} onClick={() => onModeChange(m)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 7, padding: '7px 16px', borderRadius: 7,
                    border: 'none', cursor: 'pointer', fontSize: 'var(--text-base)', fontWeight: 600,
                    // AA-safe active state: accent tint + primary ink (white-on-solid-accent
                    // failed contrast on the lighter hues). Matches the sidebar-nav active row.
                    background: active ? 'color-mix(in srgb, var(--bronze) 18%, transparent)' : 'transparent',
                    color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                  }}>
                  <ModeIcon m={m} />
                  {label}
                </button>
              );
            })}
          </div>
        </section>

        {/* Theme color section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-sans)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Theme Color
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 20, lineHeight: 1.65 }}>
            Pick the accent color for all UI highlights, buttons, and selected states.
            Each hue offers a dark, normal, and light variant.
          </div>

          {/* Column headers — shade meaning shown once, not on every chip */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 6 }}>
            <div style={{ width: 60, flexShrink: 0 }} />
            <div style={{ display: 'flex', gap: 6, flex: 1 }}>
              {['Dark', 'Normal', 'Light'].map(l => (
                <div key={l} style={{
                  flex: 1, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)',
                  color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em',
                }}>{l}</div>
              ))}
            </div>
          </div>

          {/* Grid: one row per hue, three compact swatches (dark / normal / light) */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {HUE_ORDER.map(hue => {
              const row = THEMES.filter(t => t.hue === hue);
              const dark = row.find(t => t.shade === 'dark')!;
              const normal = row.find(t => t.shade === 'normal')!;
              const light = row.find(t => t.shade === 'light')!;
              const ordered = [dark, normal, light];
              return (
                <div key={hue} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <div style={{
                    width: 60, flexShrink: 0, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                    color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em',
                  }}>
                    {HUE_LABEL[hue]}
                  </div>
                  <div style={{ display: 'flex', gap: 6, flex: 1 }}>
                    {ordered.map(t => {
                      const isActive = currentThemeId === t.id;
                      const isHover = hoverId === t.id;
                      // Ring + check ink derived from THIS swatch's own accent luminance, so it
                      // stays visible on pale swatches (Light Saffron etc.) where white vanished.
                      const ink = onAccent(t.rgb);
                      return (
                        <button
                          key={t.id}
                          onClick={() => pick(t)}
                          onMouseEnter={() => setHoverId(t.id)}
                          onMouseLeave={() => setHoverId(null)}
                          title={t.label}
                          aria-label={t.label}
                          aria-pressed={isActive}
                          style={{
                            flex: 1, height: 24, padding: 0, borderRadius: 5, cursor: 'pointer',
                            background: t.primary,
                            border: `2px solid ${isActive ? ink : isHover ? `color-mix(in srgb, ${ink} 45%, transparent)` : 'transparent'}`,
                            boxShadow: isActive ? '0 0 0 1px rgba(0,0,0,0.35)' : 'none',
                            transition: 'border-color 0.15s var(--ease), transform 0.1s var(--ease-out)',
                            transform: isHover && !isActive ? 'translateY(-1px)' : 'none',
                            display: 'flex', alignItems: 'center', justifyContent: 'center',
                          }}
                        >
                          {isActive && (
                            <span style={{ fontSize: 'var(--text-sm)', lineHeight: 1, color: ink }}>✓</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          <div style={{
            marginTop: 22, paddingTop: 16, borderTop: '1px solid var(--border)',
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
            display: 'flex', alignItems: 'center', gap: 8,
          }}>
            <span style={{
              display: 'inline-block', width: 14, height: 14, borderRadius: 3,
              background: 'var(--bronze)',
            }} />
            Current accent
            <div style={{ marginLeft: 'auto' }}>
              <Select
                size="sm"
                defaultValue={(() => { try { return localStorage.getItem(INTRO_CHOICE_KEY) ?? 'cinematic'; } catch { return 'cinematic'; } })()}
                onChange={e => { try { localStorage.setItem(INTRO_CHOICE_KEY, e.target.value); } catch { /* ignore */ } }}
                style={{ width: 'auto' }}
                title="Pick which landing→tool intro plays (applies on the next replay/refresh)"
              >
                {INTRO_OPTIONS.map(o => <option key={o.id} value={o.id}>{o.label}</option>)}
              </Select>
            </div>
            <Button
              variant="secondary"
              size="sm"
              style={{ fontSize: 'var(--text-xs)' }}
              title="Play the selected intro again"
              onClick={() => emitAppEvent('replay-intro')}
            >Replay intro</Button>
          </div>

          {/* Header frieze — lock a specific Roman ornament, or auto-rotate each load */}
          <div style={{
            marginTop: 14, display: 'flex', alignItems: 'center', gap: 10,
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>Header frieze</span>
            <div style={{ marginLeft: 'auto' }}>
              <Select
                size="sm"
                defaultValue={(() => { try { return localStorage.getItem(FRIEZE_CHOICE_KEY) ?? 'auto'; } catch { return 'auto'; } })()}
                onChange={e => { try { localStorage.setItem(FRIEZE_CHOICE_KEY, e.target.value); } catch { /* ignore */ } }}
                style={{ width: 'auto' }}
                title="Pick a fixed ornament or let it rotate each visit (applies on the next refresh)"
              >
                <option value="auto">Auto (rotate)</option>
                {FRIEZE_OPTIONS.map(o => <option key={o.id} value={o.id}>{o.label}</option>)}
              </Select>
            </div>
          </div>

          {/* Completion sound — a soft ping when a command, scan, chat reply, or Surus run finishes */}
          <div style={{
            marginTop: 14, display: 'flex', alignItems: 'center', gap: 10,
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>Completion sound</span>
            <Toggle
              checked={chime}
              onChange={c => { setChime(c); setChimeEnabled(c); }}
              label="Ping when actions finish"
              style={{ marginLeft: 'auto' }}
            />
          </div>

          {/* Hannibal side panel — an opt-in dock on the right of any tab, sharing ONE
              conversation with the HANNIBAL tab. Also toggled by the laurel button in
              the header. */}
          <div style={{
            marginTop: 14, display: 'flex', alignItems: 'center', gap: 10,
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>ĦΔΠΠΙΒΔŁ side panel</span>
            <Toggle
              checked={sidePanelOpen}
              onChange={setSidePanelOpen}
              label="Dock ĦΔΠΠΙΒΔŁ on other tabs"
              style={{ marginLeft: 'auto' }}
            />
          </div>

        </section>
          </>)}

          {activeGroup === 'help' && (<>
        {/* Guided tour section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Guided Tour
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            A quick walkthrough of the workspace tabs on the demo engagements. It opens automatically
            the first time you launch ĦΔΠΠΙΒΔŁ. Replay it any time from here.
          </div>
          <Button
            variant="secondary"
            title="Walk through the app on the demo engagements"
            onClick={() => emitAppEvent('start-tour')}
          >Start guided tour</Button>
        </section>
          </>)}

          {activeGroup === 'locale' && (<>
        {/* Time & Date section — its own section (was nested under Theme Color). 12/24-hour clock
            + timezone, applied to the audit log, dates across the app, and reports. Live (no reload). */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Time &amp; Date
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            Clock format, date format, and timezone for the audit log, timestamps across the app, and generated reports.
          </div>
          <div style={{
            display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap',
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>Time format</span>
            <div style={{ marginLeft: 'auto' }}>
              <Select
                size="sm"
                defaultValue={getHourFormat()}
                onChange={e => setHourFormat(e.target.value === '24' ? '24' : '12')}
                style={{ width: 'auto' }}
                title="12-hour (am/pm) or 24-hour clock"
              >
                <option value="12">12-hour (am/pm)</option>
                <option value="24">24-hour</option>
              </Select>
            </div>
            <Select
              size="sm"
              defaultValue={getTimeZone()}
              onChange={e => setTimeZone(e.target.value)}
              style={{ width: 'auto' }}
              title="Timezone for all timestamps (audit log + reports)"
            >
              {TIMEZONES.map(z => <option key={z.id} value={z.id}>{z.label}</option>)}
            </Select>
          </div>
          <div style={{
            display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginTop: 12,
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>Date format</span>
            <div style={{ marginLeft: 'auto' }}>
              <Select
                size="sm"
                defaultValue={getDateFormat()}
                onChange={e => setDateFormat(e.target.value as DateFormat)}
                style={{ width: 'auto' }}
                title="How dates are shown in the audit log, timestamps across the app, and copied rows"
              >
                {DATE_FORMATS.map(f => <option key={f.id} value={f.id}>{f.label}</option>)}
              </Select>
            </div>
          </div>
        </section>

        {/* Audit Log display — how many rows the audit log loads per page and per "Load more".
            A smaller page keeps a large log snappy; search always covers the whole log server-side. */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Audit Log
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            How many entries the audit log shows per page. “Load more” adds another page of the same
            size. Searching always covers the entire log, not just the loaded page.
          </div>
          <div style={{
            display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap',
            fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)',
          }}>
            <span style={{ textTransform: 'uppercase', letterSpacing: '0.05em' }}>Entries per page</span>
            <div style={{ marginLeft: 'auto' }}>
              <Select
                size="sm"
                defaultValue={String(getAuditPageSize())}
                onChange={e => setAuditPageSize(parseInt(e.target.value, 10))}
                style={{ width: 'auto' }}
                title="Rows loaded per page in the audit log (and per Load more)"
              >
                {AUDIT_PAGE_SIZES.map(n => <option key={n} value={n}>{n}</option>)}
              </Select>
            </div>
          </div>
        </section>
          </>)}

          {activeGroup === 'ai' && (<>
        {/* LLM Provider section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            LLM Provider
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 20, lineHeight: 1.65 }}>
            The model ĦΔΠΠΙΒΔŁ uses for chat. Non-secret fields are written to
            <span style={{ fontFamily: 'var(--font-mono)' }}> config.yaml</span>. The API key
            (if set here) is loaded into the running process only. For permanence, also export
            it in your shell.
          </div>

          {llmDraft === null ? (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              {llmError ?? 'Loading…'}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <Select
                label="Provider"
                surface="black"
                value={llmDraft.provider}
                onChange={e => switchProvider(e.target.value)}
                style={{ padding: '6px 8px' }}
              >
                {PROVIDERS.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
              </Select>

              {!isLocalLLM && (
                <Alert tone="warning">
                  ⚠ Remote model. Prompts are sent off this machine. Do not submit sensitive or
                  client engagement data. Use a local model (Ollama) for anything confidential.
                </Alert>
              )}

              <div>
                <Input
                  label="Model"
                  surface="black"
                  type="text"
                  value={llmDraft.model}
                  onChange={e => updateDraft('model', e.target.value)}
                  placeholder={currentProvider.defaultModel}
                  style={{ padding: '6px 8px' }}
                />
                {llmDraft.provider === 'anthropic' && (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 4, fontFamily: 'var(--font-mono)' }}>
                    e.g. claude-opus-4-7 · claude-sonnet-4-6 · claude-haiku-4-5 · claude-fable-5
                  </div>
                )}
                {llmDraft.provider === 'claude_code' && (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 4, fontFamily: 'var(--font-mono)' }}>
                    sonnet · opus · haiku: runs via your local Claude Code login (no API credits)
                  </div>
                )}
              </div>

              {currentProvider.needsBaseUrl && (
                <div>
                  <Input
                    label="Base URL"
                    surface="black"
                    type="text"
                    value={llmDraft.base_url ?? ''}
                    onChange={e => updateDraft('base_url', e.target.value)}
                    placeholder="http://localhost:11434/v1"
                    style={{ padding: '6px 8px' }}
                  />
                  <Toggle
                    checked={!llmDraft.verify_ssl}
                    onChange={v => updateDraft('verify_ssl', !v)}
                    style={{ marginTop: 8 }}
                    label={<>Skip TLS certificate verification (self-signed endpoint · = <code>curl -k</code>)</>}
                  />
                  {!llmDraft.verify_ssl && (
                    <div style={{ fontSize: 'var(--text-xs)', color: 'var(--yellow)', marginTop: 4, fontFamily: 'var(--font-mono)', lineHeight: 1.5 }}>
                      ⚠ Your provider API key is sent over this channel. Disabling verification exposes it to MITM credential theft. Only for a trusted local/self-signed server.
                    </div>
                  )}
                </div>
              )}

              {llmDraft.provider === 'claude_code' ? (
                <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.6, background: 'var(--bg-elevated)', borderRadius: 6, padding: '10px 12px' }}>
                  Uses your local <strong>Claude Code</strong> login, no API key needed. Requires the{' '}
                  <code style={{ fontFamily: 'var(--font-mono)' }}>claude</code> CLI installed and signed in to your
                  Pro/Max subscription, with <code style={{ fontFamily: 'var(--font-mono)' }}>ANTHROPIC_API_KEY</code> unset.
                  Usage counts against your Claude Code rate limits (shared with interactive use).
                </div>
              ) : llmDraft.provider === 'bedrock' ? (<>
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.6, background: 'var(--bg-elevated)', borderRadius: 6, padding: '10px 12px' }}>
                Uses <strong>AWS Bedrock</strong> with the standard AWS credential chain, no API key here.
                Provide credentials via environment (<code style={{ fontFamily: 'var(--font-mono)' }}>AWS_ACCESS_KEY_ID</code> /
                <code style={{ fontFamily: 'var(--font-mono)' }}> AWS_SECRET_ACCESS_KEY</code>), a shared profile, or an
                instance role. Model is a Bedrock model id or inference-profile id/ARN.
              </div>
              <Input
                label="AWS region"
                surface="black"
                type="text"
                value={llmDraft.aws_region ?? ''}
                onChange={e => updateDraft('aws_region', e.target.value)}
                placeholder="us-east-1 (falls back to AWS_REGION)"
                style={{ padding: '6px 8px' }}
              />
              <Input
                label={<>AWS profile <span style={{ textTransform: 'none', letterSpacing: 0, fontSize: 'var(--text-xs)' }}>(optional)</span></>}
                surface="black"
                type="text"
                value={llmDraft.aws_profile ?? ''}
                onChange={e => updateDraft('aws_profile', e.target.value)}
                placeholder="leave blank to use the default credential chain"
                style={{ padding: '6px 8px' }}
              />
              </>) : (<>
              <Input
                label="API key env var"
                surface="black"
                type="text"
                value={llmDraft.api_key_env}
                onChange={e => updateDraft('api_key_env', e.target.value)}
                placeholder={currentProvider.defaultEnv}
                style={{ padding: '6px 8px' }}
              />

              <Input
                label={<>
                  API key &nbsp;
                  <span style={{
                    color: llm?.api_key_set ? 'var(--green)' : 'var(--text-muted)',
                    textTransform: 'none', letterSpacing: 0, fontSize: 'var(--text-xs)',
                  }}>
                    {llm?.api_key_set ? '✓ currently set' : 'not set in environment'}
                  </span>
                </>}
                surface="black"
                type="password"
                value={llmDraft.api_key}
                onChange={e => updateDraft('api_key', e.target.value)}
                placeholder={llm?.api_key_set ? 'leave blank to keep current' : 'sk-ant-…'}
                style={{ padding: '6px 8px' }}
                autoComplete="off"
              />
              </>)}

              <div style={{ display: 'flex', gap: 10 }}>
                <div style={{ flex: 1 }} title={TEMPERATURE_HELP}>
                  <Input
                    label="Temperature"
                    surface="black"
                    type="number"
                    step="0.05"
                    min="0"
                    max="2"
                    title={TEMPERATURE_HELP}
                    value={llmDraft.temperature}
                    onChange={e => updateDraft('temperature', parseFloat(e.target.value) || 0)}
                    style={{ padding: '6px 8px' }}
                  />
                </div>
                <div style={{ flex: 1 }} title={MAX_TOKENS_HELP}>
                  <Input
                    label="Max tokens"
                    surface="black"
                    type="number"
                    step="1"
                    min="256"
                    max="1000000"
                    title={MAX_TOKENS_HELP}
                    value={llmDraft.max_tokens}
                    onChange={e => updateDraft('max_tokens', parseInt(e.target.value) || 4096)}
                    style={{ padding: '6px 8px' }}
                  />
                </div>
              </div>
              <p style={{ margin: '6px 2px 0', fontSize: 'var(--text-sm)', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                <strong>Temperature</strong> controls randomness: 0 is focused and repeatable
                (best for precise commands), up to 2 is more varied. <strong>Max tokens</strong> caps
                the reply length (~4 chars/token). Cloud providers clamp an oversized value to their
                model's limit automatically.
              </p>
              <p style={{ margin: '4px 2px 0', fontSize: 'var(--text-sm)', color: 'var(--yellow)', lineHeight: 1.5 }}>
                ⚠ On a <strong>local/self-hosted model</strong> (Ollama, vLLM) max tokens is taken
                literally. A very large value on a slow model can generate for many minutes with no
                visible output (chat isn't streamed). Keep it modest (≈2048-4096) for local endpoints.
              </p>

              <Toggle
                checked={llmDraft.compact_context}
                onChange={v => updateDraft('compact_context', v)}
                style={{ marginTop: 12 }}
                label={<>Smaller / local model: <strong>compact prompts</strong></>}
              />
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', margin: '4px 2px 0', fontFamily: 'var(--font-mono)', lineHeight: 1.5 }}>
                Trims the prompt so a 7-14B model isn't overwhelmed: drops the MITRE ATT&CK taxonomy
                (~950 tokens) on command turns and caps chat history. Turn on for Ollama/local models;
                leave off for frontier models (Claude, GPT).
              </div>

              {llmError && <Alert tone="error">{llmError}</Alert>}

              <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginTop: 4 }}>
                <Button
                  variant="primary"
                  onClick={saveLlm}
                  disabled={llmSaving}
                  style={{ minWidth: 110 }}
                >{llmSaving ? 'Saving…' : 'Save'}</Button>
                <Button
                  variant="secondary"
                  onClick={testLlm}
                  disabled={llmTesting}
                  title="Saves the current settings, then sends a one-word prompt to confirm the model responds"
                  style={{ minWidth: 130 }}
                >{llmTesting ? 'Saving & testing…' : 'Save & test'}</Button>
                {justSaved && (
                  <span style={{ fontSize: 'var(--text-sm)', color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>
                    ✓ Saved
                  </span>
                )}
              </div>

              {llmTest && (
                <Alert tone={llmTest.ok ? 'success' : 'error'} style={{ marginTop: 10, wordBreak: 'break-word' }}>
                  {llmTest.ok ? (
                    <>✓ Connected. {llmTest.model} responded in {llmTest.latency_ms}ms.
                      {llmTest.reply ? <span style={{ color: 'var(--text-secondary)' }}> Reply: “{llmTest.reply}”</span> : null}
                    </>
                  ) : (
                    <>✗ No response: {llmTest.error || 'unknown error'}</>
                  )}
                </Alert>
              )}
            </div>
          )}
        </section>
          </>)}

          {activeGroup === 'security' && (<>
        {/* Command execution / scope enforcement section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Command Execution
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            Scope enforcement validates every operator-typed command against the engagement's
            authorized targets before it runs. The autonomous engine is always scope-gated and is
            not affected by this switch.
          </div>

          {enforceScope === null ? (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              {scopeError ?? 'Loading…'}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <Toggle
                checked={enforceScope}
                disabled={scopeSaving}
                onChange={v => toggleScope(v)}
                label={<span style={{ fontSize: 'var(--text-base)', color: 'var(--text-primary)' }}>Enforce scope on operator commands</span>}
              />

              {!enforceScope && (
                <Alert tone="warning">
                  ⚠ Scope enforcement is OFF. The command tab will run against ANY target,
                  including hosts outside the authorized engagement scope. Only you are
                  responsible for staying within authorization. Every command is still audited.
                </Alert>
              )}
              {scopeError && <Alert tone="error">{scopeError}</Alert>}
            </div>
          )}
        </section>

        {/* Recon Engine autonomy dial — the default graded-autonomy level for a recon run
            and the SELECT auto-promotion cap. The active funnel's hard gates + StealthGovernor
            are always enforced and independent of this setting. */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Recon Autonomy
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            How much of a recon run proceeds without a prompt. Passive OSINT always runs on its
            own (it never contacts the target); this dial governs the active funnel, which sends
            packets to the target and is always scope-gated regardless of the level.
          </div>

          {recon === null ? (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              {reconError ?? 'Loading…'}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <Select
                label="Default autonomy level"
                value={recon.autonomy}
                disabled={reconSaving}
                onChange={e => saveRecon({ autonomy: e.target.value as ReconAutonomy })}
                style={{ maxWidth: 360 }}
              >
                <option value="approve-each">Approve each — pause before every active probe</option>
                <option value="approve-per-phase">Approve per phase — pause at each funnel stage</option>
                <option value="auto-within-scope">Auto within scope — run the funnel within the stealth budget</option>
              </Select>

              <Input
                type="number"
                min={1}
                label="SELECT auto-promotion cap (top-N hosts by score)"
                value={topNDraft}
                disabled={reconSaving || recon.autonomy !== 'auto-within-scope'}
                onChange={e => setTopNDraft(e.target.value)}   // raw — may be empty mid-edit
                onBlur={() => {
                  // Clamp to a valid integer (empty / 0 / non-numeric revert to the current
                  // value), normalize the visible field, and PATCH only on a real change.
                  const n = Math.max(1, Math.floor(Number(topNDraft) || recon.select_top_n));
                  setTopNDraft(String(n));
                  if (n !== recon.select_top_n) saveRecon({ select_top_n: n });
                }}
                surface="black"
                style={{ padding: '6px 8px', width: 120 }}
                hint={recon.autonomy === 'auto-within-scope'
                  ? 'The highest-scored live hosts are promoted into active scanning automatically; the rest wait for you.'
                  : 'Only applies under “Auto within scope”.'}
              />

              {recon.autonomy === 'auto-within-scope' && (
                <Alert tone="warning">
                  ⚠ The active funnel will run without a per-stage prompt, within the StealthGovernor
                  footprint budget. Scope expansion still always pauses, and the typed oath is still
                  required before a run begins.
                </Alert>
              )}
              {reconError && <Alert tone="error">{reconError}</Alert>}
            </div>
          )}
        </section>

        <VaultRecoveryCard />

        {/* Operator identity — stamped as the Operator on hand-run commands in the audit
            log's copy-to-spreadsheet rows. Set at install; blank falls back to "operator". */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Operator
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            Your name or handle, stamped as the Operator on commands you run by hand in the audit
            log, including its copy-to-spreadsheet rows. Set once at install; leave blank to fall
            back to “operator”.
          </div>
          {operatorDraft === null ? (
            <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>Loading…</div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <Input type="text" value={operatorDraft} onChange={e => setOperatorDraft(e.target.value)}
                surface="black" placeholder="operator" style={{ padding: '6px 8px', width: 280, maxWidth: '100%' }} />
              <Button variant="primary" onClick={saveOperator} disabled={operatorSaving} style={{ minWidth: 90 }}>
                {operatorSaving ? 'Saving…' : 'Save'}
              </Button>
              {operatorSavedAt > 0 && Date.now() - operatorSavedAt < 4000 && (
                <span style={{ fontSize: 'var(--text-sm)', color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>✓ Saved</span>
              )}
            </div>
          )}
          {operatorError && <Alert tone="error" style={{ marginTop: 10 }}>{operatorError}</Alert>}
        </section>
          </>)}

          {activeGroup === 'network' && (<>
        {/* Browser User-Agent rotation section */}
        <section style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 20, marginBottom: 16,
        }}>
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--text-primary)',
            fontWeight: 600, marginBottom: 8, letterSpacing: '0.02em',
          }}>
            Browser User-Agents
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65 }}>
            OSINT and scan traffic rotates through a pool of realistic browser User-Agents to blend
            in. Pull the latest to keep them matching current browser versions. Stale or malformed
            UAs are themselves a bot tell. Fetched from an upstream that tracks live browser releases;
            takes effect immediately (no restart).
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
              <Button variant="secondary" onClick={pullUserAgents} disabled={uaRefreshing}>
                {uaRefreshing ? '↻ Pulling…' : '↻ Pull current browser UAs'}
              </Button>
              {ua && (
                <span style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                  {ua.count} in rotation
                  {ua.using_refreshed_file && ua.updated
                    ? ` · updated ${formatTs(ua.updated)}`
                    : ' · built-in baseline'}
                </span>
              )}
            </div>
            {ua && (ua.agents ?? ua.sample).length > 0 && (
              <div data-nogreek>
                <button
                  type="button"
                  onClick={() => setUaListOpen(o => !o)}
                  aria-expanded={uaListOpen}
                  title="Every User-Agent currently in rotation — open to browse the full list"
                  style={{
                    width: '100%', display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', textAlign: 'left',
                    color: 'var(--text-secondary)', background: 'var(--bg-black)',
                    border: '1px solid var(--border)',
                    borderRadius: uaListOpen ? '6px 6px 0 0' : 6,
                    padding: '8px 10px', cursor: 'pointer',
                  }}
                >
                  <Chevron open={uaListOpen} color="var(--text-muted)" />
                  {uaListOpen ? 'Hide' : 'Browse'} the {(ua.agents ?? ua.sample).length} User-Agents in rotation
                </button>
                {uaListOpen && (
                  <div style={{
                    maxHeight: 260, overflowY: 'auto',
                    border: '1px solid var(--border)', borderTop: 'none',
                    borderRadius: '0 0 6px 6px', background: 'var(--bg-black)',
                  }}>
                    {(ua.agents ?? ua.sample).map((s, i) => (
                      <div
                        key={i}
                        title={s}
                        style={{
                          fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', lineHeight: 1.5,
                          color: 'var(--text-secondary)', padding: '6px 10px',
                          borderTop: i === 0 ? 'none' : '1px solid var(--border)',
                          wordBreak: 'break-all', whiteSpace: 'normal',
                        }}
                      >
                        {s}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
          </>)}

          {activeGroup === 'system' && <DoctorPanel />}
        </div>
      </div>
    </div>
  );
}
