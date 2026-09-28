import { useState, useEffect, useCallback, useRef, useMemo, type CSSProperties } from 'react';
import { Meander } from './Phalanx';
import { Button, Alert, Modal, Input } from './ui';
import {
  getVaultStatus, unlockVault, recoverVault, changePassphrase, resetVault, type VaultStatus,
} from '../api';
import { toast } from '../toast';

/**
 * Vault entry gate. Credentials (LLM key + OSINT keys) are encrypted at rest under
 * an operator passphrase held in memory only. Presented as Hannibal's full-screen
 * unlock surface: on launch, if the vault is locked we prompt to CREATE a passphrase
 * (first run) or UNLOCK it. The passphrase is MANDATORY — there is no "continue without
 * a vault" escape hatch and Escape can't dismiss it — so the app is unreachable until
 * the vault is unlocked. It is reopenable via the `vault:open` window event (Settings).
 *
 * The gate comes FIRST on launch. `onSettled` fires exactly once, when the initial gate
 * resolves — the operator unlocks, the vault is already unlocked, or the backend is
 * unreachable (fail-open so a status-probe hiccup can't hard-lock the app) — which is the
 * cue for the caller to play the intro splash. Later reopens (from Settings) never re-fire it.
 *
 * Recovery: a first-run CREATE mints a one-time recovery code, shown once behind a
 * must-acknowledge panel. If the passphrase is forgotten, "Forgot passphrase?" trades that
 * code for access and forces setting a new passphrase (which mints a fresh code). As a last
 * resort, "Reset vault" destroys the vault and everything it protects — a type-to-confirm
 * danger action that drops the operator back to first-run CREATE. Every path stays behind the
 * gate: the operator is never leaked into the app un-gated.
 */
const inputStyle: CSSProperties = {
  width: '100%', padding: '12px 14px', fontSize: 'var(--text-lg)', fontFamily: 'var(--font-mono)',
  background: 'var(--bg-black)', color: 'var(--text-primary)',
  border: '1px solid var(--border)', borderRadius: 6, boxSizing: 'border-box', marginTop: 8,
};

const labelStyle: CSSProperties = {
  fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
  textTransform: 'uppercase', letterSpacing: '0.05em',
};

// A subdued, underline-on-hover text link used for the "Forgot passphrase?" / "Reset vault"
// affordances — deliberately quiet so they never compete with the primary Unlock action.
const ghostLinkStyle: CSSProperties = {
  appearance: 'none', background: 'none', border: 'none', padding: 0, margin: 0,
  font: 'inherit', fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
  cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: '2px',
};

const MIN_LEN = 8;

// The one-time recovery code panel, shown after a first-run CREATE and after a post-recovery
// passphrase reset. Emphatic copy + a Copy button + a mandatory "I have saved it" checkbox that
// gates Continue — Continue is the ONLY thing that releases the gate, so the code cannot scroll
// off unread.
type CodeContext = 'create' | 'rotated';

const MIN_LEN_HINT = `At least ${MIN_LEN} characters`;

export function VaultGate({ onSettled, onUnlocked }: { onSettled?: () => void; onUnlocked?: () => void }) {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [open, setOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Which surface the gate is showing. 'auth' = create/unlock passphrase; 'recovery' = enter a
  // recovery code; 'set-new' = forced new-passphrase after a recovery; 'show-code' = the
  // must-acknowledge one-time recovery-code reveal.
  const [view, setView] = useState<'auth' | 'recovery' | 'set-new' | 'show-code'>('auth');
  const [code, setCode] = useState('');                    // recovery-code entry field
  const [displayCode, setDisplayCode] = useState('');      // one-time code being revealed
  const [codeContext, setCodeContext] = useState<CodeContext>('create');
  const [savedChecked, setSavedChecked] = useState(false); // gates Continue on the reveal panel
  // The unlocked status to commit only once the operator clears the reveal panel — held back so
  // an unlocked status never flips the gate off before the code is acknowledged.
  const [pendingStatus, setPendingStatus] = useState<VaultStatus | null>(null);
  const [resetOpen, setResetOpen] = useState(false);       // type-to-confirm reset modal
  const [resetConfirm, setResetConfirm] = useState('');
  const [copied, setCopied] = useState(false);             // brief "copied" state on the code box

  // Latin epigraph shown on the brand panel; picked once per mount.
  const epigraph = useMemo(() => {
    const q = ['Hannibal ad portas.', 'Praemonitus, praemunitus.', 'Scientia potentia est.',
      'Si vis pacem, para bellum.', 'Audentes fortuna iuvat.', 'Amat victoria curam.'];
    return q[Math.floor(Math.random() * q.length)];
  }, []);

  // Fire `onSettled` once, when the INITIAL gate resolves — the cue to play the
  // intro splash. Kept behind a ref so a fresh `onSettled` prop each render never
  // destabilises `refresh` (which the mount effect depends on).
  const onSettledRef = useRef(onSettled);
  useEffect(() => { onSettledRef.current = onSettled; }, [onSettled]);
  const settledRef = useRef(false);
  const settle = useCallback(() => {
    if (settledRef.current) return;
    settledRef.current = true;
    onSettledRef.current?.();
  }, []);

  // Reset all transient view state back to the plain auth surface.
  const resetViewState = useCallback(() => {
    setView('auth');
    setPassphrase(''); setConfirm(''); setCode('');
    setDisplayCode(''); setSavedChecked(false); setPendingStatus(null);
    setResetOpen(false); setResetConfirm('');
  }, []);

  const refresh = useCallback(async () => {
    try {
      const s = await getVaultStatus();
      setStatus(s);
      setOpen(!s.unlocked);   // prompt whenever the vault is locked
      if (s.unlocked) settle();   // already unlocked → no gate → release the intro
    } catch {
      // Backend unreachable / older build without the vault route — stay silent,
      // never block the app on a status probe, and don't hold the intro back.
      settle();
    }
  }, [settle]);

  useEffect(() => { void refresh(); }, [refresh]);

  // Let other surfaces (Settings) reopen the gate on demand.
  useEffect(() => {
    const onOpen = () => { setError(null); resetViewState(); void refresh(); setOpen(true); };
    window.addEventListener('vault:open', onOpen);
    return () => window.removeEventListener('vault:open', onOpen);
  }, [refresh, resetViewState]);

  const gateRef = useRef<HTMLDivElement>(null);

  // While the gate is up it is a modal surface. aria-modal alone is a false promise without a
  // focus trap — Tab would still reach the app mounted behind it — so we contain focus inside the
  // gate. The passphrase is mandatory: there is no "continue without unlocking", and Escape is
  // swallowed (never dismisses) so the operator cannot bypass the vault.
  const visible = !(!status || status.unlocked || !open);
  useEffect(() => {
    if (!visible) return;
    function onKey(e: KeyboardEvent) {
      // Consume Escape so it can't leak to a layer behind the gate (e.g. the
      // first-run tour); mandatory gate — swallow it, but never dismiss. The reset
      // Modal renders its own layer above and handles its own keys.
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); return; }
      if (e.key !== 'Tab') return;
      const root = gateRef.current;
      if (!root) return;
      const f = root.querySelectorAll<HTMLElement>(
        'input, button, [href], select, textarea, [tabindex]:not([tabindex="-1"])');
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, [visible, busy]);

  if (!visible || !status) return null;

  const creating = !status.initialized;
  const tooShort = passphrase.length > 0 && passphrase.length < MIN_LEN;
  // In auth-create and set-new we require a matching confirmation; in unlock we don't.
  const needsConfirm = (view === 'auth' && creating) || view === 'set-new';
  const mismatch = needsConfirm && confirm.length > 0 && passphrase !== confirm;
  const canSubmitPass = passphrase.length >= MIN_LEN && !busy && (!needsConfirm || passphrase === confirm);
  const heading = view === 'set-new'
    ? 'Set a new passphrase'
    : creating ? 'Create your operator passphrase' : 'Enter your passphrase';

  // ── first-run CREATE / plain UNLOCK ─────────────────────────────────────────
  async function submit() {
    if (!canSubmitPass) return;
    setBusy(true); setError(null);
    try {
      const s = await unlockVault(passphrase);
      if (creating && s.recovery_code) {
        // First run: reveal the one-time code before releasing the gate.
        setPendingStatus({ ...s, unlocked: true });
        setDisplayCode(s.recovery_code);
        setCodeContext('create');
        setSavedChecked(false);
        setPassphrase(''); setConfirm('');
        setView('show-code');
      } else if (s.unlocked) {
        setStatus(s);
        setOpen(false);
        setPassphrase(''); setConfirm('');
        toast.success(creating ? 'Vault created and unlocked' : 'Vault unlocked');
        onUnlocked?.();
        settle();   // unlocked → release the intro
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unlock failed');
    } finally {
      setBusy(false);
    }
  }

  // ── recovery code → forced new passphrase ───────────────────────────────────
  async function submitRecovery() {
    const c = code.trim();
    if (!c || busy) return;
    setBusy(true); setError(null);
    try {
      const s = await recoverVault(c);
      // Recovered in — the operator MUST now set a new passphrase before release.
      setPendingStatus({ ...s, unlocked: true });
      setCode('');
      setPassphrase(''); setConfirm('');
      setView('set-new');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Recovery failed');
    } finally {
      setBusy(false);
    }
  }

  async function submitNewPassphrase() {
    if (!canSubmitPass) return;
    setBusy(true); setError(null);
    try {
      const s = await changePassphrase(passphrase);
      setPassphrase(''); setConfirm('');
      if (s.recovery_code) {
        setPendingStatus({ ...s, unlocked: true });
        setDisplayCode(s.recovery_code);
        setCodeContext('rotated');
        setSavedChecked(false);
        setView('show-code');
      } else {
        // No rotated code returned — nothing to reveal, release directly.
        setStatus({ ...s, unlocked: true });
        setOpen(false);
        toast.success('Passphrase updated');
        onUnlocked?.();
        settle();
        resetViewState();
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Passphrase change failed');
    } finally {
      setBusy(false);
    }
  }

  // Dispatch the passphrase form to the right handler for the current view.
  function submitPass() {
    if (view === 'set-new') void submitNewPassphrase();
    else void submit();
  }

  // Continue from the one-time reveal — the ONLY release out of show-code.
  function releaseAfterCode() {
    if (!savedChecked) return;
    setStatus(pendingStatus ?? { initialized: true, unlocked: true });
    setOpen(false);
    toast.success(codeContext === 'create' ? 'Vault created and unlocked' : 'Vault unlocked');
    onUnlocked?.();
    settle();
    resetViewState();
  }

  async function copyCode() {
    try {
      await navigator.clipboard.writeText(displayCode);   // the raw ASCII code, never the DOM text
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
      toast.success('Recovery code copied');
    } catch {
      toast.error('Copy failed. Select the code and copy it manually.');
    }
  }

  // ── destructive reset ───────────────────────────────────────────────────────
  async function confirmReset() {
    if (resetConfirm.trim().toUpperCase() !== 'RESET' || busy) return;
    setBusy(true); setError(null);
    try {
      await resetVault();
      // Back to a pristine first-run: the gate re-renders as CREATE.
      setStatus({ initialized: false, unlocked: false });
      resetViewState();
      toast.success('Vault reset. Create a new passphrase.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Reset failed');
    } finally {
      setBusy(false);
    }
  }

  const ariaLabel =
    view === 'show-code' ? 'Save your recovery code'
    : view === 'recovery' ? 'Recover with recovery code'
    : view === 'set-new' ? 'Set a new passphrase'
    : creating ? 'Create operator passphrase' : 'Unlock Hannibal';

  return (
    <div ref={gateRef} className="vault-gate" role="dialog" aria-modal="true" aria-label={ariaLabel}>
      <div className="vault-gate__card">
        <div className="vault-gate__brand-panel">
          <div className="vault-gate__frieze-top" aria-hidden="true"><Meander fill /></div>
          <div className="vault-gate__crest" role="img" aria-label="Hannibal" />
          <figure className="vault-gate__epigraph"><blockquote>{epigraph}</blockquote></figure>
          <div className="vault-gate__frieze-bot" aria-hidden="true"><Meander fill /></div>
        </div>

        <div className="vault-gate__auth">
          {/* ── one-time recovery-code reveal ─────────────────────────────── */}
          {view === 'show-code' ? (
            <>
              <div>
                <div className="vault-gate__heading">Save your recovery code</div>
                <div className="vault-gate__sub">
                  {codeContext === 'create'
                    ? 'Your vault is ready.'
                    : 'Your new passphrase is set.'}{' '}
                  This is the only copy of your recovery code.
                </div>
              </div>

              <Alert tone="warning" title="Save this now">
                It is the only way back in if you forget your passphrase, and it will not be shown
                again. Store it somewhere safe, and treat it exactly like your passphrase.
              </Alert>

              {/* data-nogreek: keep the brand cipher OFF this box. The code is Crockford base32 and
                  the greekify transform would turn H/A/N/B into Greek glyphs in the DOM — the Copy
                  button copies the raw variable (safe), but a manual select-copy or a transcription
                  would then grab unusable glyphs. Excluding it keeps what the eye sees == the ASCII. */}
              <div
                data-nogreek
                style={{
                  position: 'relative',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)',
                  letterSpacing: '0.06em', wordBreak: 'break-all', userSelect: 'all',
                  background: 'var(--bg-black)', color: 'var(--text-primary)',
                  border: '1px solid var(--border)', borderRadius: 6,
                  padding: '14px 46px 14px 16px',
                }}
              >
                {displayCode}
                <button
                  type="button"
                  onClick={() => void copyCode()}
                  aria-label={copied ? 'Recovery code copied' : 'Copy recovery code'}
                  title="Copy recovery code"
                  style={{
                    position: 'absolute', top: 8, right: 8, width: 30, height: 30,
                    display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                    background: 'var(--bg-elevated)',
                    color: copied ? 'var(--bronze-bright)' : 'var(--text-secondary)',
                    border: '1px solid var(--border)', borderRadius: 6, cursor: 'pointer',
                    userSelect: 'none', padding: 0,
                  }}
                >
                  {copied ? (
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                      strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M20 6 9 17l-5-5" />
                    </svg>
                  ) : (
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <rect x="9" y="9" width="11" height="11" rx="2" />
                      <path d="M5 15V5a2 2 0 0 1 2-2h10" />
                    </svg>
                  )}
                </button>
              </div>

              <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={savedChecked}
                  onChange={e => setSavedChecked(e.target.checked)}
                  style={{ marginTop: 3, flexShrink: 0 }}
                />
                <span>I have saved my recovery code.</span>
              </label>

              <Button variant="primary" onClick={releaseAfterCode} disabled={!savedChecked}
                style={{ marginTop: 6, width: '100%', justifyContent: 'center', padding: '13px', fontSize: 'var(--text-base)' }}>
                Continue
              </Button>
            </>
          ) : view === 'recovery' ? (
            /* ── recovery-code entry ─────────────────────────────────────── */
            <>
              <div>
                <div className="vault-gate__heading">Recover access</div>
                <div className="vault-gate__sub">
                  Enter the recovery code you saved when you created the vault. You will set a new
                  passphrase next.
                </div>
              </div>

              {error && <Alert tone="error">{error.charAt(0).toUpperCase() + error.slice(1)}</Alert>}

              <label style={labelStyle}>
                Recovery code
                <Input
                  type="text"
                  autoFocus
                  value={code}
                  onChange={e => setCode(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') void submitRecovery(); }}
                  placeholder="Paste your recovery code"
                  style={inputStyle}
                  autoComplete="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                />
              </label>

              <Button variant="primary" onClick={() => void submitRecovery()} disabled={!code.trim() || busy}
                style={{ marginTop: 6, width: '100%', justifyContent: 'center', padding: '13px', fontSize: 'var(--text-base)' }}>
                {busy ? 'Working…' : 'Recover'}
              </Button>

              <Button variant="ghost" style={{ ...ghostLinkStyle, alignSelf: 'center' }}
                onClick={() => { setError(null); setCode(''); setView('auth'); }}>
                Back to passphrase
              </Button>
            </>
          ) : (
            /* ── create / unlock / set-new passphrase ─────────────────────── */
            <>
              <div>
                <div className="vault-gate__heading">{heading}</div>
                {creating && view === 'auth' && (
                  <div className="vault-gate__sub">
                    Encrypted at rest under this passphrase, which stays in memory only and is never
                    written to disk. You will get a one-time recovery code next, in case you forget it.
                  </div>
                )}
                {view === 'set-new' && (
                  <div className="vault-gate__sub">
                    Recovery confirmed. Choose a new passphrase. We will issue a fresh recovery
                    code once it is set.
                  </div>
                )}
              </div>

              {error && <Alert tone="error">{error}</Alert>}

              <label style={labelStyle}>
                {view === 'set-new' ? 'New passphrase' : 'Passphrase'}
                <Input
                  type="password"
                  autoFocus
                  value={passphrase}
                  onChange={e => setPassphrase(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter' && !needsConfirm) void submit(); }}
                  placeholder={needsConfirm ? MIN_LEN_HINT : 'Your operator passphrase'}
                  style={inputStyle}
                  autoComplete="off"
                />
              </label>
              {tooShort && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--danger, #e5484d)' }}>
                  Use at least {MIN_LEN} characters.
                </div>
              )}

              {needsConfirm && (
                <label style={labelStyle}>
                  Confirm passphrase
                  <Input
                    type="password"
                    value={confirm}
                    onChange={e => setConfirm(e.target.value)}
                    onKeyDown={e => { if (e.key === 'Enter') submitPass(); }}
                    placeholder="Re-enter to confirm"
                    style={inputStyle}
                    autoComplete="off"
                  />
                </label>
              )}
              {mismatch && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--danger, #e5484d)' }}>
                  Passphrases do not match.
                </div>
              )}

              <Button variant="primary"
                onClick={submitPass}
                disabled={!canSubmitPass}
                style={{ marginTop: 6, width: '100%', justifyContent: 'center', padding: '13px', fontSize: 'var(--text-base)' }}>
                {busy ? 'Working…' : view === 'set-new' ? 'Set passphrase' : creating ? 'Create & unlock' : 'Unlock'}
              </Button>

              {/* Recovery + reset affordances live only on the plain UNLOCK surface — an
                  initialized, locked vault the operator is trying to open. Never on first-run
                  create (nothing to recover) or the forced set-new step. */}
              {view === 'auth' && !creating && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, alignItems: 'center', marginTop: 4 }}>
                  <Button variant="ghost" style={ghostLinkStyle}
                    onClick={() => { setError(null); setCode(''); setView('recovery'); }}>
                    Forgot passphrase? Use recovery code
                  </Button>
                  <Button variant="ghost"
                    style={{ ...ghostLinkStyle, color: 'color-mix(in srgb, var(--red) 70%, var(--text-muted))' }}
                    onClick={() => { setError(null); setResetConfirm(''); setResetOpen(true); }}>
                    Reset vault
                  </Button>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Destructive reset — type-to-confirm, mirrors the Purge Data pattern. Names exactly
          what is destroyed vs. kept so an accidental click can't silently wipe everything. */}
      {resetOpen && (
        <Modal
          onClose={() => { if (!busy) { setResetOpen(false); setResetConfirm(''); setError(null); } }}
          ariaLabel="Confirm vault reset"
          align="center"
          maxWidth={460}
          /* The gate is a z-index:10001 full-screen overlay; the default modal layer (--z-modal:1000)
             would render BEHIND it and be invisible. Lift this modal above the gate. */
          overlay={{ zIndex: 10002 }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
              Reset the vault and erase everything?
            </div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-normal)' }}>
              This is a last resort for a forgotten passphrase with no recovery code. It permanently
              <strong style={{ color: 'var(--text-primary)' }}> destroys</strong>:
              <ul style={{ margin: 'var(--space-2) 0', paddingLeft: '1.2em', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
                <li>Every engagement</li>
                <li>All findings</li>
                <li>Audit history</li>
                <li>OSINT and active-funnel data</li>
                <li>Screenshots</li>
                <li>All stored credentials (LLM and OSINT keys)</li>
              </ul>
              This cannot be undone. <strong style={{ color: 'var(--text-primary)' }}>Kept</strong>:
              app configuration, the Command Post link and certificates, and any findings you have
              already pushed to the Command Post.
            </div>

            {error && <Alert tone="error">{error}</Alert>}

            <label style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              Type <strong style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>RESET</strong> to confirm
              <Input
                type="text"
                autoFocus
                value={resetConfirm}
                onChange={e => setResetConfirm(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') void confirmReset(); }}
                placeholder="RESET"
                style={{ ...inputStyle, fontSize: 'var(--text-base)' }}
                autoComplete="off"
                autoCapitalize="characters"
                autoCorrect="off"
                spellCheck={false}
              />
            </label>

            <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
              <Button variant="secondary" onClick={() => { setResetOpen(false); setResetConfirm(''); setError(null); }} disabled={busy}>
                Cancel
              </Button>
              <Button variant="danger" onClick={() => void confirmReset()}
                disabled={resetConfirm.trim().toUpperCase() !== 'RESET' || busy}>
                {busy ? 'Resetting…' : 'Reset vault'}
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
