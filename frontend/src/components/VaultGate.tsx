import { useState, useEffect, useCallback, useRef, useMemo, type CSSProperties } from 'react';
import { Meander } from './Phalanx';
import { Button, Alert } from './ui';
import { getVaultStatus, unlockVault, type VaultStatus } from '../api';
import { toast } from '../toast';

/**
 * Vault entry gate. Credentials (LLM key + OSINT keys) are encrypted at rest under
 * an operator passphrase held in memory only. Presented as Hannibal's full-screen
 * unlock surface: on launch, if the vault is locked we prompt to CREATE a passphrase
 * (first run) or UNLOCK it. It is NOT a hard wall — an operator on a keyless provider
 * (e.g. claude_code) can continue without a vault — but it returns next launch and is
 * reopenable via the `vault:open` window event (e.g. from Settings).
 *
 * The gate now comes FIRST on launch. `onSettled` fires exactly once, when the
 * initial gate resolves — the operator unlocks, continues without a passphrase, the
 * vault is already unlocked, or the backend is unreachable — which is the cue for the
 * caller to play the intro splash. Later reopens (from Settings) never re-fire it.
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

const MIN_LEN = 8;

export function VaultGate({ onSettled, onUnlocked }: { onSettled?: () => void; onUnlocked?: () => void }) {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [open, setOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
    const onOpen = () => { setError(null); void refresh(); setOpen(true); };
    window.addEventListener('vault:open', onOpen);
    return () => window.removeEventListener('vault:open', onOpen);
  }, [refresh]);

  // Continue without unlocking — clear the typed secret from component state.
  const skip = useCallback(() => {
    setOpen(false);
    setPassphrase('');
    setConfirm('');
    setError(null);
    settle();   // continued without a passphrase → release the intro
  }, [settle]);

  const gateRef = useRef<HTMLDivElement>(null);

  // While the gate is up it is a modal surface. aria-modal alone is a false
  // promise without a focus trap — Tab would still reach the app mounted behind
  // it — so we contain focus inside the gate and let Escape dismiss to "continue
  // without unlocking" (which clears the typed secret), restoring the prior modal.
  const visible = !(!status || status.unlocked || !open);
  useEffect(() => {
    if (!visible) return;
    function onKey(e: KeyboardEvent) {
      // Consume Escape so it can't leak to a layer behind the gate (e.g. the
      // first-run tour); only dismiss when we're not mid-request.
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); if (!busy) skip(); return; }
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
  }, [visible, busy, skip]);

  if (!visible || !status) return null;

  const creating = !status.initialized;
  const tooShort = passphrase.length > 0 && passphrase.length < MIN_LEN;
  const mismatch = creating && confirm.length > 0 && passphrase !== confirm;
  const canSubmit = passphrase.length >= MIN_LEN && !busy && (!creating || passphrase === confirm);

  async function submit() {
    if (!canSubmit) return;
    setBusy(true); setError(null);
    try {
      const s = await unlockVault(passphrase);
      setStatus(s);
      if (s.unlocked) {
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

  return (
    <div ref={gateRef} className="vault-gate" role="dialog" aria-modal="true"
      aria-label={creating ? 'Create operator passphrase' : 'Unlock Hannibal'}>
      <div className="vault-gate__card">
        <div className="vault-gate__brand-panel">
          <div className="vault-gate__frieze-top" aria-hidden="true"><Meander fill /></div>
          <div className="vault-gate__crest" role="img" aria-label="Hannibal" />
          <figure className="vault-gate__epigraph"><blockquote>{epigraph}</blockquote></figure>
          <div className="vault-gate__frieze-bot" aria-hidden="true"><Meander fill /></div>
        </div>

        <div className="vault-gate__auth">
          <div>
            <div className="vault-gate__heading">
              {creating ? 'Create your operator passphrase' : 'Enter your passphrase'}
            </div>
            {creating && (
              <div className="vault-gate__sub">
                Encrypted at rest under this passphrase, held in memory only — never written to disk. There is no recovery if you forget it.
              </div>
            )}
          </div>

          {error && <Alert tone="error">{error}</Alert>}

          <label style={labelStyle}>
            Passphrase
            <input
              type="password"
              autoFocus
              value={passphrase}
              onChange={e => setPassphrase(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && !creating) void submit(); }}
              placeholder={creating ? `At least ${MIN_LEN} characters` : 'Your operator passphrase'}
              style={inputStyle}
              autoComplete="off"
            />
          </label>
          {tooShort && (
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--danger, #e5484d)' }}>
              Use at least {MIN_LEN} characters.
            </div>
          )}

          {creating && (
            <label style={labelStyle}>
              Confirm passphrase
              <input
                type="password"
                value={confirm}
                onChange={e => setConfirm(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') void submit(); }}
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

          <Button variant="primary" onClick={() => void submit()} disabled={!canSubmit}
            style={{ marginTop: 6, width: '100%', justifyContent: 'center', padding: '13px', fontSize: 'var(--text-base)' }}>
            {busy ? 'Working…' : creating ? 'Create & unlock' : 'Unlock'}
          </Button>

          <button type="button" className="vault-gate__skip" onClick={skip} disabled={busy}>
            {creating ? 'Continue without a vault →' : 'Continue without unlocking →'}
          </button>
        </div>
      </div>
    </div>
  );
}
