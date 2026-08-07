import { useState, useEffect, useCallback, type CSSProperties } from 'react';
import { Modal, Button, Alert } from './ui';
import { getVaultStatus, unlockVault, type VaultStatus } from '../api';
import { toast } from '../toast';

/**
 * Per-session vault gate. Credentials (LLM key + OSINT keys) are encrypted at rest
 * under an operator passphrase held in memory only. On load, if the vault is locked
 * we prompt to CREATE a passphrase (first run) or UNLOCK it. Dismissable — an
 * operator using a keyless provider (e.g. claude_code) can skip — but reopenable via
 * the `vault:open` window event (e.g. from Settings) and it returns next launch.
 */
const inputStyle: CSSProperties = {
  width: '100%', padding: '8px 10px', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)',
  background: 'var(--bg-black)', color: 'var(--text-primary)',
  border: '1px solid var(--border)', borderRadius: 4, boxSizing: 'border-box', marginTop: 6,
};

const labelStyle: CSSProperties = {
  fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
  textTransform: 'uppercase', letterSpacing: '0.05em',
};

const MIN_LEN = 8;

export function VaultGate({ onUnlocked }: { onUnlocked?: () => void }) {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [open, setOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const s = await getVaultStatus();
      setStatus(s);
      setOpen(!s.unlocked);   // prompt whenever the vault is locked
    } catch {
      // Backend unreachable / older build without the vault route — stay silent,
      // never block the app on a status probe.
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  // Let other surfaces (Settings) reopen the gate on demand.
  useEffect(() => {
    const onOpen = () => { setError(null); void refresh(); setOpen(true); };
    window.addEventListener('vault:open', onOpen);
    return () => window.removeEventListener('vault:open', onOpen);
  }, [refresh]);

  if (!status || status.unlocked || !open) return null;

  const creating = !status.initialized;
  const tooShort = passphrase.length > 0 && passphrase.length < MIN_LEN;
  const mismatch = creating && confirm.length > 0 && passphrase !== confirm;
  const canSubmit = passphrase.length >= MIN_LEN && !busy && (!creating || passphrase === confirm);

  function close() {
    // Don't leave the typed secret resident in component state after dismiss.
    setOpen(false);
    setPassphrase('');
    setConfirm('');
    setError(null);
  }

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
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unlock failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      onClose={close}
      ariaLabel={creating ? 'Create operator passphrase' : 'Unlock vault'}
      maxWidth={440}
      dismissable={!busy}
      overlay={{ zIndex: 10001 }}   // sit above the first-run guided tour (z 10000)
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div>
          <div style={{ fontSize: 'var(--text-lg)', fontWeight: 600, color: 'var(--text-primary)' }}>
            {creating ? 'Create your operator passphrase' : 'Unlock the vault'}
          </div>
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginTop: 6, lineHeight: 1.5 }}>
            {creating
              ? 'Your API keys (LLM + OSINT) are encrypted at rest under this passphrase. It is held in memory only — never written to disk — so you enter it once per session. Choose something you can reproduce; there is no recovery if you forget it.'
              : 'Enter your operator passphrase to decrypt your saved API keys for this session.'}
          </div>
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

        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 4 }}>
          <Button variant="ghost" onClick={close} disabled={busy}>
            Skip for now
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={!canSubmit}>
            {busy ? 'Working…' : creating ? 'Create & unlock' : 'Unlock'}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
