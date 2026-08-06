import { useState } from 'react';
import { Button, Modal } from './ui';

// The browser knows its own origin — used to warn when a sudo password would
// travel over a non-localhost (possibly cleartext ws/http) connection.
export const IS_LOCAL_ORIGIN = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(
  window.location.hostname,
);

interface Props {
  command: string;
  onSubmit: (password: string) => void;
  onCancel: () => void;
}

/** Modal that collects the operator's sudo password for a privileged command.
 *  Shared by every command-run surface (Commands tab, chat :::cmd blocks, OSINT
 *  follow-ups) so the [SUDO_REQUIRED] flow looks and behaves identically. */
export function SudoModal({ command, onSubmit, onCancel }: Props) {
  const [pw, setPw] = useState('');
  const submit = () => { if (pw) onSubmit(pw); };

  return (
    <Modal onClose={onCancel} ariaLabel="sudo elevated access" align="center"
      maxWidth={380} width={380} accent={false} padding="18px">
      <div style={{ fontSize: 'var(--text-base)', fontWeight: 600, fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 6 }}>
        <span style={{ color: 'var(--purple)' }}>▲</span> sudo · elevated access
      </div>
      <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 10, wordBreak: 'break-all' }}>
        $ {command}
      </div>
      {!IS_LOCAL_ORIGIN && (
        <div style={{ fontSize: 'var(--text-sm)', color: 'var(--red, #e06c75)', background: 'color-mix(in srgb, var(--red, #e06c75) 12%, transparent)', border: '1px solid color-mix(in srgb, var(--red, #e06c75) 35%, transparent)', borderRadius: 4, padding: '6px 9px', marginBottom: 10 }}>
          ⚠ You're not on localhost. Unless this connection is over HTTPS/WSS, your
          password could be sent in cleartext. Proceed only if you trust the link.
        </div>
      )}
      <input
        type="password"
        autoFocus
        value={pw}
        onChange={e => setPw(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter') submit(); }}
        placeholder="sudo password"
        style={{ width: '100%', padding: '7px 9px', fontSize: 'var(--text-md)', fontFamily: 'var(--font-mono)', boxSizing: 'border-box', marginBottom: 6 }}
      />
      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginBottom: 12 }}>
        Held in memory for ~5 min, fed to <code>sudo -S</code> over stdin. Never stored or logged.
      </div>
      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
        <Button size="sm" onClick={onCancel}>Cancel</Button>
        <Button variant="primary" size="sm" onClick={submit} disabled={!pw}>Run with sudo</Button>
      </div>
    </Modal>
  );
}
