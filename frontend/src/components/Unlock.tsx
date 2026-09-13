import { useState, type CSSProperties } from 'react';
import { Input } from './ui';

/**
 * Local-API boot gate. Hannibal's local API authenticates the browser with a
 * same-origin HttpOnly cookie (hb_auth). This gate only appears when the app loads
 * WITHOUT a valid auth cookie — a fresh browser that skipped the console magic link
 * (http://127.0.0.1:<port>/api/auth/bootstrap?k=<token>). Paste the token here and
 * Connect: the server sets the cookie and 302s back to "/", so we never handle the
 * cookie in JS — we just hand the token to the bootstrap endpoint via the URL.
 */
const cardStyle: CSSProperties = {
  width: 'min(420px, calc(100% - 48px))',
  background: 'var(--bg-surface)', border: '1px solid var(--border)',
  borderRadius: 8, padding: '28px 30px', boxSizing: 'border-box',
};

const inputStyle: CSSProperties = {
  width: '100%', padding: '9px 11px', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)',
  background: 'var(--bg-black)', color: 'var(--text-primary)',
  border: '1px solid var(--border)', borderRadius: 4, boxSizing: 'border-box', marginTop: 8,
};

export function Unlock() {
  const [token, setToken] = useState('');

  function submit() {
    const t = token.trim();
    if (!t) return;
    // Server validates k, sets the hb_auth cookie, and redirects back to "/".
    window.location.href = '/api/auth/bootstrap?k=' + encodeURIComponent(t);
  }

  return (
    <div role="dialog" aria-modal="true" aria-label="Connect to Hannibal"
      style={{ position: 'fixed', inset: 0, zIndex: 9999, display: 'grid', placeItems: 'center',
        background: 'var(--bg-black)' }}>
      <div style={cardStyle}>
        <div style={{ fontFamily: "'Cinzel', Georgia, serif", fontSize: 22, fontWeight: 600,
          color: 'var(--text-primary)', textAlign: 'center', marginBottom: 6 }}>ĦΔΠΠΙΒΔŁ</div>
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
          textTransform: 'uppercase', letterSpacing: '0.05em', textAlign: 'center', marginBottom: 18 }}>
          CONNECT TO THE LOCAL API
        </div>

        <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: 4 }}>
          This screen only appears when the app loads without a valid auth cookie (a fresh browser
          that skipped the console magic link). Paste the access token printed at startup.
        </div>

        <label style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
          textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          Access token
          <Input
            type="password"
            data-nogreek
            autoFocus
            value={token}
            onChange={e => setToken(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') submit(); }}
            placeholder="Paste your token"
            style={inputStyle}
            autoComplete="off"
          />
        </label>

        <button type="button" className="btn-primary" onClick={submit} disabled={!token.trim()}
          style={{ marginTop: 16, width: '100%', justifyContent: 'center' }}>
          Connect
        </button>
      </div>
    </div>
  );
}
