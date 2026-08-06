/**
 * Shared auto-engagement config fields — used by BOTH the new-engagement modal
 * (EngagementPanel) and the Hannibal tab, so they stay interchangeable.
 * Engagement bounds (intensity/duration/stop-on-critical) are intentionally NOT
 * here — those live only in the Hannibal tab.
 */
import { useRef, useState } from 'react';
import { uploadWordlist } from '../api';
import { Button } from './ui';

export type AutoKind = 'webapp' | 'pentest' | 'vulnscan';

export interface AutoCfg {
  credentials: { id: string; username: string; password: string }[];
  username_wordlist: string; // server-side path, e.g. /usr/share/wordlists/rockyou.txt
  password_wordlist: string;
  login_url: string;
  ad_domain: string;
  ports: string;
  authenticated: boolean;
}

// Each credential row carries a stable id so React keys by identity, not array index —
// removing a middle row then no longer jumps focus/caret to the wrong row. The id is
// in-memory only; autoToConfig() strips it before the config is persisted/sent.
const newCred = () => ({ id: crypto.randomUUID(), username: '', password: '' });

export const emptyAuto = (): AutoCfg => ({
  credentials: [newCred()],
  username_wordlist: '',
  password_wordlist: '',
  login_url: '',
  ad_domain: '',
  ports: '',
  authenticated: false,
});

/** Build an AutoCfg from a persisted engagement scope.auto_config blob. */
export function autoFromConfig(raw: unknown): AutoCfg {
  const c = (raw ?? {}) as Partial<AutoCfg>;
  const creds = Array.isArray(c.credentials) && c.credentials.length
    ? c.credentials.map(x => ({ id: crypto.randomUUID(), username: x.username ?? '', password: x.password ?? '' }))
    : [newCred()];
  return {
    credentials: creds,
    username_wordlist: c.username_wordlist ?? '',
    password_wordlist: c.password_wordlist ?? '',
    login_url: c.login_url ?? '',
    ad_domain: c.ad_domain ?? '',
    ports: c.ports ?? '',
    authenticated: !!c.authenticated,
  };
}

/** Serialize for persistence — drops empty credential rows. */
export function autoToConfig(a: AutoCfg) {
  return {
    credentials: a.credentials
      .filter(c => c.username.trim() || c.password.trim())
      .map(c => ({ username: c.username, password: c.password })),   // drop the in-memory id
    username_wordlist: a.username_wordlist.trim(),
    password_wordlist: a.password_wordlist.trim(),
    login_url: a.login_url.trim(),
    ad_domain: a.ad_domain.trim(),
    ports: a.ports.trim(),
    authenticated: a.authenticated,
  };
}

const LABEL: React.CSSProperties = {
  fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)',
  marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.08em',
};

/** A wordlist field: type a server path OR upload a .txt (which resolves to a path). */
function WordlistField({ label, path, onPath }: { label: string; path: string; onPath: (p: string) => void }) {
  const ref = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  async function onFile(f: File | undefined) {
    if (!f) return;
    setBusy(true); setErr(null); setInfo(null);
    try {
      const res = await uploadWordlist(f);
      onPath(res.path);
      setInfo(`${res.name} · ${res.lines} lines`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'upload failed');
    } finally {
      setBusy(false);
      if (ref.current) ref.current.value = '';
    }
  }

  return (
    <div className="form-group" style={{ margin: 0 }}>
      <label>{label}</label>
      <div style={{ display: 'flex', gap: 8 }}>
        <input value={path} onChange={e => onPath(e.target.value)} placeholder="/usr/share/wordlists/rockyou.txt" />
        <Button disabled={busy}
          style={{ flexShrink: 0, whiteSpace: 'nowrap' }} onClick={() => ref.current?.click()}>
          {busy ? '…' : '⤓ upload'}
        </Button>
        <input ref={ref} type="file" accept=".txt,text/plain" style={{ display: 'none' }}
          onChange={e => onFile(e.target.files?.[0])} />
      </div>
      {info && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>uploaded: {info}</div>}
      {err && <div style={{ fontSize: 'var(--text-xs)', color: 'var(--red)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>{err}</div>}
    </div>
  );
}

export function AutoConfigFields({ value, onChange, kind }: {
  value: AutoCfg; onChange: (v: AutoCfg) => void; kind: AutoKind;
}) {
  const set = (patch: Partial<AutoCfg>) => onChange({ ...value, ...patch });
  const setCred = (id: string, k: 'username' | 'password', v: string) =>
    set({ credentials: value.credentials.map(c => (c.id === id ? { ...c, [k]: v } : c)) });
  const addCred = () => set({ credentials: [...value.credentials, newCred()] });
  const removeCred = (id: string) =>
    set({ credentials: value.credentials.length === 1 ? value.credentials : value.credentials.filter(c => c.id !== id) });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {/* Type-specific */}
      {kind === 'webapp' && (
        <div className="form-group" style={{ margin: 0 }}>
          <label>Login URL (for authenticated web testing)</label>
          <input value={value.login_url} onChange={e => set({ login_url: e.target.value })} placeholder="https://app.target.com/login" />
        </div>
      )}
      {kind === 'pentest' && (
        <div className="form-group" style={{ margin: 0 }}>
          <label>Active Directory domain (optional)</label>
          <input value={value.ad_domain} onChange={e => set({ ad_domain: e.target.value })} placeholder="corp.target.local" />
        </div>
      )}
      {kind === 'vulnscan' && (
        <>
          <div className="form-group" style={{ margin: 0 }}>
            <label>Ports (optional — default top 1000)</label>
            <input value={value.ports} onChange={e => set({ ports: e.target.value })} placeholder="22,80,443 or 1-65535" />
          </div>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', color: 'var(--text-secondary)' }}>
            <input type="checkbox" checked={value.authenticated} onChange={e => set({ authenticated: e.target.checked })} style={{ width: 'auto' }} />
            Authenticated scan
          </label>
        </>
      )}

      {/* Credentials */}
      <div>
        <div style={LABEL}>Credentials</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {value.credentials.map(c => (
            <div key={c.id} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input placeholder="username" value={c.username} autoComplete="off"
                onChange={e => setCred(c.id, 'username', e.target.value)} />
              <input placeholder="password" type="password" value={c.password} autoComplete="off"
                onChange={e => setCred(c.id, 'password', e.target.value)} />
              <Button onClick={() => removeCred(c.id)} disabled={value.credentials.length === 1}
                title="Remove" style={{ flexShrink: 0, padding: '6px 10px' }}>✕</Button>
            </div>
          ))}
          <Button onClick={addCred} style={{ alignSelf: 'flex-start' }}>+ Add credential</Button>
        </div>
      </div>

      {/* Wordlists — type a server path or upload a .txt */}
      <div>
        <div style={LABEL}>Wordlists (server path or upload)</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <WordlistField label="Username wordlist (.txt)" path={value.username_wordlist}
            onPath={p => set({ username_wordlist: p })} />
          <WordlistField label="Password wordlist (.txt)" path={value.password_wordlist}
            onPath={p => set({ password_wordlist: p })} />
        </div>
      </div>
    </div>
  );
}
