import { useSyncExternalStore } from 'react';
import { subscribeToasts, getToastsSnapshot, dismissToast } from '../toast';

const ICON = { success: '✓', error: '✕', info: 'ℹ' } as const;

/** Renders the global toast stack (bottom-right). Mount once, in App. */
export function ToastHost() {
  const items = useSyncExternalStore(subscribeToasts, getToastsSnapshot, getToastsSnapshot);
  if (items.length === 0) return null;
  return (
    <div className="toast-host" role="status" aria-live="polite" data-nogreek>
      {items.map(t => (
        <div key={t.id} className={`toast toast-${t.kind}${t.leaving ? ' toast-leaving' : ''}`}>
          <span className="toast-icon" aria-hidden="true">{ICON[t.kind]}</span>
          <span className="toast-msg">{t.msg}</span>
          {t.action && (
            <button className="toast-action" onClick={() => { t.action!.onClick(); dismissToast(t.id); }}>
              {t.action.label}
            </button>
          )}
          <button className="toast-close" aria-label="Dismiss" onClick={() => dismissToast(t.id)}>✕</button>
        </div>
      ))}
    </div>
  );
}
