import { useEffect, useRef, useState } from 'react';
import { fetchReconSettings, updateReconSettings, type ReconCaps, type ReconSettings } from '../api';
import { RECON_CAP_FIELDS, toShown } from './ReconAutonomySettings';
import { fmtSecs } from './SurusParts';
import { UtilityIcon } from './TabIcons';
import { Button, Chevron, Input } from './ui';

// The Surus tab's "Run settings" pop-out: the five run caps, editable where a run is set up. They are the
// same values as Settings → Execution & Security → Recon Autonomy (GET/PATCH /api/settings/recon),
// so a change here is the default for every later run. Styled as a sibling of the Active tab's Enrich
// menu (.enrich-menu / .enrich-grp / .enrich-nm / .enrich-ds), opened from the app's standard
// secondary button, so it reads as an existing pattern rather than a new one.

const CAP_KEYS = RECON_CAP_FIELDS.map(f => f.key);

// Compact row copy for the menu (the Settings page keeps the full hints).
const ROW: Record<keyof ReconCaps, { name: string; desc: string }> = {
  time_cap_secs: { name: 'Time cap (min)', desc: 'Working time per run; paused time is free · 1–1440' },
  max_hosts: { name: 'Host cap', desc: 'Live hosts into the active funnel · 1–10000' },
  max_requests: { name: 'Request cap', desc: 'Paced requests + one per host per batch · 1–1000000' },
  max_consecutive_failures: { name: 'Failure cap', desc: 'Tool errors or 403/429/WAF in a row · 1–100' },
  max_api_calls: { name: 'Passive API budget', desc: 'External calls + tool launches, passive phase · 1–100000' },
};

export function capsSummary(c: ReconCaps): string {
  return `${fmtSecs(c.time_cap_secs)} · ${c.max_hosts} hosts · ${c.max_requests} requests · `
    + `${c.max_api_calls} API calls · ${c.max_consecutive_failures} failures`;
}

interface Props {
  caps: ReconCaps | null;                  // the caps currently in effect (null while loading)
  onSaved: (caps: ReconCaps) => void;      // new values in effect (saved here, or changed elsewhere), so the caller can refresh
}

// Opens from the app's secondary button; closes on Escape or a click outside, like the other menus.
export function SurusRunSettings({ caps, onSaved }: Props) {
  const [open, setOpen] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  // Keep the drafts in step with the values in effect (initial load and every successful save).
  useEffect(() => {
    if (caps) setDrafts(Object.fromEntries(RECON_CAP_FIELDS.map(f => [f.key, String(toShown(f, caps[f.key]))])));
  }, [caps?.time_cap_secs, caps?.max_hosts, caps?.max_requests, caps?.max_consecutive_failures, caps?.max_api_calls]);

  // Close on Escape or a click outside the menu. A field being edited is blurred FIRST so its
  // save runs: closing would otherwise remove the focused input without a blur event.
  useEffect(() => {
    if (!open) return;
    const commitFocused = () => {
      const el = document.activeElement;
      if (el instanceof HTMLElement && boxRef.current?.contains(el)) el.blur();
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { commitFocused(); setOpen(false); btnRef.current?.focus(); } };
    const onDown = (e: MouseEvent) => { if (boxRef.current && !boxRef.current.contains(e.target as Node)) { commitFocused(); setOpen(false); } };
    document.addEventListener('keydown', onKey);
    document.addEventListener('mousedown', onDown);
    boxRef.current?.querySelector('input')?.focus();
    // Pick up a change made elsewhere (the Settings page) since this tab loaded its caps.
    fetchReconSettings().then(s => {
      const fresh = Object.fromEntries(CAP_KEYS.map(k => [k, s[k]])) as unknown as ReconCaps;
      if (caps && CAP_KEYS.some(k => fresh[k] !== caps[k])) onSaved(fresh);
    }).catch(() => { /* keep what we have */ });
    return () => { document.removeEventListener('keydown', onKey); document.removeEventListener('mousedown', onDown); };
  }, [open]);

  async function save(key: keyof ReconCaps, value: number) {
    setSaving(true); setError(null);
    try {
      const s: ReconSettings = await updateReconSettings({ [key]: value } as Partial<ReconSettings>);
      onSaved(Object.fromEntries(CAP_KEYS.map(k => [k, s[k]])) as unknown as ReconCaps);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      const f = RECON_CAP_FIELDS.find(x => x.key === key);
      if (caps && f) setDrafts(d => ({ ...d, [key]: String(toShown(f, caps[key])) }));   // revert the field
    } finally {
      setSaving(false);
    }
  }

  return (
    <div ref={boxRef} style={{ position: 'relative' }}>
      <Button ref={btnRef} variant="secondary" size="sm" aria-haspopup="dialog" aria-expanded={open}
        title={caps ? `Run caps: ${capsSummary(caps)}` : 'Run caps'} onClick={() => setOpen(o => !o)}
        style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <UtilityIcon name="settings" size={13} /> Run settings <Chevron open={open} size={12} />
      </Button>

      {open && (
        <div className="enrich-menu" role="dialog" aria-label="Run caps" style={{ left: 'auto', right: 0, width: 340 }}>
          <div className="enrich-grp">
            Run caps <span className="enrich-hint">{caps ? 'applies to every run' : 'loading…'}</span>
          </div>
          {caps && RECON_CAP_FIELDS.map(f => (
            <div key={f.key} className="runcaps-row">
              <span className="enrich-txt">
                <span className="enrich-nm">{ROW[f.key].name}</span>
                <span className="enrich-ds">{ROW[f.key].desc}</span>
              </span>
              <Input
                type="number" size="sm" surface="black"
                min={f.min} max={f.max}
                aria-label={f.label}
                title={f.hint}
                value={drafts[f.key] ?? ''}
                disabled={saving}
                onChange={e => setDrafts(d => ({ ...d, [f.key]: e.target.value }))}
                onBlur={() => {
                  // Clamp into the cap's range (empty / non-numeric reverts), then save on a real change.
                  // Shown in minutes for the time cap; saved in the stored unit (seconds).
                  const current = toShown(f, caps[f.key]);
                  const n = Math.min(f.max, Math.max(f.min, Math.floor(Number(drafts[f.key]) || current)));
                  setDrafts(d => ({ ...d, [f.key]: String(n) }));
                  if (n !== current) save(f.key, n * (f.scale ?? 1));
                }}
                style={{ width: 86, textAlign: 'right', fontFamily: 'var(--font-mono)' }}
              />
            </div>
          ))}
          <div className="enrich-sep" />
          <div className="enrich-ds" style={{ padding: '2px 9px 6px' }}>
            Caps only stop a run sooner. Changes save when you leave a field and apply to every run
            (same as Settings → Recon Autonomy).
          </div>
          {error && <div className="enrich-ds" role="alert" style={{ padding: '0 9px 6px', color: 'var(--red)' }}>{error}</div>}
        </div>
      )}
    </div>
  );
}
