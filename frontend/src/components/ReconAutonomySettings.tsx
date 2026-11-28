import { useEffect, useState } from 'react';
import { fetchReconSettings, updateReconSettings, type ReconSettings, type ReconAutonomy, type ReconCaps } from '../api';
import { Alert, Input, Select } from './ui';

// Settings → "Recon Autonomy": the default graded-autonomy level for a recon run, the SELECT
// auto-promotion cap and the run caps (stop/budget limits). The active funnel's hard gates +
// StealthGovernor are always enforced and independent of these settings.

// Run-cap fields of GET/PATCH /api/settings/recon. Ranges mirror the server's clamps
// (src/recon/caps.py); the server clamps again on save. `scale` is how many stored units one
// shown unit is: the time cap is stored in seconds but edited in minutes (min/max are in the
// shown unit).
export const RECON_CAP_FIELDS: { key: keyof ReconCaps; label: string; hint: string; min: number; max: number; scale?: number }[] = [
  { key: 'time_cap_secs', label: 'Time cap (minutes)', min: 1, max: 1440, scale: 60,
    hint: 'Limit on the time a run spends working. Time paused waiting for your approval does not count. 1–1440 minutes.' },
  { key: 'max_hosts', label: 'Host cap (hosts into the active funnel)', min: 1, max: 10000,
    hint: 'A seeded cohort larger than this ends the run before any active stage sends traffic. 1–10000.' },
  { key: 'max_requests', label: 'Request cap (footprint)', min: 1, max: 1000000,
    hint: 'Most requests per run: every stealth-governor-paced request, plus one per host handed to each batched pass (liveness probe, fingerprint enrichment, screenshots). 1–1000000.' },
  { key: 'max_consecutive_failures', label: 'Consecutive-failure cap', min: 1, max: 100,
    hint: 'Stop after this many tool errors or target pushbacks (403/429/WAF) in a row. Ordinary eliminations do not count. 1–100.' },
  { key: 'max_api_calls', label: 'Passive API budget (external calls)', min: 1, max: 100000,
    hint: 'Most external calls the passive phase may make per run: each outbound request (keyed or keyless) and each recon tool launched. Calls over the budget are refused. 1–100000.' },
];

// A stored cap value in the unit the field shows (the time cap: seconds → whole minutes).
export function toShown(f: { scale?: number }, stored: number): number {
  return f.scale ? Math.max(1, Math.round(stored / f.scale)) : stored;
}

export function ReconAutonomySettings() {
  const [recon, setRecon] = useState<ReconSettings | null>(null);
  const [reconSaving, setReconSaving] = useState(false);
  const [reconError, setReconError] = useState<string | null>(null);
  // Raw text of the numeric fields while editing — may be empty mid-edit; clamped on blur.
  const [topNDraft, setTopNDraft] = useState<string>('');
  const [capDrafts, setCapDrafts] = useState<Record<string, string>>({});

  useEffect(() => {
    fetchReconSettings().then(setRecon).catch(err => setReconError(String(err)));
  }, []);

  // Keep the drafts in sync with the persisted values (initial load + successful/optimistic
  // save). During editing only the draft changes, so this never fights an in-progress edit.
  useEffect(() => {
    if (recon) setTopNDraft(String(recon.select_top_n));
  }, [recon?.select_top_n]);
  useEffect(() => {
    if (!recon) return;
    setCapDrafts(Object.fromEntries(RECON_CAP_FIELDS.map(f => [f.key, recon[f.key] === undefined ? '' : String(toShown(f, recon[f.key]))])));
  }, [recon?.time_cap_secs, recon?.max_hosts, recon?.max_requests, recon?.max_consecutive_failures, recon?.max_api_calls]);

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

  return (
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
            <option value="approve-each">Approve each — pause before each host’s probe at every active stage</option>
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

          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600, marginTop: 6 }}>
            Run caps
          </div>
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', lineHeight: 1.65, marginTop: -8 }}>
            A recon run that hits a cap stops cleanly with status “capped”; the funnel keeps the
            progress already saved. Caps are always on and can only stop a run earlier — they never
            loosen the scope gate, the oath or the stealth profile.
          </div>
          {RECON_CAP_FIELDS.map(f => (
            <Input
              key={f.key}
              type="number"
              min={f.min}
              max={f.max}
              label={f.label}
              value={capDrafts[f.key] ?? ''}
              disabled={reconSaving || recon[f.key] === undefined}
              onChange={e => setCapDrafts(d => ({ ...d, [f.key]: e.target.value }))}
              onBlur={() => {
                // Clamp into the cap's range (empty / non-numeric reverts), then PATCH on a real change.
                const stored = recon[f.key];
                if (stored === undefined) return;
                const current = toShown(f, stored);
                const n = Math.min(f.max, Math.max(f.min, Math.floor(Number(capDrafts[f.key]) || current)));
                setCapDrafts(d => ({ ...d, [f.key]: String(n) }));
                if (n !== current) saveRecon({ [f.key]: n * (f.scale ?? 1) } as Partial<ReconSettings>);
              }}
              surface="black"
              style={{ padding: '6px 8px', width: 120 }}
              hint={f.hint}
            />
          ))}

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
  );
}
