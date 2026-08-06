import { useState } from 'react';
import type { PhishingConfig, PhishingCampaign } from '../types';
import { launchPhishingCampaign, syncPhishingResults } from '../api';
import { toast } from '../toast';
import { Button } from './ui';

/** Engagement types cleared for phishing (mirrors safeguards.phishing_gate). */
const ALLOWED_TYPES = new Set(['pentest', 'red_team']);

const REQUIRED = [
  { key: 'sow_reference', label: 'SOW / contract reference', placeholder: 'SOW-2026-0142' },
  { key: 'authorized_by', label: 'Authorized by (client signatory + date)', placeholder: 'Jane Client, CISO — 2026-06-01' },
  { key: 'roe_document', label: 'Rules-of-engagement document', placeholder: 'path or reference to signed RoE' },
] as const;

const labelStyle: React.CSSProperties = {
  fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)',
  marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.08em',
};

interface Props {
  engType: string;
  value: PhishingConfig;
  onChange: (next: PhishingConfig) => void;
  engagementId: string | null;            // null in create mode (cannot launch yet)
  onCampaigns: (campaigns: PhishingCampaign[]) => void;  // after launch/sync
}

export function PhishingCampaignSection({ engType, value, onChange, engagementId, onCampaigns }: Props) {
  const [campaignName, setCampaignName] = useState('');
  const [busy, setBusy] = useState(false);

  // Gate: phishing is an active technique — pentest/red_team only.
  if (!ALLOWED_TYPES.has(engType)) {
    return (
      <div>
        <div style={labelStyle}>Phishing Campaign</div>
        <div style={{
          padding: '10px 12px', borderRadius: 6, border: '1px dashed var(--border)',
          background: 'var(--bg-surface)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
          fontFamily: 'var(--font-mono)', lineHeight: 1.5,
        }}>
          Phishing campaigns are available on <strong>pentest</strong> and <strong>red&nbsp;team</strong> engagements
          only. Switch the engagement type above to enable.
        </div>
      </div>
    );
  }

  const set = (k: keyof PhishingConfig, v: unknown) => onChange({ ...value, [k]: v });
  const artifactsComplete =
    !!value.authorized && REQUIRED.every(f => String((value as Record<string, unknown>)[f.key] ?? '').trim());
  const campaigns = value.campaigns ?? [];

  async function handleLaunch() {
    if (!engagementId || !campaignName.trim()) return;
    setBusy(true);
    try {
      const created = await launchPhishingCampaign(engagementId, campaignName.trim());
      onCampaigns([...campaigns, created]);
      setCampaignName('');
      toast.success(`Campaign launched (GoPhish #${created.gophish_id ?? '?'})`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally { setBusy(false); }
  }

  async function handleSync() {
    if (!engagementId) return;
    setBusy(true);
    try {
      const res = await syncPhishingResults(engagementId);
      onCampaigns(res.campaigns);
      toast.success(`Synced ${res.synced} campaign${res.synced === 1 ? '' : 's'}`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally { setBusy(false); }
  }

  return (
    <div>
      <div style={{ ...labelStyle, display: 'flex', alignItems: 'center', gap: 6 }}>
        Phishing Campaign
        <span style={{ color: 'var(--purple-bright)', fontWeight: 400, textTransform: 'none', letterSpacing: 0 }}>
          authorization required
        </span>
      </div>

      {/* Authorization gate — a campaign cannot exist without these on the record. */}
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, cursor: 'pointer', fontSize: 'var(--text-base)' }}>
        <input type="checkbox" checked={!!value.authorized}
          onChange={e => set('authorized', e.target.checked)} style={{ width: 'auto' }} />
        This phishing engagement is authorized (SOW + signed rules of engagement on file)
      </label>

      {value.authorized && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 12 }}>
          {REQUIRED.map(f => (
            <div className="form-group" style={{ margin: 0 }} key={f.key}>
              <label style={{ fontSize: 'var(--text-sm)' }}>{f.label} *</label>
              <input
                value={String((value as Record<string, unknown>)[f.key] ?? '')}
                onChange={e => set(f.key as keyof PhishingConfig, e.target.value)}
                placeholder={f.placeholder}
                style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}
              />
            </div>
          ))}
        </div>
      )}

      {/* Campaign launcher — only once authorized + artifacts present + engagement saved. */}
      {artifactsComplete && (
        engagementId ? (
          <div style={{ borderTop: '1px solid var(--border)', paddingTop: 12 }}>
            <div style={{ display: 'flex', gap: 8, marginBottom: 10 }}>
              <input value={campaignName} onChange={e => setCampaignName(e.target.value)}
                placeholder="Campaign name (e.g. Q3 awareness)" disabled={busy}
                style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }} />
              <Button variant="primary" size="sm" onClick={handleLaunch}
                disabled={busy || !campaignName.trim()}>Launch</Button>
              {campaigns.length > 0 && (
                <Button size="sm" onClick={handleSync} disabled={busy}>Sync</Button>
              )}
            </div>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 10 }}>
              Operator supplies the approved template/landing page in GoPhish; Hannibal launches it and tracks metrics.
              Requires GoPhish configured (GOPHISH_BASE_URL + GOPHISH_API_KEY).
            </div>

            {campaigns.map(c => {
              const m = c.metrics ?? {};
              return (
                <div key={c.id} style={{
                  padding: '8px 10px', marginBottom: 6, borderRadius: 6,
                  background: 'var(--bg-surface)', border: '1px solid var(--border)',
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-base)' }}>
                    <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', flex: 1 }}>{c.name}</span>
                    <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                      {c.status ?? 'launched'} · #{c.gophish_id ?? '?'}
                    </span>
                  </div>
                  <div style={{ display: 'flex', gap: 12, marginTop: 4, fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', flexWrap: 'wrap' }}>
                    <span>sent {m.sent ?? 0}</span>
                    <span>opened {m.opened ?? 0}</span>
                    <span style={{ color: 'var(--yellow)' }}>clicked {m.clicked ?? 0}</span>
                    <span style={{ color: 'var(--red, #ef4444)' }}>submitted {m.submitted_data ?? 0}</span>
                    <span style={{ color: 'var(--green)' }}>reported {m.reported ?? 0}</span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', borderTop: '1px solid var(--border)', paddingTop: 12 }}>
            Save the engagement to launch campaigns.
          </div>
        )
      )}
    </div>
  );
}
