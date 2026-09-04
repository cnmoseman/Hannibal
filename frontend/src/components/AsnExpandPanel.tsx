import { useState, type CSSProperties } from 'react';
import type { Engagement } from '../types';
import { asnExpand, applyScopeCandidates, type AsnExpandResult, type AsnGroup } from '../api';
import { toast } from '../toast';
import { Button } from './ui';

interface Props {
  engagement: Engagement | null;
}

const MONO = 'var(--font-mono)';
const SECTION: CSSProperties = {
  background: 'var(--bg-surface)', border: '1px solid var(--border)',
  borderRadius: 'var(--radius-sm)', padding: 'var(--space-3)',
};
const LABEL: CSSProperties = {
  fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--purple)',
  marginBottom: 'var(--space-2)', letterSpacing: '0.08em',
};

// Prefill the keyword box from the engagement name — the same tokens the backend would derive.
function _seedKeywords(name: string): string {
  return Array.from(new Set(
    (name || '').split(/[^a-zA-Z0-9]+/).map(t => t.trim().toLowerCase()).filter(t => t.length >= 3),
  )).join(', ');
}

function Badge({ text, color }: { text: string; color: string }) {
  return (
    <span style={{
      fontFamily: MONO, fontSize: 'var(--text-2xs)', letterSpacing: '0.06em', padding: '2px 6px',
      borderRadius: 4, color, whiteSpace: 'nowrap',
      background: `color-mix(in srgb, ${color} 12%, transparent)`,
      border: `1px solid color-mix(in srgb, ${color} 40%, transparent)`,
    }}>{text}</span>
  );
}

export function AsnExpandPanel({ engagement }: Props) {
  const [keywords, setKeywords] = useState(() => _seedKeywords(engagement?.name || ''));
  const [loading, setLoading] = useState(false);
  const [busyCidr, setBusyCidr] = useState<string | null>(null);
  const [result, setResult] = useState<AsnExpandResult | null>(null);
  // Locally-tracked scope membership so a row re-badges instantly after Add/Deny (kept in
  // sync with the server response) without a full re-expand.
  const [inScope, setInScope] = useState<Set<string>>(new Set());
  const [denied, setDenied] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(new Set());

  if (!engagement) return <div className="empty-state">Select an engagement first</div>;
  const eid = engagement.id;

  async function runExpand() {
    setLoading(true);
    try {
      const kws = keywords.split(',').map(k => k.trim()).filter(Boolean);
      const r = await asnExpand(eid, kws.length ? kws : undefined);
      setResult(r);
      setInScope(new Set(r.existing_cidrs));
      setDenied(new Set(r.existing_deny));
      setSelected(new Set());
      const n = r.candidates.length;
      toast.success(n ? `${n} candidate range${n === 1 ? '' : 's'} across ${r.asns.length} AS` : 'No candidate ranges matched — try broader keywords');
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'ASN expand failed');
    } finally {
      setLoading(false);
    }
  }

  async function apply(add: string[], deny: string[]) {
    const one = add[0] || deny[0] || null;
    setBusyCidr(one);
    try {
      const s = await applyScopeCandidates(eid, { add, deny });
      setInScope(new Set(s.cidrs));
      setDenied(new Set(s.out_of_scope));
      setSelected(prev => {
        const next = new Set(prev);
        [...add, ...deny].forEach(c => next.delete(c));
        return next;
      });
      if (add.length) toast.success(`Added ${add.length} range${add.length === 1 ? '' : 's'} to scope`);
      else if (deny.length) toast.success(`Denied ${deny.length} range${deny.length === 1 ? '' : 's'}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Scope update failed');
    } finally {
      setBusyCidr(null);
    }
  }

  function toggleSel(cidr: string) {
    setSelected(prev => {
      const next = new Set(prev);
      if (next.has(cidr)) next.delete(cidr); else next.add(cidr);
      return next;
    });
  }

  // Candidates the operator has ticked that are not already scoped/denied — the batch cohort.
  const batch = result
    ? result.candidates.map(c => c.cidr).filter(c => selected.has(c) && !inScope.has(c) && !denied.has(c))
    : [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
      <div style={SECTION}>
        <div style={LABEL}>ASN SCOPE EXPANSION</div>
        <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.5, margin: '0 0 var(--space-3)' }}>
          Take the public IPs already known for this engagement, find the ASes routing them, keep the
          ones whose org matches your keywords (shared hosting / CDN is always dropped), and expand each
          to its announced prefixes — turning a handful of IPs into candidate scope ranges.
          <br />
          <strong style={{ color: 'var(--yellow)' }}>Review only — nothing is scoped until you click Add.</strong>
        </p>
        <div style={{ display: 'flex', gap: 'var(--space-2)', alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            value={keywords}
            onChange={e => setKeywords(e.target.value)}
            placeholder="org keywords, comma-separated (e.g. acme, contoso)"
            style={{
              flex: 1, minWidth: 240, fontFamily: MONO, fontSize: 'var(--text-sm)',
              padding: 'var(--space-2)', background: 'var(--bg-black)',
              border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)',
              color: 'var(--text-primary)',
            }}
            onKeyDown={e => { if (e.key === 'Enter' && !loading) runExpand(); }}
          />
          <Button variant="primary" onClick={runExpand} disabled={loading}>
            {loading ? 'Expanding…' : 'Find candidate ranges'}
          </Button>
        </div>
        <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontFamily: MONO, marginTop: 'var(--space-2)' }}>
          Leave blank to derive keywords from the engagement name + scope domains. Passive — queries
          Team&nbsp;Cymru + RIPEstat by IP, never the target.
        </div>
      </div>

      {result && (
        <>
          {batch.length > 0 && (
            <div style={{ ...SECTION, display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
              <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
                {batch.length} range{batch.length === 1 ? '' : 's'} selected
              </span>
              <Button variant="success" size="sm" disabled={busyCidr !== null}
                onClick={() => apply(batch, [])}>Add selected to scope</Button>
            </div>
          )}

          {result.known_ips.length > 0 && (
            <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontFamily: MONO }}>
              Seeded from {result.known_ips.length} known IP{result.known_ips.length === 1 ? '' : 's'} ·
              keywords: {result.keywords.join(', ') || '(none)'}
            </div>
          )}

          {result.asns.length === 0 && (
            <div style={{ ...SECTION, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', fontFamily: MONO }}>
              No keyword-matching ASes expanded. See skipped / unmatched below for why.
            </div>
          )}

          {result.asns.map(g => (
            <AsnGroupCard
              key={g.asn} group={g} inScope={inScope} denied={denied}
              selected={selected} busyCidr={busyCidr}
              onToggle={toggleSel}
              onAdd={cidr => apply([cidr], [])}
              onDeny={cidr => apply([], [cidr])}
            />
          ))}

          {result.skipped_cdn.length > 0 && (
            <div style={SECTION}>
              <div style={{ ...LABEL, color: 'var(--text-muted)' }}>
                SKIPPED — SHARED HOSTING / CDN ({result.skipped_cdn.length})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)' }}>
                {result.skipped_cdn.map(s => (
                  <span key={s.asn} style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>
                    AS{s.asn} · {s.org || 'unknown'}
                  </span>
                ))}
              </div>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginTop: 'var(--space-2)' }}>
                Never expanded — one customer IP behind shared infra would pull in thousands of ranges you don't own.
              </div>
            </div>
          )}

          {result.unmatched.length > 0 && (
            <div style={SECTION}>
              <div style={{ ...LABEL, color: 'var(--text-muted)' }}>
                NOT MATCHED — NO KEYWORD HIT ({result.unmatched.length})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)' }}>
                {result.unmatched.map(s => (
                  <span key={s.asn} style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>
                    AS{s.asn} · {s.org || 'unknown'}
                  </span>
                ))}
              </div>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginTop: 'var(--space-2)' }}>
                Routed by a known IP but the org didn't match your keywords — add a keyword to include these.
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function AsnGroupCard({
  group, inScope, denied, selected, busyCidr, onToggle, onAdd, onDeny,
}: {
  group: AsnGroup;
  inScope: Set<string>;
  denied: Set<string>;
  selected: Set<string>;
  busyCidr: string | null;
  onToggle: (cidr: string) => void;
  onAdd: (cidr: string) => void;
  onDeny: (cidr: string) => void;
}) {
  return (
    <div style={SECTION}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-2)', flexWrap: 'wrap', marginBottom: 'var(--space-2)' }}>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)' }}>AS{group.asn}</span>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={group.org}>{group.org || 'unknown org'}</span>
        {group.cc && <span style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>{group.cc}</span>}
        {group.matched_keyword && <Badge text={`matched "${group.matched_keyword}"`} color="var(--purple-bright)" />}
      </div>
      {group.source_ips.length > 0 && (
        <div style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', marginBottom: 'var(--space-2)' }}>
          from: {group.source_ips.join(', ')}
        </div>
      )}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
        {group.prefixes.length === 0 && (
          <span style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>no announced prefixes found</span>
        )}
        {group.prefixes.map(cidr => {
          const isIn = inScope.has(cidr);
          const isDeny = denied.has(cidr);
          const busy = busyCidr === cidr;
          return (
            <div key={cidr} style={{
              display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
              padding: '4px 6px', borderRadius: 'var(--radius-xs)', background: 'var(--bg-black)',
            }}>
              <input type="checkbox" checked={selected.has(cidr)} disabled={isIn || isDeny}
                onChange={() => onToggle(cidr)} aria-label={`select ${cidr}`} />
              <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-primary)', flex: 1 }}>{cidr}</span>
              {isIn && <Badge text="IN SCOPE" color="var(--green)" />}
              {isDeny && <Badge text="DENIED" color="var(--red)" />}
              {!isIn && !isDeny && (
                <>
                  <Button variant="success" size="sm" disabled={busy}
                    style={{ padding: '1px 8px', fontSize: 'var(--text-xs)' }}
                    onClick={() => onAdd(cidr)}>{busy ? '…' : 'Add'}</Button>
                  <Button variant="danger" size="sm" disabled={busy}
                    style={{ padding: '1px 8px', fontSize: 'var(--text-xs)' }}
                    onClick={() => onDeny(cidr)}>Deny</Button>
                </>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
