/**
 * Scope Expansion — passive IP→AS→prefix walk that surfaces candidate CIDRs for
 * operator review. Never auto-writes: the operator ticks the ones they trust and
 * an explicit "Add to scope" PATCH merges them into engagement.scope.cidrs.
 *
 * Backend: POST /api/asn/expand-scope (Team Cymru → RIPEstat → ipverse → HE).
 */
import { useState, type CSSProperties } from 'react';
import type { Engagement } from '../types';

interface Candidate {
  cidr: string;
  asn: string;
  org: string;
  matched_keyword: string;
}
interface ExpandResult {
  asns: { asn: string; org: string; cc: string; matched_keyword: string;
          source_ips: string[]; prefixes: string[]; }[];
  candidates: Candidate[];
  skipped_cdn: { asn: string; org: string; }[];
  unmatched: { asn: string; org: string; }[];
  keywords: string[];
  seed_ips: string[];
}

interface Props {
  engagement: Engagement | null;
  onScopeUpdated?: () => void;
}

const wrap: CSSProperties = {
  border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
  padding: 14, background: 'var(--bg-card)', display: 'flex',
  flexDirection: 'column', gap: 10,
};
const th: CSSProperties = {
  textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--border)',
  fontSize: 'var(--text-xs)', textTransform: 'uppercase', letterSpacing: '0.06em',
  color: 'var(--text-muted)', position: 'sticky', top: 0, background: 'var(--bg-card)',
};
const td: CSSProperties = {
  padding: '6px 8px', borderBottom: '1px solid var(--border)',
  fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)',
};

export function ScopeExpansionPanel({ engagement, onScopeUpdated }: Props) {
  const [keywords, setKeywords] = useState('');
  const [extraIps, setExtraIps] = useState('');
  const [result, setResult] = useState<ExpandResult | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [addMsg, setAddMsg] = useState<string | null>(null);

  if (!engagement) return null;

  const disabled = loading || !engagement.id;

  async function runExpand() {
    if (!engagement) return;
    setError(null); setAddMsg(null); setResult(null); setSelected(new Set());
    setLoading(true);
    try {
      const body: Record<string, unknown> = { engagement_id: engagement.id };
      const kw = keywords.split(',').map(s => s.trim()).filter(Boolean);
      // Leaving blank = default keywords (derived from engagement name).
      // Explicit empty (`no filter` toggle) is a separate action; not exposed yet.
      if (keywords.trim()) body.keywords = kw;
      const extras = extraIps.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
      if (extras.length) body.extra_ips = extras;

      const r = await fetch('/api/asn/expand-scope', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      const data = (await r.json()) as ExpandResult;
      setResult(data);
      // Pre-tick every candidate; the operator is more likely to accept them all
      // than to accept none, and un-ticking is cheaper than ticking each one.
      setSelected(new Set(data.candidates.map(c => c.cidr)));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  function toggle(cidr: string) {
    setSelected(prev => {
      const next = new Set(prev);
      if (next.has(cidr)) next.delete(cidr); else next.add(cidr);
      return next;
    });
  }

  async function addToScope() {
    if (!engagement || selected.size === 0) return;
    setAddMsg(null); setError(null); setLoading(true);
    try {
      // Re-read the engagement's current scope right before merging: another writer
      // (a second operator, or the active-funnel scope path) may have added a CIDR
      // since this panel loaded, and a stale client-side snapshot would silently drop
      // it on the last-writer-wins PATCH below. Falls back to the in-memory copy.
      let existingCidrs: string[] = engagement.scope.cidrs || [];
      try {
        const cur = await fetch(`/api/engagements/${engagement.id}`);
        if (cur.ok) {
          const eng = await cur.json();
          if (Array.isArray(eng?.scope?.cidrs)) existingCidrs = eng.scope.cidrs;
        }
      } catch { /* keep the in-memory snapshot */ }
      const existing = new Set(existingCidrs);
      const merged = Array.from(existing);
      let added = 0;
      selected.forEach(c => { if (!existing.has(c)) { merged.push(c); added++; } });
      if (added === 0) {
        setAddMsg('All selected CIDRs were already in scope.');
        return;
      }
      const r = await fetch(`/api/engagements/${engagement.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope: { cidrs: merged } }),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      setAddMsg(`Added ${added} CIDR${added === 1 ? '' : 's'} to scope.`);
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  const numCandidates = result?.candidates.length ?? 0;

  return (
    <div style={wrap}>
      <div>
        <div style={{ fontSize: 'var(--text-base)', color: 'var(--bronze-bright)',
                      letterSpacing: '0.06em', fontWeight: 600 }}>
          Scope Expansion
        </div>
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 3 }}>
          Walks scope IPs to their owning ASes and returns the announced prefixes as review candidates.
          Passive (Team Cymru + RIPEstat + ipverse + HE). CDN/hosting orgs are skipped automatically.
        </div>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'flex-start' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, flex: '1 1 220px' }}>
          <label style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
                          letterSpacing: '0.06em', textTransform: 'uppercase' }}>
            Keywords (blank = from engagement name)
          </label>
          <input value={keywords} onChange={e => setKeywords(e.target.value)}
                 placeholder="acme, test, corp"
                 style={{ padding: '6px 8px', fontFamily: 'var(--font-mono)',
                          fontSize: 'var(--text-sm)', background: 'var(--bg-black)',
                          color: 'var(--text-primary)', border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-xs)' }} />
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, flex: '1 1 220px' }}>
          <label style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
                          letterSpacing: '0.06em', textTransform: 'uppercase' }}>
            Extra IPs (optional)
          </label>
          <input value={extraIps} onChange={e => setExtraIps(e.target.value)}
                 placeholder="1.2.3.4, 5.6.7.8"
                 style={{ padding: '6px 8px', fontFamily: 'var(--font-mono)',
                          fontSize: 'var(--text-sm)', background: 'var(--bg-black)',
                          color: 'var(--text-primary)', border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-xs)' }} />
        </div>
        <button onClick={runExpand} disabled={disabled}
                style={{ padding: '6px 14px', alignSelf: 'flex-end',
                         background: disabled ? 'var(--bg-black)' : 'var(--bronze)',
                         color: disabled ? 'var(--text-muted)' : '#fff',
                         border: `1px solid ${disabled ? 'var(--border)' : 'var(--bronze)'}`,
                         borderRadius: 'var(--radius-xs)',
                         cursor: disabled ? 'not-allowed' : 'pointer',
                         fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}>
          {loading ? 'Expanding…' : 'Expand'}
        </button>
      </div>

      {error && (
        <div style={{ color: 'var(--sev-high)', fontSize: 'var(--text-sm)',
                      fontFamily: 'var(--font-mono)' }}>
          {error}
        </div>
      )}

      {result && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)',
                        fontFamily: 'var(--font-mono)' }}>
            {numCandidates} candidate{numCandidates === 1 ? '' : 's'} from{' '}
            {result.asns.length} matched AS{result.asns.length === 1 ? '' : 'es'}
            {' · '}{result.skipped_cdn.length} CDN skipped
            {' · '}{result.unmatched.length} unmatched
            {' · '}keywords: {result.keywords.length ? result.keywords.join(', ') : '(none)'}
          </div>

          {numCandidates > 0 && (
            <>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={() => setSelected(new Set(result.candidates.map(c => c.cidr)))}
                        style={{ padding: '3px 10px', fontSize: 'var(--text-xs)',
                                 background: 'var(--bg-black)', color: 'var(--text-muted)',
                                 border: '1px solid var(--border)',
                                 borderRadius: 'var(--radius-xs)', cursor: 'pointer' }}>
                  Select all
                </button>
                <button onClick={() => setSelected(new Set())}
                        style={{ padding: '3px 10px', fontSize: 'var(--text-xs)',
                                 background: 'var(--bg-black)', color: 'var(--text-muted)',
                                 border: '1px solid var(--border)',
                                 borderRadius: 'var(--radius-xs)', cursor: 'pointer' }}>
                  Clear
                </button>
                <div style={{ flex: 1 }} />
                <button onClick={addToScope} disabled={disabled || selected.size === 0}
                        style={{ padding: '3px 12px', fontSize: 'var(--text-xs)',
                                 background: selected.size ? 'var(--bronze)' : 'var(--bg-black)',
                                 color: selected.size ? '#fff' : 'var(--text-muted)',
                                 border: `1px solid ${selected.size ? 'var(--bronze)' : 'var(--border)'}`,
                                 borderRadius: 'var(--radius-xs)',
                                 cursor: (disabled || !selected.size) ? 'not-allowed' : 'pointer' }}>
                  Add {selected.size} to scope
                </button>
              </div>

              <div style={{ maxHeight: 320, overflowY: 'auto',
                            border: '1px solid var(--border)',
                            borderRadius: 'var(--radius-xs)' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr>
                      <th style={{ ...th, width: 26 }} />
                      <th style={th}>CIDR</th>
                      <th style={th}>ASN</th>
                      <th style={th}>Org</th>
                      <th style={th}>Matched</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.candidates.map(c => (
                      <tr key={c.cidr}>
                        <td style={td}>
                          <input type="checkbox" checked={selected.has(c.cidr)}
                                 onChange={() => toggle(c.cidr)} />
                        </td>
                        <td style={td}>{c.cidr}</td>
                        <td style={td}>AS{c.asn}</td>
                        <td style={td}>{c.org}</td>
                        <td style={{ ...td, color: 'var(--text-muted)' }}>{c.matched_keyword}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {numCandidates === 0 && result.seed_ips.length === 0 && (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
                          fontStyle: 'italic' }}>
              No public IPs in this engagement's scope. Add some IPs or use "Extra IPs" above.
            </div>
          )}
          {numCandidates === 0 && result.seed_ips.length > 0 && (
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)',
                          fontStyle: 'italic' }}>
              No matches. Try different keywords, or leave the keywords blank and expand every
              non-CDN AS by editing the search terms.
            </div>
          )}
        </div>
      )}

      {addMsg && (
        <div style={{ color: 'var(--bronze-bright)', fontSize: 'var(--text-sm)',
                      fontFamily: 'var(--font-mono)' }}>
          {addMsg}
        </div>
      )}
    </div>
  );
}
