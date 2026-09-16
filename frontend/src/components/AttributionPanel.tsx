import { useState, useEffect, useRef, type ChangeEvent, type CSSProperties } from 'react';
import type { Engagement } from '../types';
import { runAttribution, verifyManyOwnership,
         type AttrCandidate, type AttrAsnCandidate, type Cluster } from '../api';
import { Badge, Button, Chevron, Input, Textarea, Toggle } from './ui';
import { safeHref } from '../safeUrl';

interface Props {
  engagement: Engagement | null;
}

const MONO = 'var(--font-mono)';

const VERDICT: Record<string, { label: string; color: string }> = {
  verified: { label: 'VERIFIED', color: 'var(--green)' },
  needs_review: { label: 'NEEDS REVIEW', color: 'var(--yellow)' },
  no_match: { label: 'NO MATCH', color: 'var(--text-muted)' },
};

// Friendly labels for the keyless-discovery provenance sources (attribution_discover.py).
// These are weight-0.0 signals explaining WHY a candidate surfaced — they never sway a verdict.
const SOURCE_LABEL: Record<string, string> = {
  disco_cert_san: 'shared cert',
  disco_same_ns: 'shared NS',
  disco_asn: 'ASN co-tenant',
  disco_favicon: 'favicon',
};

function VerdictBadge({ v }: { v: string }) {
  const d = VERDICT[v] ?? { label: v.toUpperCase(), color: 'var(--text-muted)' };
  return <Badge color={d.color}>{d.label}</Badge>;
}

function CandidateRow({ c, onSeed }: { c: AttrCandidate; onSeed: (d: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ borderBottom: '1px solid var(--border)', padding: '8px 4px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <VerdictBadge v={c.verdict} />
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)', flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={c.domain}>{c.domain}</span>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{c.score.toFixed(2)}</span>
        {c.signals.length > 0 && (
          <Button variant="secondary" size="sm" style={{ padding: '1px 7px', fontSize: 'var(--text-xs)' }}
            onClick={() => setOpen(o => !o)}><Chevron open={open} /> {c.signals.length} sig</Button>
        )}
        <Button variant="secondary" size="sm" style={{ padding: '1px 7px', fontSize: 'var(--text-xs)' }}
          title="Add this domain to the seed box for a follow-up hop (never touches engagement scope)"
          onClick={() => onSeed(c.domain)}>+ seed</Button>
      </div>
      {c.ai && (
        <div style={{ marginTop: 4, marginLeft: 4, display: 'flex', flexDirection: 'column', gap: 3 }}
          title="AI judge verdict: the deciding call, researched on the live web from passive registry / CT / IP-intel sources. The deterministic rules are shown for comparison.">
          <div style={{ fontSize: 'var(--text-sm)', lineHeight: 1.5, color: 'var(--bronze-bright)',
            display: 'flex', gap: 6, alignItems: 'baseline', flexWrap: 'wrap' }}>
            <span style={{ fontFamily: MONO, whiteSpace: 'nowrap' }}>✦ AI: {c.ai.verdict}</span>
            <span style={{ color: 'var(--text-muted)' }}>{Math.round((c.ai.confidence ?? 0) * 100)}%</span>
            {c.ai.reason && <span style={{ color: 'var(--text-secondary)' }}>· {c.ai.reason}</span>}
            {c.ai.rule_verdict && (
              <span style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>
                rules: {c.ai.rule_verdict.replace('_', ' ')}
              </span>
            )}
          </div>
          {c.ai.sources && c.ai.sources.length > 0 && (
            <div style={{ marginLeft: 4, display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {c.ai.sources.map((s, i) => (
                <a key={i} href={safeHref(s)} target="_blank" rel="noreferrer"
                  style={{ fontFamily: MONO, fontSize: 'var(--text-2xs)', color: 'var(--text-muted)',
                    textDecoration: 'none', maxWidth: 260, overflow: 'hidden',
                    textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                  title={s}>↗ {s.replace(/^https?:\/\//, '')}</a>
              ))}
            </div>
          )}
        </div>
      )}
      {open && (
        <div style={{ marginTop: 6, marginLeft: 4, display: 'flex', flexDirection: 'column', gap: 4 }}>
          {c.signals.map((s, i) => (
            <div key={i} style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <span style={{ fontFamily: MONO, color: 'var(--text-muted)' }}>[{SOURCE_LABEL[s.source] ?? s.source}]</span> {s.evidence}
              {s.source_server && (
                <span style={{ fontFamily: MONO, color: 'var(--text-muted)' }}> · via {s.source_server}</span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// Full-word family labels — the chip carries meaning in TEXT, never by colour alone.
const FAMILY_LABEL: Record<string, string> = {
  ns: 'nameserver', asn: 'ASN', cert: 'certificate',
};

function ClusterSignalChip({ s }: { s: { family: string; value: string } }) {
  const fam = FAMILY_LABEL[s.family] ?? s.family;
  return (
    <span style={{
      fontFamily: MONO, fontSize: 'var(--text-xs)', padding: '2px 7px', borderRadius: 4,
      color: 'var(--text-secondary)', whiteSpace: 'nowrap',
      background: 'color-mix(in srgb, var(--orange) 10%, transparent)',
      border: '1px solid color-mix(in srgb, var(--orange) 34%, transparent)',
    }} title={`Shared ${fam}: ${s.value}`}>
      <span style={{ color: 'var(--orange)' }}>{fam}</span>
      <span style={{ color: 'var(--text-muted)' }}> · </span>{s.value}
    </span>
  );
}

// Display-only grouping of candidates that share infrastructure. It says "these look like one
// estate" — it is NOT a scope action and never adds anything to the engagement.
function ClusterCard({ c }: { c: Cluster }) {
  const pct = Math.round((c.confidence ?? 0) * 100);
  return (
    <div style={{ borderBottom: '1px solid var(--border)', padding: '10px 4px',
      display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' }}>
        {c.members.map((m, i) => (
          <span key={m} style={{ fontFamily: MONO, fontSize: 'var(--text-md)', color: 'var(--text-primary)' }}>
            {m}{i < c.members.length - 1 && <span style={{ color: 'var(--text-muted)' }}> ·</span>}
          </span>
        ))}
        <span style={{ flex: 1 }} />
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}
          title="Grouping confidence: how strongly these domains share infrastructure.">
          {pct}% match
        </span>
      </div>
      {/* thin confidence bar (the % text above carries the meaning; the bar is decorative) */}
      <div style={{ height: 3, borderRadius: 2, background: 'var(--border)', overflow: 'hidden' }}>
        <div style={{ height: '100%', width: `${pct}%`, background: 'var(--orange)' }} />
      </div>
      {c.shared.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {c.shared.map((s, i) => <ClusterSignalChip key={i} s={s} />)}
        </div>
      )}
    </div>
  );
}

function ClusterSection({ clusters }: { clusters: Cluster[] }) {
  if (clusters.length === 0) return null;
  return (
    <div>
      <label className="eyebrow" style={{ marginBottom: 4, display: 'block' }}>
        Related clusters
      </label>
      <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', lineHeight: 1.6, marginBottom: 6 }}>
        Candidates that share infrastructure. They <b>look like one estate</b>. Grouping is for
        review only; nothing here has been added to scope.
      </div>
      <div style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '4px 10px' }}>
        {clusters.map((c, i) => <ClusterCard key={i} c={c} />)}
      </div>
    </div>
  );
}

// Per-engagement panel state, kept at MODULE scope so it survives the panel unmounting when
// the operator switches OSINT sub-tabs (ATTRIB is conditionally rendered, so its useState is
// otherwise wiped every time you leave and return). Transient run flags aren't persisted.
interface AttribState {
  owner: string; seeds: string; vDomains: string; useAi: boolean; ptrSweep: boolean;
  candidates: AttrCandidate[]; vResults: AttrCandidate[]; info: string[]; vError: string;
  clusters: Cluster[]; vClusters: Cluster[]; asnCandidates: AttrAsnCandidate[];
}
const ATTRIB_STORE = new Map<string, AttribState>();
const seedsFromScope = (e: Engagement | null) => (e?.scope?.domains ?? []).join('\n');

export function AttributionPanel({ engagement }: Props) {
  const engId = engagement?.id ?? '';
  const saved = ATTRIB_STORE.get(engId);            // restore prior work for this engagement
  const [owner, setOwner] = useState(saved?.owner ?? '');
  const [seeds, setSeeds] = useState(saved?.seeds ?? seedsFromScope(engagement));
  const [useAi, setUseAi] = useState(saved?.useAi ?? false);
  const [ptrSweep, setPtrSweep] = useState(saved?.ptrSweep ?? false);
  const [running, setRunning] = useState(false);
  const [info, setInfo] = useState<string[]>(saved?.info ?? []);
  const [candidates, setCandidates] = useState<AttrCandidate[]>(saved?.candidates ?? []);
  const [clusters, setClusters] = useState<Cluster[]>(saved?.clusters ?? []);
  const [asnCandidates, setAsnCandidates] =
    useState<AttrAsnCandidate[]>(saved?.asnCandidates ?? []);
  const cancelRef = useRef<(() => void) | null>(null);

  // verify a list (paste or upload a .txt)
  const [vDomains, setVDomains] = useState(saved?.vDomains ?? '');
  const [vResults, setVResults] = useState<AttrCandidate[]>(saved?.vResults ?? []);
  const [vClusters, setVClusters] = useState<Cluster[]>(saved?.vClusters ?? []);
  const [vBusy, setVBusy] = useState(false);
  const [vError, setVError] = useState(saved?.vError ?? '');
  const vCancelRef = useRef<(() => void) | null>(null);

  // Which engagement the current state belongs to — so persistence keys correctly across a
  // switch (state still holds the OUTGOING values until the restore effect below runs).
  const stateEngRef = useRef(engId);
  const snapRef = useRef<AttribState>();
  snapRef.current = { owner, seeds, vDomains, useAi, ptrSweep, candidates, vResults,
                      info, vError, clusters, vClusters, asnCandidates };

  // Persist on every meaningful change, under the engagement the state belongs to.
  useEffect(() => {
    if (stateEngRef.current) ATTRIB_STORE.set(stateEngRef.current, snapRef.current!);
  }, [owner, seeds, vDomains, useAi, ptrSweep, candidates, vResults, info, vError,
      clusters, vClusters, asnCandidates]);

  // Engagement switched while mounted: restore that engagement's saved work (or a clean slate
  // seeded from its scope). First mount is skipped — useState already lazy-restored above.
  useEffect(() => {
    if (stateEngRef.current === engId) return;
    const s = ATTRIB_STORE.get(engId);
    setOwner(s?.owner ?? '');
    setSeeds(s?.seeds ?? seedsFromScope(engagement));
    setUseAi(s?.useAi ?? false);
    setPtrSweep(s?.ptrSweep ?? false);
    setInfo(s?.info ?? []);
    setCandidates(s?.candidates ?? []);
    setClusters(s?.clusters ?? []);
    setAsnCandidates(s?.asnCandidates ?? []);
    setVDomains(s?.vDomains ?? '');
    setVResults(s?.vResults ?? []);
    setVClusters(s?.vClusters ?? []);
    setVError(s?.vError ?? '');
    setRunning(false); setVBusy(false);
    stateEngRef.current = engId;
  }, [engId]);                                        // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => {
    cancelRef.current?.(); vCancelRef.current?.();
    if (stateEngRef.current && snapRef.current) ATTRIB_STORE.set(stateEngRef.current, snapRef.current);
  }, []);

  const seedList = () => seeds.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);

  function run() {
    if (running) { cancelRef.current?.(); setRunning(false); return; }
    setCandidates([]);
    setClusters([]);
    setAsnCandidates([]);
    setInfo([]);
    setRunning(true);
    const byDomain = new Map<string, AttrCandidate>();
    const byAsn = new Map<string, AttrAsnCandidate>();
    cancelRef.current = runAttribution(
      { owner: owner.trim(), seeds: seedList(), engagement_id: engagement?.id,
        ai: useAi, ptr_sweep: ptrSweep },
      ev => {
        const t = ev.type as string;
        if (t === 'info') setInfo(prev => [...prev, ev.message as string]);
        else if (t === 'error') { setInfo(prev => [...prev, `Error: ${ev.error}`]); setRunning(false); }
        else if (t === 'candidate') {
          const c = ev as unknown as AttrCandidate;
          byDomain.set(c.domain, c);
          setCandidates([...byDomain.values()]);
        } else if (t === 'asn_candidate') {
          const a = ev as unknown as AttrAsnCandidate;
          if (a.asn && !byAsn.has(a.asn)) {
            byAsn.set(a.asn, a);
            setAsnCandidates([...byAsn.values()]);
          }
        } else if (t === 'ranking') {
          setCandidates((ev.candidates as AttrCandidate[]) ?? [...byDomain.values()]);
        } else if (t === 'cluster') {
          setClusters((ev.clusters as Cluster[]) ?? []);
        } else if (t === 'done') setRunning(false);
      },
    );
  }

  const domainList = () => vDomains.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);

  function verifyList() {
    if (vBusy) { vCancelRef.current?.(); setVBusy(false); return; }
    const list = domainList();
    if (!list.length) return;
    setVBusy(true); setVError(''); setVResults([]); setVClusters([]);
    const byDomain = new Map<string, AttrCandidate>();
    vCancelRef.current = verifyManyOwnership(
      { candidates: list, owner: owner.trim(), owned_domains: seedList(),
        engagement_id: engagement?.id, ai: useAi },
      ev => {
        const t = ev.type as string;
        if (t === 'error') { setVError(String(ev.error)); setVBusy(false); }
        else if (t === 'candidate') {
          const c = ev as unknown as AttrCandidate;
          byDomain.set(c.domain, c);
          setVResults([...byDomain.values()]);
        } else if (t === 'ranking') {
          setVResults((ev.candidates as AttrCandidate[]) ?? [...byDomain.values()]);
        } else if (t === 'cluster') {
          setVClusters((ev.clusters as Cluster[]) ?? []);
        } else if (t === 'done') setVBusy(false);
      },
    );
  }

  function onUpload(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (f) f.text().then(txt => setVDomains(prev => (prev.trim() ? prev + '\n' : '') + txt));
    e.target.value = '';                       // allow re-uploading the same file
  }

  // "+ seed" on a result row appends the domain to the seed box for a follow-up hop.
  const onSeed = (d: string) =>
    setSeeds(s => (s.split(/\s+/).includes(d) ? s : `${s}\n${d}`.trim()));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', lineHeight: 1.6 }}>
        Turn a company name and/or a known domain into other domains they likely own, each
        verified against its own registration. Output is <b>candidates for review</b>. It
        never changes the engagement scope.
      </div>

      {/* identity inputs */}
      <Input label="Company / owner name" value={owner} onChange={e => setOwner(e.target.value)}
        placeholder="Test Inc." style={{ width: '100%' }} />
      <Textarea label="Seed domain(s), one per line" value={seeds} onChange={e => setSeeds(e.target.value)}
        rows={2} placeholder="test.com" style={{ width: '100%' }} />

      {/* candidate list to verify (paste or upload) */}
      <Textarea label="Verify domains against the owner above" value={vDomains}
        onChange={e => setVDomains(e.target.value)} rows={3}
        placeholder={'hello.com\nexample.net\n…  (paste one per line, or upload a .txt)'}
        style={{ width: '100%' }} />

      {/* one action bar: discover, verify, AI toggle, upload */}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <Button variant={running ? 'danger' : 'primary'} onClick={run}
          disabled={!running && !owner.trim() && seedList().length === 0}>
          {running ? 'Stop' : 'Discover + verify'}
        </Button>
        <Button variant={vBusy ? 'danger' : 'primary'} onClick={verifyList}
          disabled={!vBusy && !vDomains.trim()}>
          {vBusy ? 'Halt' : `Verify${domainList().length ? ` ${domainList().length}` : ''}`}
        </Button>
        <Toggle checked={useAi} onChange={setUseAi} label={<>✦ AI judge {useAi ? "(primary + web)" : ""}</>} />
        <Toggle checked={ptrSweep} onChange={setPtrSweep} label={<>↻ PTR-sweep ASes {ptrSweep ? "(discovery)" : ""}</>} />
        <label className="btn-secondary" style={{ cursor: 'pointer', display: 'inline-flex', alignItems: 'center' }}>
          Upload .txt
          <input type="file" accept=".txt,.csv,.list" onChange={onUpload} style={{ display: 'none' }} />
        </label>
      </div>

      {vError && <div style={{ fontSize: 'var(--text-sm)', color: 'var(--red)' }}>{vError}</div>}

      {info.length > 0 && (
        <div style={{ fontSize: 'var(--text-sm)', fontFamily: MONO, color: 'var(--text-muted)', lineHeight: 1.6 }}>
          {info.map((m, i) => <div key={i}>{m}</div>)}
        </div>
      )}

      {/* results — whichever action ran */}
      {vResults.length > 0 && (
        <div style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '4px 10px' }}>
          {vResults.map(c => (
            <CandidateRow key={c.domain} c={c} onSeed={onSeed} />
          ))}
        </div>
      )}
      <ClusterSection clusters={vClusters} />
      {asnCandidates.length > 0 && (
        <AsnCandidatesSection candidates={asnCandidates} />
      )}
      {candidates.length > 0 && (
        <div style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '4px 10px' }}>
          {candidates.map(c => (
            <CandidateRow key={c.domain} c={c} onSeed={onSeed} />
          ))}
        </div>
      )}
      <ClusterSection clusters={clusters} />
    </div>
  );
}


function AsnCandidatesSection({ candidates }: { candidates: AttrAsnCandidate[] }) {
  const strong = candidates.filter(a => a.match_quality === 'strong');
  const weak = candidates.filter(a => a.match_quality === 'weak');
  const th: CSSProperties = {
    textAlign: 'left', padding: '5px 8px', borderBottom: '1px solid var(--border)',
    fontSize: 'var(--text-2xs)', textTransform: 'uppercase', letterSpacing: '0.06em',
    color: 'var(--text-muted)', fontFamily: MONO,
  };
  const td: CSSProperties = {
    padding: '5px 8px', borderBottom: '1px solid var(--border)',
    fontSize: 'var(--text-sm)', fontFamily: MONO,
  };
  const row = (a: AttrAsnCandidate) => (
    <tr key={`${a.source}-${a.asn}`}>
      <td style={{ ...td, color: 'var(--bronze-bright)' }}>AS{a.asn}</td>
      <td style={td}>{a.as_name || '—'}</td>
      <td style={{ ...td, color: 'var(--text-secondary)', maxWidth: 260,
                   overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
          title={a.descr}>{a.descr || '—'}</td>
      <td style={{ ...td, color: 'var(--text-muted)' }}>{a.source}</td>
      <td style={{ ...td, color: 'var(--text-muted)' }}>{a.pivot_term}</td>
    </tr>
  );
  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 10 }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 6 }}>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)',
                       color: 'var(--bronze-bright)', letterSpacing: '0.06em' }}>
          AS CANDIDATES
        </span>
        <span style={{ fontFamily: MONO, fontSize: 'var(--text-xs)',
                       color: 'var(--text-muted)' }}
              title="aut-num objects whose registered org text matches the pivot term
(RIPE-DB with RADb/APNIC/ARIN/LACNIC/AFRINIC mirrors). Not scope — feed strong hits
into Scope Expansion (OSINT → Recon) to pull the AS's announced CIDRs.">
          {candidates.length} match{candidates.length === 1 ? '' : 'es'}
          {strong.length > 0 && ` · ${strong.length} strong`}
        </span>
      </div>
      <div style={{ maxHeight: 240, overflowY: 'auto',
                    border: '1px solid var(--border)', borderRadius: 4 }}>
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr>
              <th style={th}>ASN</th>
              <th style={th}>AS-name</th>
              <th style={th}>descr</th>
              <th style={th}>src</th>
              <th style={th}>pivot</th>
            </tr>
          </thead>
          <tbody>
            {strong.map(row)}
            {weak.length > 0 && (
              <tr><td colSpan={5} style={{ ...td, color: 'var(--text-muted)',
                                            fontStyle: 'italic',
                                            background: 'var(--bg-black)' }}>
                weak matches (org name not in as-name / descr / org-handle)
              </td></tr>
            )}
            {weak.map(row)}
          </tbody>
        </table>
      </div>
    </div>
  );
}
