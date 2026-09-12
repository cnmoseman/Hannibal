import { useState, useEffect, useRef, useMemo, useSyncExternalStore } from 'react';
import type { Engagement } from '../types';
import { fetchEngagements, createEngagement, updateEngagement, deleteEngagement, purgeEngagementData, fetchTools, generateEngagementMemory, tsGetConfig, tsGetDeconfliction, type CpConfig } from '../api';
import { PhishingCampaignSection } from './PhishingCampaignSection';
import type { PhishingConfig } from '../types';
import type { ToolStatus } from '../api';
import { AutoConfigFields, emptyAuto, autoFromConfig, autoToConfig, type AutoCfg, type AutoKind } from './AutoConfigFields';
import { toast } from '../toast';
import { copyText } from '../clipboard';
import {
  loadPinned, savePinned, loadArchived, saveArchived, loadOrder, saveOrder,
  loadTemplates, addTemplate, removeTemplate, type EngTemplate,
} from '../engagementMeta';
import { subscribeScans, scanningKey } from '../scanManager';
import { Button, Disclosure, Modal, Toggle } from './ui';

type SortKey = 'recent' | 'created' | 'name' | 'type' | 'manual';

/** Host portion of a Command Post base URL, for the calling card (falls back to the raw string). */
function hostOf(url: string): string {
  try { return new URL(url).host; } catch { return url; }
}

/** Slugified engagement id derived from a name — mirrors the backend _slugify_engagement_id
 *  (keep letters/digits, collapse other runs to '-', trim '-', case preserved). Used to show the
 *  Engagement ID row ONLY when the id has diverged from the current name (a rename, a duplicate-name
 *  '-2' suffix, or a uuid fallback) — the case where the id is non-obvious and worth surfacing. */
function slugEngagementId(name: string): string {
  return (name || '').trim().replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

/** Map an engagement type to the playbook/auto kind for the shared fields. */
export function autoKindFor(t: string): AutoKind {
  if (t === 'web_app') return 'webapp';
  if (t === 'vuln_assessment') return 'vulnscan';
  return 'pentest'; // pentest, red_team
}

interface Props {
  activeId: string | null;
  onSelect: (e: Engagement | null) => void;  // null clears the active engagement (e.g. after delete)
  onUpdate: (e: Engagement) => void;
  onCollapse?: () => void;                    // collapse the whole panel to its rail
}

const PHASES: { value: string; label: string }[] = [
  { value: 'osint', label: 'OSINT' },
  { value: 'scanning', label: 'Scanning' },
  { value: 'exploiting', label: 'Exploiting' },
  { value: 'report', label: 'Report' },
];

type EngagementType = 'red_team' | 'web_app' | 'pentest' | 'vuln_assessment';

const ENG_TYPES: { key: EngagementType; label: string; icon: string; desc: string }[] = [
  { key: 'web_app',         label: 'Web App Test',         icon: '⯠', desc: 'Web-app pentest · OWASP WSTG 4.2 · Top 10 · ASVS' },
  { key: 'pentest',         label: 'Penetration Test',     icon: '♅', desc: 'PTES · NIST SP 800-115 · authorized · time-boxed' },
  { key: 'vuln_assessment', label: 'Vulnerability Assessment', icon: '♃', desc: 'NIST SP 800-115 · CVSS v4.0 · non-exploitative' },
  { key: 'red_team',        label: 'Red Team',             icon: '☿', desc: 'ATT&CK emulation · TIBER-EU/CBEST · stealth kill-chain' },
];

// Category order is derived alphabetically from the tools that are actually present
// (see `categories` below), so a new backend category surfaces automatically.
const CAT_ICON: Record<string, string> = {
  "AI / LLM Testing":"⌬",
  "Information Gathering":"◎","Vulnerability Analysis":"⚠","Web Application Analysis":"⬡",
  "Database Assessment":"▣","Password Attacks":"⌘","Wireless Attacks":"⋈",
  "Reverse Engineering":"⟐","Exploitation Tools":"▸","Sniffing & Spoofing":"⇌",
  "Post Exploitation":"◈","Forensics":"⊡","Reporting":"≡","Social Engineering":"◉",
  "Network Utilities":"⊕","Cloud Penetration Testing":"☁","Other":"○",
};

function parseTarget(raw: string): { domain: string; ip: string; cidr: string } {
  const s = raw.trim().replace(/^https?:\/\//i, '').split('/')[0].split('?')[0];
  const hostOnly = s.split(':')[0];
  try {
    const parts = hostOnly.split('.');
    if (parts.length === 4 && parts.every(p => !isNaN(Number(p)))) return { domain: '', ip: hostOnly, cidr: '' };
  } catch {}
  if (hostOnly.includes('/')) return { domain: '', ip: '', cidr: hostOnly };
  return { domain: hostOnly, ip: '', cidr: '' };
}

// ─── Target input with pills ─────────────────────────────────────────────────
function TargetInput({ label, placeholder, items, onAdd, onRemove }: {
  label: string; placeholder: string;
  items: string[]; onAdd: (v: string) => void; onRemove: (v: string) => void;
}) {
  const [val, setVal] = useState('');
  function submit() {
    const v = val.trim();
    if (v && !items.includes(v)) { onAdd(v); setVal(''); }
  }
  return (
    <div style={{ marginBottom: 'var(--space-2-5)' }}>
      <div style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 'var(--space-1)', textTransform: 'uppercase' }}>{label}</div>
      <div style={{ display: 'flex', gap: 'var(--space-1-5)' }}>
        <input value={val} onChange={e => setVal(e.target.value)} placeholder={placeholder}
          style={{ flex: 1, fontSize: 'var(--text-base)' }}
          onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } }} />
        <Button variant="secondary" size="sm" onClick={submit} disabled={!val.trim()} style={{ fontSize: 'var(--text-sm)' }}>Add</Button>
      </div>
      {items.length > 0 && (
        <div data-nogreek style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 'var(--space-1-5)' }}>
          {items.map(item => (
            <span key={item} style={{
              display: 'inline-flex', alignItems: 'center', gap: 5,
              background: 'rgba(var(--purple-rgb),0.1)', border: '1px solid var(--purple-dim)',
              borderRadius: 'var(--radius-xs)', padding: '2px 7px',
              fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--purple-bright)',
            }}>
              {item}
              <button onClick={() => onRemove(item)}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, fontSize: 'var(--text-base)', lineHeight: 1 }}>✕</button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Category-grouped tools selector (matches ToolsPanel style) ───────────────
function ToolsSelector({ availableTools, selectedTools, onToggle, onToggleCategory }: {
  availableTools: ToolStatus[];
  selectedTools: Set<string>;
  onToggle: (name: string) => void;
  onToggleCategory: (cat: string, enabled: boolean) => void;
}) {
  const [openCategory, setOpenCategory] = useState<string | null>(null);
  const [toolsOpen, setToolsOpen] = useState(false);

  const grouped: Record<string, ToolStatus[]> = {};
  for (const t of availableTools) { (grouped[t.category] ??= []).push(t); }
  const categories = Object.keys(grouped).sort(
    (a, b) => (a === "Other" ? 1 : 0) - (b === "Other" ? 1 : 0) || a.localeCompare(b));
  const totalEnabled = availableTools.filter(t => selectedTools.has(t.name)).length;

  return (
    <div style={{ borderTop: '1px solid var(--border)', paddingTop: 0 }}>
      {/* Header row - click to expand/collapse entire tools section */}
      <Disclosure
        open={toolsOpen}
        onToggle={() => setToolsOpen(x => !x)}
        summaryStyle={{
          display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
          padding: '10px 0', userSelect: 'none',
        }}
        summary={<>
          <span style={{ fontSize: 'var(--text-sm)', color: 'var(--purple)' }}>{toolsOpen ? '▾' : '▸'}</span>
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em', flex: 1 }}>
            Tools
          </span>
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
            color: totalEnabled === availableTools.length ? 'var(--green)' : totalEnabled === 0 ? 'var(--text-muted)' : 'var(--yellow)' }}>
            {totalEnabled}/{availableTools.length} enabled
          </span>
        </>}
      >
        <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', overflow: 'hidden', marginBottom: 'var(--space-1)' }}>
          {/* Global all/none */}
          <div style={{ display: 'flex', gap: 'var(--space-1-5)', padding: '7px 10px', background: 'var(--bg-surface)', borderBottom: '1px solid var(--border)' }}>
            <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)' }}
              onClick={() => categories.forEach(c => onToggleCategory(c, true))}>Enable All</Button>
            <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)' }}
              onClick={() => categories.forEach(c => onToggleCategory(c, false))}>Disable All</Button>
          </div>

          {/* Categories */}
          <div data-nogreek style={{ maxHeight: 340, overflowY: 'auto' }}>
            {categories.map(cat => {
              const catTools = grouped[cat] ?? [];
              const enabledInCat = catTools.filter(t => selectedTools.has(t.name)).length;
              const isOpen = openCategory === cat;
              return (
                <div key={cat} style={{ borderBottom: '1px solid var(--border)' }}>
                  {/* Category header */}
                  <Disclosure
                    open={isOpen}
                    onToggle={() => setOpenCategory(isOpen ? null : cat)}
                    summaryStyle={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2-5)', padding: '9px 12px',
                             background: isOpen ? 'rgba(var(--purple-rgb),0.06)' : 'transparent' }}
                    summary={<>
                      <span style={{ color: isOpen ? 'var(--purple-bright)' : 'var(--text-muted)', fontSize: 'var(--text-md)', width: 16, textAlign: 'center', flexShrink: 0 }}>
                        {CAT_ICON[cat] ?? '○'}
                      </span>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: isOpen ? 'var(--text-primary)' : 'var(--text-secondary)', flex: 1 }}>
                        {cat}
                      </span>
                      <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)',
                        color: enabledInCat === catTools.length ? 'var(--green)' : enabledInCat === 0 ? 'var(--text-muted)' : 'var(--yellow)' }}>
                        {enabledInCat}/{catTools.length}
                      </span>
                      <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginLeft: 'var(--space-1)' }}>{isOpen ? '▾' : '▸'}</span>
                    </>}
                  >
                    {/* Tools inside category */}
                    <div style={{ background: 'var(--bg-black)', padding: 'var(--space-1) var(--space-2-5) var(--space-2) var(--space-2-5)' }}>
                      <div style={{ display: 'flex', gap: 'var(--space-1-5)', marginBottom: 'var(--space-1-5)', paddingLeft: 'var(--space-1)' }}>
                        <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)', padding: '2px 8px' }}
                          onClick={e => { e.stopPropagation(); onToggleCategory(cat, true); }}>Enable all</Button>
                        <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)', padding: '2px 8px' }}
                          onClick={e => { e.stopPropagation(); onToggleCategory(cat, false); }}>Disable all</Button>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                        {catTools.sort((a, b) => a.name.localeCompare(b.name)).map(tool => {
                          const isEnabled = selectedTools.has(tool.name);
                          return (
                            <div key={tool.name} style={{
                              display: 'flex', alignItems: 'flex-start', gap: 'var(--space-2)', padding: 'var(--space-1-5) var(--space-1-5)', borderRadius: 'var(--radius-xs)',
                              background: isEnabled ? 'rgba(var(--purple-rgb),0.07)' : 'var(--bg-surface)',
                              border: `1px solid ${isEnabled ? 'var(--purple-dim)' : 'var(--border)'}`,
                              opacity: isEnabled ? 1 : 0.6,
                            }}>
                              {/* Toggle switch */}
                              <Toggle
                                checked={isEnabled}
                                onChange={() => onToggle(tool.name)}
                                ariaLabel={`${tool.name}: ${isEnabled ? 'enabled' : 'disabled'}`}
                                style={{ marginTop: 1 }}
                              />
                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-1-5)', flexWrap: 'wrap', marginBottom: 1 }}>
                                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', color: 'var(--text-primary)', fontWeight: 600 }}>{tool.name}</span>
                                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', background: 'color-mix(in srgb, var(--text-primary) 9%, transparent)', padding: '1px 4px', borderRadius: 3 }}>{tool.binary}</span>
                                  {(() => {
                                    const hue = tool.engagement_type === 'passive' ? '#3b82f6' : '#ef4444';
                                    const label = tool.engagement_type === 'passive' ? 'Passive' : 'Active';
                                    return (
                                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', padding: '1px 5px', borderRadius: 3,
                                        background: `color-mix(in srgb, ${hue} 14%, transparent)`,
                                        border: `1px solid color-mix(in srgb, ${hue} 42%, transparent)`,
                                        color: `color-mix(in srgb, ${hue} 64%, var(--text-primary))` }}>{label}</span>
                                    );
                                  })()}
                                </div>
                                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>{tool.purpose}</div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </Disclosure>
                </div>
              );
            })}
          </div>
        </div>
      </Disclosure>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────
export function EngagementPanel({ activeId, onSelect, onUpdate, onCollapse }: Props) {
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [showModal, setShowModal] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  // The engagement's updated_at captured when the edit modal was OPENED — the optimistic-
  // concurrency token sent on save. Snapshotting at open (not at save) is what makes the 409
  // guard work: the engagements list auto-refreshes every 10s, so reading updated_at at save
  // time would pick up a concurrent change and mask exactly the conflict we want to catch.
  const [editBaseUpdatedAt, setEditBaseUpdatedAt] = useState<string | undefined>(undefined);
  // Calling-card Command Post section: the connection config (fetched once) and the operator
  // roster for the ACTIVE engagement, pulled from the CP deconfliction map on selection.
  const [cpConfig, setCpConfig] = useState<CpConfig | null>(null);
  // Roster for the active engagement's card. `forId` guards against rendering a stale roster on
  // the newly-selected engagement; `error` distinguishes a failed/unenrolled fetch from a genuinely
  // empty roster (never claim "no operators" on a failure). null = not yet resolved (Checking…).
  const [cpOps, setCpOps] = useState<{ forId: string; ops: string[]; connected: boolean; error: boolean } | null>(null);
  const [purgeConfirm, setPurgeConfirm] = useState(false);   // gate the irreversible data purge

  // Modal form state
  const [engType, setEngType] = useState<EngagementType>('pentest');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [brief, setBrief] = useState('');
  const [ips, setIps] = useState<string[]>([]);
  const [domains, setDomains] = useState<string[]>([]);
  const [cidrs, setCidrs] = useState<string[]>([]);
  const [phase, setPhase] = useState('osint');
  const [phishing, setPhishing] = useState<PhishingConfig>({});
  const [loading, setLoading] = useState(false);
  const [generatingMemory, setGeneratingMemory] = useState(false);
  const [memoryStatus, setMemoryStatus] = useState<string | null>(null);

  const isEdit = editingId !== null;

  // Shared auto-engagement config (interchangeable with the Hannibal tab)
  const [auto, setAuto] = useState<AutoCfg>(emptyAuto());

  // Tools selection
  const [availableTools, setAvailableTools] = useState<ToolStatus[]>([]);
  const [selectedTools, setSelectedTools] = useState<Set<string>>(new Set());

  // Batch 3: search / sort / pin / archive / templates
  const [query, setQuery] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('recent');
  const [pinned, setPinned] = useState<Set<string>>(loadPinned);
  const [archived, setArchived] = useState<Set<string>>(loadArchived);
  const [showArchived, setShowArchived] = useState(false);
  const [templates, setTemplates] = useState<EngTemplate[]>([]);   // loaded from the HC backend below
  const [tplMenuOpen, setTplMenuOpen] = useState(false);
  const [tplNameModal, setTplNameModal] = useState(false);   // in-app replacement for window.prompt
  const [tplNameInput, setTplNameInput] = useState('');
  // Templates now live on the HC backend (durable per operator box); load them once on mount.
  useEffect(() => { loadTemplates().then(setTemplates).catch(() => {}); }, []);
  // Calling-card Command Post section for the active engagement. Refetch the CONFIG on each
  // selection (the operator may have joined/left a CP in the Team tab while this stayed mounted),
  // then the OTHER operators on the engagement from the CP deconfliction map (self filtered out).
  // A failed/unenrolled fetch is flagged `error` (never rendered as "no operators"); `forId` ties
  // the result to the engagement it was fetched for so a stale roster can't paint on a new one.
  useEffect(() => {
    if (!activeId) { setCpOps(null); return; }
    const id = activeId;
    let cancelled = false;
    setCpOps(null);   // reset to Checking… so the previous engagement's roster never flashes
    (async () => {
      let cfg: CpConfig | null = null;
      try { cfg = await tsGetConfig(); } catch { cfg = null; }
      if (cancelled) return;
      setCpConfig(cfg);
      const connected = !!(cfg?.enabled && cfg.base_url);
      if (!connected) { setCpOps({ forId: id, ops: [], connected: false, error: false }); return; }
      try {
        const targets = await tsGetDeconfliction(id);
        if (cancelled) return;
        const self = cfg?.operator_id;
        const set = new Set<string>();
        targets.forEach(t => (t.operators ?? []).forEach(o => { if (o.operator && o.operator !== self) set.add(o.operator); }));
        setCpOps({ forId: id, ops: [...set].sort(), connected: true, error: false });
      } catch {
        if (!cancelled) setCpOps({ forId: id, ops: [], connected: true, error: true });
      }
    })();
    return () => { cancelled = true; };
  }, [activeId]);
  const [customOrder, setCustomOrder] = useState<string[]>(loadOrder);
  const [dragId, setDragId] = useState<string | null>(null);
  // Live "currently scanning" set, sourced from the global scan manager.
  const scanKey = useSyncExternalStore(subscribeScans, scanningKey, scanningKey);
  const scanningSet = useMemo(() => new Set(scanKey ? scanKey.split(',') : []), [scanKey]);

  // Deferred-delete bookkeeping for undo-on-delete.
  const pendingDelete = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  function togglePin(id: string) {
    setPinned(prev => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); savePinned(n); return n; });
  }
  function toggleArchive(id: string) {
    setArchived(prev => {
      const n = new Set(prev);
      const nowArchived = !n.has(id);
      nowArchived ? n.add(id) : n.delete(id);
      saveArchived(n);
      toast.info(nowArchived ? 'Archived' : 'Unarchived', { ttl: 2200 });
      return n;
    });
  }

  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    fetchTools().then(tools => {
      setAvailableTools(tools);
      setSelectedTools(new Set(tools.filter(t => t.enabled).map(t => t.name)));
    }).catch(() => {});
    return () => clearInterval(t);
  }, []);

  async function load() {
    try {
      const list = await fetchEngagements();
      // Drop any engagement whose delete is pending (optimistically removed, backend delete
      // deferred for the undo window) — otherwise this poll re-adds it and it visibly respawns.
      setEngagements(list.filter(e => !pendingDelete.current.has(e.id)));
      // (Active-engagement restore now lives in App's mount effect so it works even when
      // this panel starts collapsed and never mounts — see App.tsx. Audit follow-up.)
    } catch {}
  }

  function openModal() {
    setEditingId(null);
    setEngType('web_app');
    setName(''); setDescription(''); setBrief('');
    setIps([]); setDomains([]); setCidrs([]);
    setPhase('osint'); setMemoryStatus(null);
    setAuto(emptyAuto()); setPhishing({});
    setSelectedTools(new Set(availableTools.filter(t => t.enabled).map(t => t.name)));
    setShowModal(true);
  }

  function openEditModal(eng: Engagement) {
    setEditingId(eng.id);
    setEditBaseUpdatedAt(eng.updated_at);   // snapshot the concurrency token at open, not at save
    const sc = eng.scope;
    setEngType((sc.engagement_type as EngagementType) ?? 'pentest');
    setName(eng.name);
    setDescription(eng.description ?? '');
    setBrief(sc.engagement_brief ?? '');
    setIps(sc.ips ?? []);
    setDomains(sc.domains ?? []);
    setCidrs(sc.cidrs ?? []);
    setPhase(eng.current_phase ?? 'osint');
    setAuto(autoFromConfig(sc.auto_config));
    setPhishing(sc.phishing ?? {});
    setMemoryStatus(null);
    if (sc.tools && sc.tools.length > 0) {
      setSelectedTools(new Set(sc.tools));
    } else {
      setSelectedTools(new Set(availableTools.filter(t => t.enabled).map(t => t.name)));
    }
    setShowModal(true);
  }

  function closeModal() {
    if (loading || generatingMemory) return;
    setShowModal(false);
    setEditingId(null);
  }

  function handleToggleTool(toolName: string) {
    setSelectedTools(prev => { const n = new Set(prev); n.has(toolName) ? n.delete(toolName) : n.add(toolName); return n; });
  }

  function handleToggleCategory(cat: string, enabled: boolean) {
    const inCat = availableTools.filter(t => t.category === cat).map(t => t.name);
    setSelectedTools(prev => {
      const n = new Set(prev);
      inCat.forEach(name => enabled ? n.add(name) : n.delete(name));
      return n;
    });
  }

  // Send the phishing block only when the engagement type permits it AND there is
  // something to save — otherwise omit it so a stale block can't trip the gate (400).
  function phishingScope(): PhishingConfig | undefined {
    if (engType !== 'pentest' && engType !== 'red_team') return undefined;
    if (!phishing.authorized && !(phishing.campaigns && phishing.campaigns.length)) return undefined;
    return phishing;
  }

  async function handleCreate() {
    if (!name.trim()) return;
    setLoading(true);
    setMemoryStatus(null);
    try {
      const eng = await createEngagement({
        name: name.trim(),
        description: description.trim() || undefined,
        scope: { cidrs, ips, domains, tools: Array.from(selectedTools), auto_config: autoToConfig(auto), phishing: phishingScope() },
        current_phase: phase,
        engagement_type: engType,
        engagement_brief: brief.trim() || undefined,
      });
      setEngagements(prev => [eng, ...prev]);
      onSelect(eng);
      setLoading(false);

      setGeneratingMemory(true);
      setMemoryStatus('Generating engagement context with AI...');
      try {
        await generateEngagementMemory(eng.id);
        setMemoryStatus('Context ready.');
        await new Promise(r => setTimeout(r, 700));
      } catch {
        setMemoryStatus('Context generation failed. Will use defaults.');
        await new Promise(r => setTimeout(r, 1200));
      } finally {
        setGeneratingMemory(false);
        setShowModal(false);
        setEditingId(null);
      }
    } catch (err) {
      toast.error(String(err));
      setLoading(false);
    }
  }

  async function handleUpdate() {
    if (!editingId || !name.trim()) return;
    // Send the updated_at snapshotted when the modal OPENED (not the live list value) so the
    // backend can reject a stale save (409) rather than silently clobbering a scope change made
    // since we opened the modal (e.g. an ASN expand). The list auto-refreshes every 10s, so
    // reading it here would adopt the concurrent change and defeat the guard.
    setLoading(true);
    try {
      const updated = await updateEngagement(editingId, {
        name: name.trim(),
        description: description.trim() || undefined,
        current_phase: phase,
        expected_updated_at: editBaseUpdatedAt,
        scope: {
          cidrs, ips, domains,
          tools: Array.from(selectedTools),
          engagement_type: engType,
          engagement_brief: brief.trim() || undefined,
          auto_config: autoToConfig(auto),
          phishing: phishingScope(),
        },
      });
      setEngagements(prev => prev.map(x => x.id === editingId ? updated : x));
      if (updated.id === activeId) onUpdate(updated);
      setShowModal(false);
      setEditingId(null);
    } catch (err) {
      const msg = String(err);
      if (msg.includes('changed since you opened it')) {
        // Optimistic-concurrency conflict: the engagement moved under us (likely an ASN scope
        // expand). Reload the list so a reopened edit starts from current state, and tell the
        // operator to reapply — never silently drop the concurrent change.
        try { setEngagements(await fetchEngagements()); } catch { /* keep stale list on refresh failure */ }
        toast.error('This engagement changed while you were editing (its scope may have expanded). Reloaded. Reopen it and reapply your change.');
        setShowModal(false);
        setEditingId(null);
      } else {
        toast.error(msg);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleSave() {
    if (isEdit) await handleUpdate();
    else await handleCreate();
  }

  // Undo-on-delete: optimistically remove from the list and only hit the backend
  // after the undo window closes. Undo cancels the pending backend delete.
  function requestDelete(target: Engagement) {
    setEngagements(prev => prev.filter(x => x.id !== target.id));
    if (target.id === activeId) onSelect(null);  // clear the center panels
    if (showModal && editingId === target.id) { setShowModal(false); setEditingId(null); }

    const timer = setTimeout(async () => {
      // Keep the id marked pending until the backend delete finishes, so a poll mid-request can't
      // re-surface it. On success it's gone from the backend anyway; on failure we intentionally
      // remove it here so the next poll brings it back (the delete didn't take).
      try { await deleteEngagement(target.id); }
      catch { /* re-surfaces on next poll */ }
      finally { pendingDelete.current.delete(target.id); }
    }, 6000);
    pendingDelete.current.set(target.id, timer);

    toast.error(`Deleted ${target.name}`, {
      ttl: 6000,
      action: {
        label: 'Undo',
        onClick: () => {
          const t = pendingDelete.current.get(target.id);
          if (t) { clearTimeout(t); pendingDelete.current.delete(target.id); }
          setEngagements(prev => prev.some(x => x.id === target.id) ? prev : [target, ...prev]);
          toast.success(`Restored ${target.name}`, { ttl: 2200 });
        },
      },
    });
  }

  function handleDelete() {
    const target = engagements.find(e => e.id === editingId);
    if (target) requestDelete(target);
  }

  async function handlePurgeData() {
    setPurgeConfirm(false);   // close the confirm dialog — the user has approved
    if (!editingId) return;
    const target = engagements.find(e => e.id === editingId);
    try {
      const result = await purgeEngagementData(editingId);
      const labels: Record<string, string> = {
        'parser_context.md': 'Parser context',
        'memory.md': 'Agent memory',
        'chat_history': 'Chat history',
      };
      const lines = result.items.map(i => {
        const name = labels[i.item] ?? i.item;
        if (!i.existed) return `${name}: nothing to clear`;
        return i.cleared ? `${name}: cleared` : `${name}: FAILED to clear`;
      });
      if (result.verified) {
        toast.success(`Purge verified: ${target?.name ?? editingId}\n${lines.join('\n')}`);
      } else {
        toast.error(`Purge incomplete: ${target?.name ?? editingId}\n${lines.join('\n')}`);
      }
    } catch { toast.error('Purge request failed'); }
  }


  // Flush any pending deletes on unmount so they aren't silently dropped.
  useEffect(() => () => { pendingDelete.current.forEach(t => clearTimeout(t)); }, []);

  // Duplicate an engagement: copy scope/type/brief/tools under a "(copy)" name.
  async function handleDuplicate(src: Engagement) {
    const sc = src.scope;
    try {
      const eng = await createEngagement({
        name: `${src.name} (copy)`,
        description: src.description || undefined,
        scope: {
          cidrs: sc.cidrs ?? [], ips: sc.ips ?? [], domains: sc.domains ?? [],
          tools: sc.tools, auto_config: autoToConfig(autoFromConfig(sc.auto_config)),
        },
        current_phase: src.current_phase,
        engagement_type: sc.engagement_type,
        engagement_brief: sc.engagement_brief,
      });
      setEngagements(prev => [eng, ...prev]);
      onSelect(eng);
      if (showModal) { setShowModal(false); setEditingId(null); }
      toast.success(`Duplicated as "${eng.name}"`);
    } catch (err) { toast.error(String(err)); }
  }

  // Save the current modal config as a reusable template. Opens an in-app name
  // prompt (stacked Modal) instead of the blocking window.prompt.
  function handleSaveTemplate() {
    setTplNameInput(name.trim() || 'Untitled template');
    setTplNameModal(true);
  }

  function confirmSaveTemplate() {
    const tplName = tplNameInput.trim();
    if (!tplName) return;
    setTplNameModal(false);
    addTemplate({
      id: crypto.randomUUID(),
      name: tplName,
      engagement_type: engType,
      brief: brief.trim() || undefined,
      ips, domains, cidrs, phase,
      tools: Array.from(selectedTools),
      auto_config: autoToConfig(auto),
    })
      .then(next => { setTemplates(next); toast.success(`Saved template "${tplName}"`); })
      .catch(() => toast.error('Failed to save template'));
  }

  // Open the create modal pre-filled from a template.
  function newFromTemplate(t: EngTemplate) {
    setTplMenuOpen(false);
    setEditingId(null);
    setEngType((t.engagement_type as EngagementType) ?? 'pentest');
    setName(''); setDescription(''); setBrief(t.brief ?? '');
    setIps(t.ips ?? []); setDomains(t.domains ?? []); setCidrs(t.cidrs ?? []);
    setPhase(t.phase ?? 'osint'); setMemoryStatus(null);
    setAuto(autoFromConfig(t.auto_config));
    setSelectedTools(new Set(t.tools && t.tools.length ? t.tools : availableTools.filter(x => x.enabled).map(x => x.name)));
    setShowModal(true);
  }

  function handleDeleteTemplate(id: string) {
    removeTemplate(id)
      .then(setTemplates)
      .catch(() => toast.error('Failed to delete template'));
  }

  // Derived list: archive filter → search filter → sort, pinned always first.
  const TYPE_RANK: Record<string, number> = { red_team: 0, pentest: 1, web_app: 2, vuln_assessment: 3 };
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    let list = engagements.filter(e => showArchived ? archived.has(e.id) : !archived.has(e.id));
    if (q) {
      list = list.filter(e => {
        const hay = [e.name, e.description ?? '', ...(e.scope.domains ?? []), ...(e.scope.ips ?? []), ...(e.scope.cidrs ?? []), e.scope.engagement_type ?? '']
          .join(' ').toLowerCase();
        return hay.includes(q);
      });
    }
    // Manual mode honours the user's exact drag order (no pin-floating).
    if (sortKey === 'manual') {
      const idx = (id: string) => { const i = customOrder.indexOf(id); return i === -1 ? Number.MAX_SAFE_INTEGER : i; };
      return [...list].sort((a, b) => idx(a.id) - idx(b.id) || (b.updated_at ?? '').localeCompare(a.updated_at ?? ''));
    }
    const cmp = (a: Engagement, b: Engagement): number => {
      switch (sortKey) {
        case 'name': return a.name.localeCompare(b.name);
        case 'created': return (b.created_at ?? '').localeCompare(a.created_at ?? '');
        case 'type': {
          // Match the card badge's default ('pentest' when unset) so sort agrees
          // with what's shown; group by type, then order by name within a type.
          const ra = TYPE_RANK[a.scope.engagement_type ?? 'pentest'] ?? 9;
          const rb = TYPE_RANK[b.scope.engagement_type ?? 'pentest'] ?? 9;
          return ra - rb || a.name.localeCompare(b.name);
        }
        default: return (b.updated_at ?? '').localeCompare(a.updated_at ?? ''); // recent
      }
    };
    return [...list].sort((a, b) => {
      const pa = pinned.has(a.id) ? 0 : 1, pb = pinned.has(b.id) ? 0 : 1;
      return pa !== pb ? pa - pb : cmp(a, b);
    });
  }, [engagements, query, sortKey, pinned, archived, showArchived, customOrder]);

  // Drag-and-drop reorder: drop `dragId` onto `targetId`, persist, switch to manual sort.
  function handleReorder(targetId: string) {
    if (!dragId || dragId === targetId) { setDragId(null); return; }
    const ids = visible.map(e => e.id);
    const from = ids.indexOf(dragId), to = ids.indexOf(targetId);
    if (from === -1 || to === -1) { setDragId(null); return; }
    ids.splice(to, 0, ids.splice(from, 1)[0]);
    const others = engagements.map(e => e.id).filter(id => !ids.includes(id));
    const order = [...ids, ...others];
    saveOrder(order); setCustomOrder(order); setSortKey('manual'); setDragId(null);
  }

  const archivedCount = useMemo(() => engagements.filter(e => archived.has(e.id)).length, [engagements, archived]);

  return (
    <>
      <div className="panel-header">
        <span className="panel-icon" aria-hidden="true">
          {/* Scutum + upright spear (SP1) — Roman arms, the war Hannibal waged. */}
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
            strokeLinecap="round" strokeLinejoin="round">
            <rect x="3.5" y="5" width="9" height="14" rx="2" />
            <circle cx="8" cy="12" r="1.2" />
            <path d="M18 3.5v17" />
            <path d="M16.4 6 18 2.8 19.6 6z" />
          </svg>
        </span>
        ENGAGEMENTS
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 'var(--space-1)', position: 'relative' }}>
          {templates.length > 0 && (
            <Button variant="secondary" size="sm" onClick={() => setTplMenuOpen(o => !o)}
              title="New from template" style={{ fontSize: 'var(--text-sm)' }}>❏ ▾</Button>
          )}
          <Button variant="primary" size="sm" className="btn-glyph" onClick={openModal} title="New engagement" aria-label="New engagement">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.4} strokeLinecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
          </Button>
          {onCollapse && (
            <Button variant="secondary" size="sm" className="btn-glyph" onClick={onCollapse} title="Hide panel" aria-label="Hide engagements panel"
              style={{ padding: '3px 9px' }}>
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M15 6l-6 6 6 6" /></svg>
            </Button>
          )}
          {tplMenuOpen && templates.length > 0 && (
            <div data-nogreek style={{
              position: 'absolute', top: '110%', right: 0, zIndex: 20, minWidth: 200,
              background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)',
              boxShadow: 'var(--shadow-lg)', padding: 'var(--space-1)',
            }}>
              <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', padding: 'var(--space-1) var(--space-2)' }}>From template</div>
              {templates.map(t => (
                <div key={t.id} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)' }}>
                  <button onClick={() => newFromTemplate(t)} style={{
                    flex: 1, textAlign: 'left', background: 'none', border: 'none', cursor: 'pointer',
                    color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', padding: '5px 8px', borderRadius: 'var(--radius-xs)',
                  }}>{t.name}</button>
                  <button onClick={() => handleDeleteTemplate(t.id)} title="Delete template"
                    style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 'var(--text-base)', padding: '0 6px' }}>✕</button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
      <div className="eng-controls">
        <input type="search" className="eng-search" placeholder="Search engagements…"
          value={query} onChange={e => setQuery(e.target.value)} />
        <select className="eng-sort" value={sortKey} onChange={e => setSortKey(e.target.value as SortKey)} title="Sort by">
          <option value="recent">Recent</option>
          <option value="created">Created</option>
          <option value="name">Name</option>
          <option value="type">Type</option>
          <option value="manual">Manual</option>
        </select>
      </div>
      <div className="panel-body">
        {showArchived && (
          <button className="eng-archived-toggle" style={{ marginBottom: 'var(--space-2)' }} onClick={() => setShowArchived(false)}>
            ← Back to active
          </button>
        )}
        {engagements.length === 0 && (
          <div className="empty-state">
            <div className="empty-state-mark" aria-hidden="true" />
            No engagements yet.<br />Click + to begin a campaign.
          </div>
        )}
        {engagements.length > 0 && visible.length === 0 && (
          <div className="empty-state">
            {showArchived ? 'No archived engagements.' : query ? 'No matches.' : 'Nothing here.'}
          </div>
        )}

        {visible.map(e => (
          <div key={e.id} className={`engagement-card ${e.id === activeId ? 'active' : ''}${dragId === e.id ? ' dragging' : ''}`} onClick={() => onSelect(e)}
            role="button" tabIndex={0} aria-pressed={e.id === activeId} aria-label={`Select engagement ${e.name}`}
            draggable
            onDragStart={() => setDragId(e.id)}
            onDragOver={ev => ev.preventDefault()}
            onDrop={ev => { ev.preventDefault(); handleReorder(e.id); }}
            onDragEnd={() => setDragId(null)}
            onKeyDown={ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(e); } }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 2, marginBottom: 'var(--space-1)' }}>
              <button
                onClick={ev => { ev.stopPropagation(); togglePin(e.id); }}
                title={pinned.has(e.id) ? 'Unpin' : 'Pin to top'}
                className="card-action"
                style={{ color: pinned.has(e.id) ? 'var(--yellow)' : 'var(--text-muted)' }}
              >{pinned.has(e.id) ? '★' : '☆'}</button>
              <div className="engagement-name" style={{ flex: 1 }}>{e.name}</div>
              {scanningSet.has(e.id) && <span className="scan-dot" title="OSINT scan running" aria-label="scanning" />}
              <button onClick={ev => { ev.stopPropagation(); handleDuplicate(e); }} title="Duplicate" className="card-action">⧉</button>
              <button onClick={ev => { ev.stopPropagation(); toggleArchive(e.id); }}
                title={archived.has(e.id) ? 'Unarchive' : 'Archive'} className="card-action">{archived.has(e.id) ? '⊡' : '♺'}</button>
              <button onClick={ev => { ev.stopPropagation(); openEditModal(e); }} title="Edit engagement" className="card-action">⚙</button>
            </div>
            <div className="engagement-meta" style={{ marginBottom: 'var(--space-1-5)', display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', flexWrap: 'wrap' }}>
              {(() => {
                // One hue per type; fill/border/label are all derived from it. The
                // label blends the hue toward --text-primary so it reads as a light
                // tint in dark mode and a dark tint in light/beige mode (AA in both).
                const ENG_META: Record<string, { label: string; hue: string }> = {
                  red_team:        { label: 'Red Team',    hue: 'var(--red)' },
                  web_app:         { label: 'Web App',     hue: 'var(--green)' },
                  pentest:         { label: 'Pen Test',    hue: 'var(--purple)' },
                  vuln_assessment: { label: 'Vuln Assess', hue: 'var(--blue)' },
                };
                const m = ENG_META[e.scope.engagement_type ?? 'pentest'] ?? ENG_META['pentest'];
                // Underline style: uppercase label with a hue underline, no box — quieter than a
                // filled pill so the engagement name stays the loudest thing in the header.
                return (
                  <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)',
                    textTransform: 'uppercase', letterSpacing: '0.05em', padding: '0 1px 2px',
                    borderBottom: `2px solid ${m.hue}`,
                    color: `color-mix(in srgb, ${m.hue} 60%, var(--text-primary))` }}>{m.label}</span>
                );
              })()}
            </div>
            {e.id === activeId && (() => {
              // The calling card — the engagement's dossier folded into the expanded row: where it
              // sits in the campaign (stage funnel), its scope, and its Command Post status + roster.
              const idx = PHASES.findIndex(p => p.value === e.current_phase);
              const stageLabel = idx >= 0 ? PHASES[idx].label : (e.current_phase || '—');
              const cidrs = e.scope.cidrs ?? [], ips = e.scope.ips ?? [], domains = e.scope.domains ?? [];
              const hasScope = cidrs.length + ips.length + domains.length > 0;
              // Only surface the Engagement ID when it differs from the name's slug (rename /
              // duplicate / uuid fallback) — otherwise it just echoes the name.
              const idDiffers = e.id !== slugEngagementId(e.name);
              // Only trust the roster if it was fetched for THIS engagement (guards a stale flash).
              const cp = cpOps && cpOps.forId === e.id ? cpOps : null;
              return (
                <div className="calling-card" onClick={ev => ev.stopPropagation()}>
                  <div className="cc-stage">Campaign · Stage <b data-nogreek>{stageLabel}</b>{idx >= 0 ? ` (${idx + 1}/${PHASES.length})` : ''}</div>
                  <div className="cc-funnel" aria-hidden="true">
                    {PHASES.map((p, i) => <i key={p.value} className={i < idx ? 'on' : i === idx ? 'cur' : ''} />)}
                  </div>

                  <div className="cc-sec">
                    <div className="cc-label">Scope</div>
                    {hasScope ? (
                      <div className="cc-scope">
                        {cidrs.length > 0 && (
                          <div className="cc-scope-line k-cidr">
                            <span className="cc-scope-kind">CIDR</span>
                            <span className="cc-scope-vals" data-nogreek>{cidrs.join(', ')}</span>
                          </div>
                        )}
                        {ips.length > 0 && (
                          <div className="cc-scope-line k-ip">
                            <span className="cc-scope-kind">IPs</span>
                            <span className="cc-scope-vals" data-nogreek>{ips.join(', ')}</span>
                          </div>
                        )}
                        {domains.length > 0 && (
                          <div className="cc-scope-line k-domain">
                            <span className="cc-scope-kind">Domains</span>
                            <span className="cc-scope-vals" data-nogreek>{domains.join(', ')}</span>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="cc-opsempty">No assets in scope yet</div>
                    )}
                  </div>

                  <div className="cc-sec">
                    <div className="cc-label">Command Post</div>
                    {cp === null ? (
                      <div className="cc-opsempty">Checking…</div>
                    ) : (
                      <>
                        <div className="cc-cprow">
                          <span className={`cc-cpstat ${cp.connected ? 'on' : 'off'}`}><span className="cc-cpdot" />{cp.connected ? 'Connected' : 'Local only'}</span>
                          {cp.connected && cpConfig?.base_url && <span className="cc-cphost" data-nogreek>{hostOf(cpConfig.base_url)}</span>}
                          {cp.connected && !cp.error && cp.ops.length > 0 && <span className="cc-cphost">· {cp.ops.length} operator{cp.ops.length > 1 ? 's' : ''}</span>}
                        </div>
                        {cp.connected && cp.ops.length > 0
                          ? <div className="cc-ops">{cp.ops.map(o => <span className="cc-op" key={o} data-nogreek>{o}</span>)}</div>
                          : <div className="cc-opsempty">{
                              !cp.connected ? 'Solo. Not shared to a Command Post.'
                                : cp.error ? 'Roster unavailable: not enrolled here, or the Command Post is unreachable.'
                                  : 'No other operators on this engagement.'
                            }</div>}
                      </>
                    )}
                  </div>

                  {idDiffers && (
                  <div className="cc-sec">
                    <div className="cc-label">Engagement ID</div>
                    <div className="cc-idrow">
                      <code data-nogreek className="cc-id">{e.id}</code>
                      <button className="cc-copy" title="Copy engagement id (what the Command Post grants + pushes key on)"
                        onClick={ev => { ev.stopPropagation(); copyText(e.id, 'Engagement id copied'); }}>copy</button>
                    </div>
                  </div>
                  )}
                </div>
              );
            })()}
          </div>
        ))}

        {!showArchived && archivedCount > 0 && (
          <button className="eng-archived-toggle" onClick={() => setShowArchived(true)}>
            {`♺ Archived (${archivedCount})`}
          </button>
        )}
      </div>

      {/* ── Full-screen creation modal ──────────────────────────────────────── */}
      {showModal && (
        <Modal onClose={closeModal} ariaLabel="Engagement editor" align="center" accent={false}
          padding="0" width={680} maxWidth="96vw"
          card={{ maxHeight: '92vh', background: 'var(--bg-elevated)', borderRadius: 10,
            display: 'flex', flexDirection: 'column', overflow: 'hidden',
            boxShadow: '0 24px 60px rgba(0,0,0,0.6)' }}>
            {/* Header */}
            <div style={{
              padding: 'var(--space-4) var(--space-5)', borderBottom: '1px solid var(--border)',
              display: 'flex', alignItems: 'center', gap: 'var(--space-2-5)', flexShrink: 0,
            }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', color: 'var(--purple-bright)', flex: 1 }}>
                ◈ {isEdit ? 'Edit Engagement' : 'New Engagement'}
              </span>
              <button onClick={closeModal} disabled={loading || generatingMemory}
                style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 18, lineHeight: 1 }}>✕</button>
            </div>

            {/* Scrollable body */}
            <div style={{ flex: 1, overflowY: 'auto', padding: 'var(--space-5)', display: 'flex', flexDirection: 'column', gap: 18 }}>

              {/* Engagement type selector */}
              <div>
                <div style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 'var(--space-2)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
                  Engagement Type
                </div>
                <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
                  {ENG_TYPES.map(t => (
                    <button key={t.key} onClick={() => setEngType(t.key)}
                      style={{
                        flex: 1, padding: 'var(--space-2-5) var(--space-2)', borderRadius: 'var(--radius-sm)', cursor: 'pointer',
                        border: `1px solid ${engType === t.key ? 'var(--purple)' : 'var(--border)'}`,
                        background: engType === t.key ? 'rgba(var(--purple-rgb),0.15)' : 'var(--bg-surface)',
                        textAlign: 'center', transition: 'border-color 0.15s var(--ease), background-color 0.15s var(--ease), color 0.15s var(--ease)',
                      }}
                    >
                      <div style={{ fontSize: 18, marginBottom: 'var(--space-1)', color: engType === t.key ? 'var(--purple-bright)' : 'var(--text-muted)' }}>{t.icon}</div>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', fontWeight: 600, color: engType === t.key ? 'var(--text-primary)' : 'var(--text-secondary)', marginBottom: 3 }}>{t.label}</div>
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.4 }}>{t.desc}</div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Name */}
              <div className="form-group" style={{ margin: 0 }}>
                <label>Name *</label>
                <input value={name} onChange={e => setName(e.target.value)} placeholder="Q3 External Pentest" autoFocus />
              </div>

              {/* Description */}
              <div className="form-group" style={{ margin: 0 }}>
                <label>Description</label>
                <input value={description} onChange={e => setDescription(e.target.value)} placeholder="Short summary (optional)" />
              </div>

              {/* Brief */}
              <div className="form-group" style={{ margin: 0 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)' }}>
                  Engagement Brief / Objectives
                  <span style={{ fontSize: 'var(--text-xs)', color: 'var(--purple-bright)', fontFamily: 'var(--font-mono)', fontWeight: 400 }}>seeds AI context</span>
                </label>
                <textarea
                  value={brief}
                  onChange={e => setBrief(e.target.value)}
                  placeholder={
                    engType === 'red_team'
                      ? 'Emulated threat actor & ATT&CK TTPs (e.g. APT29/FIN7); objectives & crown jewels/flags; assumed-breach vs full-scope; kill-chain phases in play; in-/out-of-scope assets, users, prod limits; OPSEC & detection-evasion constraints; C2/redirector infra; deconfliction & white-cell/trusted-agent contacts; blue-team awareness level; legal authorization & get-out-of-jail card...'
                      : engType === 'vuln_assessment'
                      ? 'Asset inventory + business criticality; authenticated vs unauthenticated scanning + credentials/service accounts; compliance driver (PCI DSS 4.0.1 / ISO 27001:2022 / NIST CSF 2.0); scan windows + change-freeze dates; risk-scoring model (CVSS v4.0 base+environmental); false-positive validation; remediation SLAs + re-scan expectations; out-of-scope hosts/segments...'
                      : engType === 'web_app'
                      ? 'App URLs & environments (staging/prod), tech stack/framework, auth flows (SSO/SAML/OAuth/MFA), user roles & RBAC, session handling, business-logic flows, API/GraphQL/REST endpoints & schemas, file uploads/integrations, SPA/mobile backends, test accounts per role, rate-limit/WAF/CDN, in-/out-of-scope functions...'
                      : 'Methodology (black/gray/white box); objectives & goal flags; in-scope hosts/IPs/CIDRs/domains/apps; explicit exclusions (prod DBs, third-party/cloud, DoS, social-eng, physical); test window & permitted hours; RoE + signed authorization/SoW; escalation & deconfliction contacts; evidence handling & data sensitivity; retest expectations...'
                  }
                  rows={4}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', resize: 'vertical' }}
                />
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 'var(--space-1)' }}>
                  The AI uses this to generate a personalized memory file loaded into every chat session for this engagement.
                </div>
              </div>

              {/* Targets */}
              <div>
                <div style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 'var(--space-2-5)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
                  Authorized Targets
                </div>
                <TargetInput label="IP Addresses" placeholder="10.10.10.5" items={ips}
                  onAdd={v => setIps(p => [...p, v])} onRemove={v => setIps(p => p.filter(x => x !== v))} />
                <TargetInput label="Domains" placeholder="*.target.local" items={domains}
                  onAdd={v => setDomains(p => [...p, v])} onRemove={v => setDomains(p => p.filter(x => x !== v))} />
                <TargetInput label="CIDR Ranges" placeholder="192.168.1.0/24" items={cidrs}
                  onAdd={v => setCidrs(p => [...p, v])} onRemove={v => setCidrs(p => p.filter(x => x !== v))} />
              </div>

              {/* Auto-engagement config — shared with the Hannibal tab (bounds excluded) */}
              <div>
                <div style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 'var(--space-2-5)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
                  Auto-Engagement Config
                </div>
                <AutoConfigFields value={auto} onChange={setAuto} kind={autoKindFor(engType)} />
              </div>

              {/* Phishing campaign — authorization-gated, pentest/red_team only */}
              <PhishingCampaignSection
                engType={engType}
                value={phishing}
                onChange={setPhishing}
                engagementId={editingId}
                onCampaigns={campaigns => setPhishing(p => ({ ...p, campaigns }))}
              />

              {/* Starting phase */}
              <div className="form-group" style={{ margin: 0 }}>
                <label>Starting Phase</label>
                <select value={phase} onChange={e => setPhase(e.target.value)}>
                  {/* Keep a matching option for an engagement stored under the retired phase
                      vocabulary, so editing it shows its real phase instead of silently
                      snapping to the first option. */}
                  {phase && !PHASES.some(p => p.value === phase) && (
                    <option value={phase}>{phase} (legacy)</option>
                  )}
                  {PHASES.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
                </select>
              </div>

              {/* Tools — identical style to ToolsPanel */}
              {availableTools.length > 0 && (
                <ToolsSelector
                  availableTools={availableTools}
                  selectedTools={selectedTools}
                  onToggle={handleToggleTool}
                  onToggleCategory={handleToggleCategory}
                />
              )}

              {/* Memory generation status */}
              {generatingMemory && (
                <div style={{
                  padding: '12px 14px', background: 'rgba(var(--purple-rgb),0.08)',
                  border: '1px solid rgba(var(--purple-rgb),0.25)', borderRadius: 'var(--radius-sm)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--purple-bright)',
                  display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                }}>
                  <span className="spinner" />
                  {memoryStatus}
                </div>
              )}
              {memoryStatus && !generatingMemory && (
                <div style={{
                  padding: '10px 14px', background: 'rgba(34,197,94,0.08)',
                  border: '1px solid rgba(34,197,94,0.25)', borderRadius: 'var(--radius-sm)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--green)',
                }}>
                  ✓ {memoryStatus}
                </div>
              )}
            </div>

            {/* Footer */}
            <div style={{
              padding: '14px 20px', borderTop: '1px solid var(--border)',
              display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end', flexShrink: 0,
              background: 'var(--bg-surface)',
            }}>
              {isEdit && (
                <Button
                  variant="danger"
                  onClick={handleDelete}
                  disabled={loading || generatingMemory}
                  title="Delete this engagement (undoable for a few seconds)"
                >Delete</Button>
              )}
              {isEdit && (
                <Button
                  variant="secondary"
                  onClick={() => setPurgeConfirm(true)}
                  disabled={loading || generatingMemory}
                  style={{ marginRight: 'auto' }}
                  title="Clear uploaded parser data and chat history to keep private info off disk. Leaves audit log, screenshots, and config intact"
                >Purge Data</Button>
              )}
              {isEdit && (
                <Button variant="secondary" onClick={() => { const t = engagements.find(x => x.id === editingId); if (t) handleDuplicate(t); }}
                  disabled={loading || generatingMemory} title="Create a copy">Duplicate</Button>
              )}
              <Button variant="secondary" onClick={handleSaveTemplate} disabled={loading || generatingMemory}
                title="Save this config as a reusable template">Save as Template</Button>
              <Button variant="secondary" onClick={closeModal} disabled={loading || generatingMemory}>Cancel</Button>
              <Button
                variant="primary"
                onClick={handleSave}
                disabled={loading || generatingMemory || !name.trim()}
                style={{ minWidth: 160 }}
              >
                {loading
                  ? (isEdit ? 'Saving…' : 'Creating…')
                  : generatingMemory ? 'Building context…'
                  : (isEdit ? 'Save Changes' : `Create ${ENG_TYPES.find(t => t.key === engType)?.label ?? ''}`)}
              </Button>
            </div>
        </Modal>
      )}

      {/* Irreversible-purge confirmation. Names exactly what is destroyed vs. kept so an
          accidental click can't silently wipe engagement data. */}
      {purgeConfirm && isEdit && (
        <Modal
          onClose={() => setPurgeConfirm(false)}
          ariaLabel="Confirm data purge"
          align="center"
          maxWidth={440}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
              Purge data for "{engagements.find(e => e.id === editingId)?.name ?? 'this engagement'}"?
            </div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-normal)' }}>
              This permanently clears, for this engagement:
              <ul style={{ margin: 'var(--space-2) 0', paddingLeft: '1.2em', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
                <li>Parser context (uploaded file data)</li>
                <li>Agent memory</li>
                <li>Chat history</li>
              </ul>
              The audit log, screenshots, and engagement config are kept. This cannot be undone.
            </div>
            <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
              <Button variant="secondary" onClick={() => setPurgeConfirm(false)}>Cancel</Button>
              <Button variant="danger" onClick={handlePurgeData}>Purge Data</Button>
            </div>
          </div>
        </Modal>
      )}

      {/* Template-name prompt — in-app replacement for the blocking window.prompt.
          Stacks over the open editor (Modal LIFO stack). */}
      {tplNameModal && (
        <Modal
          onClose={() => setTplNameModal(false)}
          ariaLabel="Save as template"
          align="center"
          maxWidth={420}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
              Save as template
            </div>
            <div className="form-group" style={{ margin: 0 }}>
              <label>Template name</label>
              <input
                value={tplNameInput}
                onChange={e => setTplNameInput(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); confirmSaveTemplate(); } }}
                autoFocus
              />
            </div>
            <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
              <Button variant="secondary" onClick={() => setTplNameModal(false)}>Cancel</Button>
              <Button variant="primary" onClick={confirmSaveTemplate} disabled={!tplNameInput.trim()}>Save Template</Button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
