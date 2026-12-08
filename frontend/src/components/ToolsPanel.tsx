import { useState, useEffect, useLayoutEffect, useMemo, useRef } from 'react';
import { fetchTools, fetchToolsHealth, fetchOsintApiServices, saveOsintCredentials, mitreUrl,
         fetchEgressSettings, updateEgressSettings, testEgressProxies } from '../api';
import type { EgressProbe } from '../api';
import { emitAppEvent, useAppEvent } from '../appEvents';
import { Button, Toggle, IconButton, Chevron, Disclosure, Input, Select, Textarea } from './ui';
import SubtabIcon, { catIconName } from './SubtabIcon';
import { UtilityIcon } from './TabIcons';
import { safeHref } from '../safeUrl';
import type { ToolStatus, ToolHealth, ApiService } from '../api';

// Install-health badge styling per Doctor status. Monochrome glyphs; theme-aware
// via the semantic color tokens (not the accent).
const HEALTH_BADGE: Record<string, { glyph: string; hue: string; label: string }> = {
  ok:   { glyph: '✓', hue: 'var(--green)',       label: 'installed' },
  warn: { glyph: '!', hue: 'var(--yellow)',      label: 'GUI' },
  fail: { glyph: '✗', hue: 'var(--red)',         label: 'missing' },
  skip: { glyph: '–', hue: 'var(--text-muted)',  label: 'n/a' },
};
import type { Engagement } from '../types';

interface Props { engagement: Engagement | null; }

type InnerTab = 'tools' | 'apis' | 'proxy';

// Category order is derived alphabetically from the tools that are actually present
// (see `categories` below), so a new backend category surfaces automatically.
function lsKey(engId: string) { return `redteam_tools_${engId}`; }

export function ToolsPanel({ engagement }: Props) {
  const [tab, setTab] = useState<InnerTab>('tools');
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [health, setHealth] = useState<Map<string, ToolHealth>>(new Map());
  const [loading, setLoading] = useState(true);
  const [enabledForEng, setEnabledForEng] = useState<Set<string>>(new Set());
  const [openCategory, setOpenCategory] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [showSug, setShowSug] = useState(false);
  const [apiServices, setApiServices] = useState<ApiService[] | null>(null);
  const [apiCategories, setApiCategories] = useState<string[]>([]);
  const [credDraft, setCredDraft] = useState<Record<string, string>>({});
  const [credSaving, setCredSaving] = useState(false);
  const [credResult, setCredResult] = useState<{ ok: boolean; msg: string } | null>(null);
  const [apiQuery, setApiQuery] = useState('');
  const [openApiCat, setOpenApiCat] = useState<string | null>(null);
  // Distributed egress (osint.egress) — proxy pool for active-recon fan-out.
  const [proxyText, setProxyText] = useState('');
  const [proxyPolicy, setProxyPolicy] = useState('per-host');
  const [proxyCount, setProxyCount] = useState<number | null>(null);
  const [proxyLoaded, setProxyLoaded] = useState(false);
  const [proxySaving, setProxySaving] = useState(false);
  const [proxyResult, setProxyResult] = useState<{ ok: boolean; msg: string } | null>(null);
  const [proxyTesting, setProxyTesting] = useState(false);
  const [proxyProbe, setProxyProbe] = useState<EgressProbe | null>(null);

  // Load global tool list once
  useEffect(() => {
    fetchTools().then(t => { setTools(t); setLoading(false); }).catch(console.error).finally(() => setLoading(false));
  }, []);

  // Install-health probe (best-effort; badges just don't show if it fails). Reuses
  // the Doctor's tool-presence check, kept as a separate fetch so the list is fast.
  useEffect(() => {
    fetchToolsHealth()
      .then(list => setHealth(new Map(list.map(h => [h.name, h]))))
      .catch(() => { /* leave badges off */ });
  }, []);

  // Initialize per-engagement enabled state when engagement or tools (first load) change
  useEffect(() => {
    if (!tools.length) return;
    const engId = engagement?.id ?? null;
    if (!engId) {
      setEnabledForEng(new Set(tools.filter(t => t.enabled).map(t => t.name)));
      return;
    }
    const stored = localStorage.getItem(lsKey(engId));
    if (stored) {
      try { setEnabledForEng(new Set(JSON.parse(stored))); return; } catch {}
    }
    // First time for this engagement — seed from server's global enabled state
    const def = new Set(tools.filter(t => t.enabled).map(t => t.name));
    setEnabledForEng(def);
    localStorage.setItem(lsKey(engId), JSON.stringify([...def]));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engagement?.id, tools.length > 0]);

  useEffect(() => {
    if (tab === 'apis' && apiServices === null) {
      fetchOsintApiServices()
        .then(d => { setApiServices(d.services); setApiCategories(d.categories); })
        .catch(() => setApiServices([]));
    }
  }, [tab, apiServices]);

  // The sub-tabs share one scroll container (#toolspanel-subpanel). When tall content is injected
  // after the initial layout, Chromium doesn't recompute the scroll viewport until a reflow — so
  // the first wheel is dropped until a click. APIS is the case that hits this today (it lazy-loads
  // async AND overflows; TOOLS is prop-fed, PROXY's content is tiny). The nudge is cheap, so we run
  // it on any sub-tab content change (tab switch / async load) as a belt-and-suspenders rebuild of
  // the scrollable area: overflow off -> reflow -> on, synchronously before paint.
  const subpanelRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = subpanelRef.current;
    if (!el) return;
    el.style.overflowY = 'hidden';
    void el.offsetHeight;            // force reflow
    el.style.overflowY = 'auto';
  }, [tab, apiServices, proxyLoaded]);

  useEffect(() => {
    if (tab === 'proxy' && !proxyLoaded) {
      fetchEgressSettings()
        .then(e => {
          setProxyText(e.proxies.join('\n'));
          setProxyPolicy(e.policy || 'per-host');
          setProxyCount(e.proxies.length);
        })
        .catch(() => setProxyResult({ ok: false, msg: 'Could not load egress settings.' }))
        .finally(() => setProxyLoaded(true));
    }
  }, [tab, proxyLoaded]);

  async function handleSaveProxies() {
    const proxies = proxyText.split('\n').map(s => s.trim()).filter(Boolean);
    setProxySaving(true); setProxyResult(null);
    try {
      const saved = await updateEgressSettings({ proxies, policy: proxyPolicy });
      setProxyText(saved.proxies.join('\n'));   // reflect de-dupe/normalisation
      setProxyPolicy(saved.policy);
      setProxyCount(saved.proxies.length);
      setProxyResult({ ok: true, msg: saved.proxies.length
        ? `Saved ${saved.proxies.length} prox${saved.proxies.length === 1 ? 'y' : 'ies'} · ${saved.policy}.`
        : 'Pool cleared. Egress disabled (every request leaves direct).' });
    } catch (err) {
      setProxyResult({ ok: false, msg: String(err instanceof Error ? err.message : err) });
    } finally { setProxySaving(false); }
  }

  // Test what's in the box (saved or not): each proxy reports the IP it exits from.
  async function handleTestProxies() {
    const proxies = proxyText.split('\n').map(s => s.trim()).filter(Boolean);
    setProxyTesting(true); setProxyResult(null); setProxyProbe(null);
    try {
      setProxyProbe(await testEgressProxies(proxies));
    } catch (err) {
      setProxyResult({ ok: false, msg: String(err instanceof Error ? err.message : err) });
    } finally { setProxyTesting(false); }
  }

  // Credentials saved anywhere (here or Settings) → refresh the configured indicators.
  useAppEvent('osint-credentials-changed', () => {
    if (apiServices === null) return;   // not loaded yet; it'll fetch fresh when opened
    fetchOsintApiServices()
      .then(d => { setApiServices(d.services); setApiCategories(d.categories); })
      .catch(() => {});
  });

  function toggle(toolName: string, enabled: boolean) {
    setEnabledForEng(prev => {
      const next = new Set(prev);
      enabled ? next.add(toolName) : next.delete(toolName);
      if (engagement?.id) localStorage.setItem(lsKey(engagement.id), JSON.stringify([...next]));
      return next;
    });
  }

  function toggleCategory(category: string, enabled: boolean) {
    const inCat = tools.filter(t => t.category === category);
    setEnabledForEng(prev => {
      const next = new Set(prev);
      inCat.forEach(t => enabled ? next.add(t.name) : next.delete(t.name));
      if (engagement?.id) localStorage.setItem(lsKey(engagement.id), JSON.stringify([...next]));
      return next;
    });
  }

  async function handleSaveCreds() {
    const payload: Record<string, string> = {};
    for (const [k, v] of Object.entries(credDraft)) {
      if (v.trim()) payload[k] = v.trim();
    }
    if (Object.keys(payload).length === 0) return;
    setCredSaving(true); setCredResult(null);
    try {
      await saveOsintCredentials(payload);
      const n = Object.keys(payload).length;
      setCredResult({ ok: true, msg: `Saved ${n} field${n === 1 ? '' : 's'}.` });
      setCredDraft({});
      // Refresh configured indicators here and in every other tab (OSINT, Parser, Settings).
      emitAppEvent('osint-credentials-changed');
    } catch (err) {
      setCredResult({ ok: false, msg: String(err) });
    } finally { setCredSaving(false); }
  }

  const grouped: Record<string, ToolStatus[]> = {};
  for (const t of tools) { (grouped[t.category] ??= []).push(t); }
  const categories = Object.keys(grouped).sort(
    (a, b) => (a === "Other" ? 1 : 0) - (b === "Other" ? 1 : 0) || a.localeCompare(b));
  const totalEnabled = tools.filter(t => enabledForEng.has(t.name)).length;

  // API services grouped by category, filtered by the API search box.
  const apiConfigured = apiServices?.filter(s => s.configured).length ?? 0;
  const pendingCount = Object.values(credDraft).filter(v => v.trim()).length;
  const apiGrouped = useMemo(() => {
    const aq = apiQuery.trim().toLowerCase();
    const list = (apiServices ?? []).filter(s =>
      !aq || `${s.label} ${s.note} ${s.category} ${s.id}`.toLowerCase().includes(aq));
    const byCat: Record<string, ApiService[]> = {};
    for (const s of list) { (byCat[s.category] ??= []).push(s); }
    const cats = (apiCategories.length ? apiCategories : Object.keys(byCat)).filter(c => byCat[c]?.length);
    return { byCat, cats };
  }, [apiServices, apiCategories, apiQuery]);

  // Search: filter results + type-ahead suggestions.
  const q = query.trim().toLowerCase();
  const matches = q
    ? tools.filter(t => `${t.name} ${t.binary} ${t.purpose} ${t.category}`.toLowerCase().includes(q))
        .sort((a, b) => a.name.localeCompare(b.name))
    : [];
  const suggestions = q
    ? [...tools]
        .filter(t => t.name.toLowerCase().includes(q) || t.binary.toLowerCase().includes(q))
        .sort((a, b) => {
          const ar = a.name.toLowerCase().startsWith(q) ? 0 : 1;
          const br = b.name.toLowerCase().startsWith(q) ? 0 : 1;
          return ar - br || a.name.localeCompare(b.name);
        })
        .slice(0, 8)
    : [];

  function renderRow(tool: ToolStatus) {
    const isEnabled = enabledForEng.has(tool.name);
    return (
      <div key={tool.name} style={{
        display: 'flex', alignItems: 'flex-start', gap: 10, padding: '7px 8px', borderRadius: 5,
        background: isEnabled ? 'rgba(var(--bronze-rgb),0.07)' : 'var(--bg-surface)',
        border: `1px solid ${isEnabled ? 'var(--bronze-dim)' : 'var(--border)'}`,
        opacity: isEnabled ? 1 : 0.6,
      }}>
        <Toggle
          checked={isEnabled}
          onChange={v => toggle(tool.name, v)}
          ariaLabel={`${tool.name} — ${isEnabled ? 'enabled' : 'disabled'}`}
          style={{ marginTop: 1 }}
        />
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 7, marginBottom: 1, flexWrap: 'wrap' }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600 }}>{tool.name}</span>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--text-muted)', background: 'color-mix(in srgb, var(--text-primary) 9%, transparent)', padding: '1px 5px', borderRadius: 3 }}>{tool.binary}</span>
            {(() => {
              // Match the engagement type-badge format (EngagementPanel ENG_META):
              // one hue, mode-robust color-mix tint, title-case label.
              const hue = tool.engagement_type === 'passive' ? '#3b82f6' : '#ef4444';
              const label = tool.engagement_type === 'passive' ? 'Passive' : 'Active';
              return (
                <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', padding: '1px 5px', borderRadius: 3,
                  background: `color-mix(in srgb, ${hue} 14%, transparent)`,
                  border: `1px solid color-mix(in srgb, ${hue} 42%, transparent)`,
                  color: `color-mix(in srgb, ${hue} 64%, var(--text-primary))` }}>{label}</span>
              );
            })()}
            {(() => {
              // Install-health badge: is this tool actually present on the host?
              const h = health.get(tool.name);
              if (!h) return null;
              const b = HEALTH_BADGE[h.status] ?? HEALTH_BADGE.skip;
              return (
                <span title={h.detail || b.label} style={{
                  fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', padding: '1px 5px', borderRadius: 3,
                  background: `color-mix(in srgb, ${b.hue} 14%, transparent)`,
                  border: `1px solid color-mix(in srgb, ${b.hue} 42%, transparent)`,
                  color: `color-mix(in srgb, ${b.hue} 64%, var(--text-primary))`,
                }}>{b.glyph} {b.label}</span>
              );
            })()}
          </div>
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>{tool.purpose}</div>
          {tool.attack_technique_ids.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 3, marginTop: 3 }}>
              {tool.attack_technique_ids.map(id => (
                <a key={id} href={mitreUrl(id)} target="_blank" rel="noreferrer" onClick={e => e.stopPropagation()}
                  style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--bronze-bright)', textDecoration: 'none',
                  background: 'rgba(var(--bronze-rgb),0.12)', border: '1px solid rgba(var(--bronze-rgb),0.2)', padding: '1px 4px', borderRadius: 3 }}>{id}</a>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', overflow: 'hidden' }}>
      <div className="tab-bar" role="tablist" style={{ flexShrink: 0, borderBottom: '1px solid var(--border)', position: 'relative', zIndex: 1, paddingTop: 12 }}>
        <button type="button" role="tab" aria-selected={tab === 'tools'} aria-controls="toolspanel-subpanel" className={`tab${tab === 'tools' ? ' active' : ''}`} onClick={() => setTab('tools')}>
          <span className="tab-ico"><UtilityIcon name="toolbox" /></span> TOOLS {!loading && <span style={{ fontSize: 'var(--text-2xs)', opacity: 0.7, marginLeft: 4, lineHeight: 1, alignSelf: 'center' }}>{totalEnabled}/{tools.length}</span>}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'apis'} aria-controls="toolspanel-subpanel" className={`tab${tab === 'apis' ? ' active' : ''}`} onClick={() => setTab('apis')}>
          <span className="tab-ico"><UtilityIcon name="apis" /></span> APIS {apiServices && <span style={{ fontSize: 'var(--text-2xs)', opacity: 0.7, marginLeft: 4, lineHeight: 1, alignSelf: 'center' }}>{apiConfigured}/{apiServices.length}</span>}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'proxy'} aria-controls="toolspanel-subpanel" className={`tab${tab === 'proxy' ? ' active' : ''}`} onClick={() => setTab('proxy')}>
          <span className="tab-ico"><UtilityIcon name="proxy" /></span> PROXY {proxyCount !== null && <span style={{ fontSize: 'var(--text-2xs)', opacity: 0.7, marginLeft: 4, lineHeight: 1, alignSelf: 'center' }}>{proxyCount}</span>}
        </button>
      </div>

      <div id="toolspanel-subpanel" ref={subpanelRef} role="tabpanel" data-nogreek style={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>

        {tab === 'tools' && (
          <>
            {/* Search + type-ahead suggestions */}
            <div style={{ position: 'sticky', top: 0, zIndex: 3, background: 'var(--bg-panel)', padding: '10px 12px', borderBottom: '1px solid var(--border)' }}>
              <div style={{ position: 'relative' }}>
                <Input
                  value={query}
                  onChange={e => { setQuery(e.target.value); setShowSug(true); }}
                  onFocus={() => setShowSug(true)}
                  onBlur={() => setTimeout(() => setShowSug(false), 120)}
                  placeholder="Search tools — name, binary, purpose…"
                  surface="elevated"
                  style={{ width: '100%', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', padding: '7px 28px 7px 10px', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text-primary)' }}
                />
                {query && (
                  <IconButton title="Clear" onMouseDown={e => e.preventDefault()} onClick={() => { setQuery(''); setShowSug(false); }}
                    style={{ position: 'absolute', right: 6, top: '50%', transform: 'translateY(-50%)' }}>✕</IconButton>
                )}
                {showSug && suggestions.length > 0 && (
                  <div style={{ position: 'absolute', top: 'calc(100% + 4px)', left: 0, right: 0, zIndex: 5, background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 6, boxShadow: 'var(--shadow)', maxHeight: 240, overflowY: 'auto' }}>
                    {suggestions.map(t => (
                      <div key={t.name}
                        onMouseDown={e => { e.preventDefault(); setQuery(t.name); setShowSug(false); }}
                        onMouseEnter={e => { e.currentTarget.style.background = 'rgba(var(--bronze-rgb),0.1)'; }}
                        onMouseLeave={e => { e.currentTarget.style.background = 'transparent'; }}
                        style={{ display: 'flex', alignItems: 'baseline', gap: 8, padding: '6px 10px', cursor: 'pointer', fontFamily: 'var(--font-mono)' }}>
                        <span style={{ color: 'var(--text-muted)', width: 16, display: 'inline-flex', justifyContent: 'center', flexShrink: 0 }}><SubtabIcon name={catIconName(t.category)} size={15} /></span>
                        <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-primary)' }}>{t.name}</span>
                        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{t.binary}</span>
                        <span style={{ marginLeft: 'auto', fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>{t.category}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {loading ? (
              <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}>Loading tools…</div>
            ) : q ? (
              matches.length ? (
                <div style={{ padding: '8px 12px', display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginBottom: 2 }}>{matches.length} match{matches.length === 1 ? '' : 'es'}</div>
                  {matches.map(renderRow)}
                </div>
              ) : (
                <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}>No tools match “{query}”.</div>
              )
            ) : (
              categories.map(cat => {
                const catTools = grouped[cat] ?? [];
                const enabledInCat = catTools.filter(t => enabledForEng.has(t.name)).length;
                const isOpen = openCategory === cat;
                return (
                  <div key={cat} style={{ borderBottom: '1px solid var(--border)' }}>
                    <Disclosure
                      open={isOpen}
                      onToggle={() => setOpenCategory(isOpen ? null : cat)}
                      summaryStyle={{ display: 'flex', alignItems: 'center', gap: 10, padding: '11px 16px', cursor: 'pointer',
                               background: isOpen ? 'rgba(var(--bronze-rgb),0.06)' : 'transparent' }}
                      regionStyle={{ background: 'var(--bg-black)', padding: '6px 12px 10px 12px' }}
                      summary={<>
                        <span style={{ color: isOpen ? 'var(--bronze-bright)' : 'var(--text-muted)', width: 18, display: 'inline-flex', justifyContent: 'center', flexShrink: 0 }}>
                          <SubtabIcon name={catIconName(cat)} size={17} />
                        </span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: isOpen ? 'var(--text-primary)' : 'var(--text-secondary)', flex: 1 }}>
                          {cat}
                        </span>
                        <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)',
                          color: enabledInCat === catTools.length ? 'var(--green)' : enabledInCat === 0 ? 'var(--text-muted)' : 'var(--yellow)' }}>
                          {enabledInCat}/{catTools.length}
                        </span>
                        <Chevron open={isOpen} color="var(--text-muted)" style={{ marginLeft: 6 }} />
                      </>}
                    >
                      <div style={{ display: 'flex', gap: 6, marginBottom: 8, paddingLeft: 6 }}>
                        <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)', padding: '2px 8px' }}
                          onClick={e => { e.stopPropagation(); toggleCategory(cat, true); }}>Enable all</Button>
                        <Button variant="secondary" size="sm" style={{ fontSize: 'var(--text-xs)', padding: '2px 8px' }}
                          onClick={e => { e.stopPropagation(); toggleCategory(cat, false); }}>Disable all</Button>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        {catTools.sort((a, b) => a.name.localeCompare(b.name)).map(renderRow)}
                      </div>
                    </Disclosure>
                  </div>
                );
              })
            )}
          </>
        )}

        {tab === 'apis' && (
          <>
            {/* Sticky toolbar: search + save */}
            <div style={{ position: 'sticky', top: 0, zIndex: 3, background: 'var(--bg-panel)', padding: '10px 12px', borderBottom: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <div style={{ position: 'relative', flex: 1 }}>
                  <Input
                    value={apiQuery}
                    onChange={e => setApiQuery(e.target.value)}
                    placeholder="Search providers — SecurityTrails, Hunter, Censys…"
                    surface="elevated"
                    style={{ width: '100%', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', padding: '7px 28px 7px 10px', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text-primary)', boxSizing: 'border-box' }}
                  />
                  {apiQuery && (
                    <IconButton title="Clear" onMouseDown={e => e.preventDefault()} onClick={() => setApiQuery('')}
                      style={{ position: 'absolute', right: 6, top: '50%', transform: 'translateY(-50%)' }}>✕</IconButton>
                  )}
                </div>
                <Button variant="primary" style={{ flexShrink: 0, fontSize: 'var(--text-sm)', padding: '7px 12px' }}
                  disabled={credSaving || pendingCount === 0}
                  onClick={handleSaveCreds}>
                  {credSaving ? 'Saving…' : pendingCount ? `Save ${pendingCount}` : 'Save'}
                </Button>
              </div>
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                Stored server-side in <code style={{ fontSize: 'var(--text-2xs)' }}>data/credentials.json</code> (owner-readable, never sent to the browser).
                Keys feed both this app's scans and theHarvester. Leave blank to keep a saved value.
              </div>
              {credResult && (
                <div style={{ padding: '6px 9px', borderRadius: 4, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)',
                  background: credResult.ok ? 'rgba(34,197,94,0.1)' : 'rgba(239,68,68,0.1)',
                  border: `1px solid ${credResult.ok ? 'rgba(34,197,94,0.3)' : 'rgba(239,68,68,0.3)'}`,
                  color: credResult.ok ? 'var(--green)' : 'var(--red)' }}>
                  {credResult.msg}
                </div>
              )}
            </div>

            {apiServices === null ? (
              <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}>Loading providers…</div>
            ) : apiGrouped.cats.length === 0 ? (
              <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)' }}>No providers match “{apiQuery}”.</div>
            ) : (
              apiGrouped.cats.map(cat => {
                const svcs = apiGrouped.byCat[cat] ?? [];
                const confInCat = svcs.filter(s => s.configured).length;
                const isOpen = !!apiQuery || openApiCat === cat;
                return (
                  <div key={cat} style={{ borderBottom: '1px solid var(--border)' }}>
                    <Disclosure
                      open={isOpen}
                      onToggle={() => !apiQuery && setOpenApiCat(isOpen ? null : cat)}
                      summaryStyle={{ display: 'flex', alignItems: 'center', gap: 10, padding: '11px 16px', cursor: apiQuery ? 'default' : 'pointer',
                               background: isOpen ? 'rgba(var(--bronze-rgb),0.06)' : 'transparent' }}
                      regionStyle={{ background: 'var(--bg-black)', padding: '8px 12px 12px', display: 'flex', flexDirection: 'column', gap: 8 }}
                      summary={<>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: isOpen ? 'var(--text-primary)' : 'var(--text-secondary)', flex: 1 }}>{cat}</span>
                        <span style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)',
                          color: confInCat === svcs.length ? 'var(--green)' : confInCat === 0 ? 'var(--text-muted)' : 'var(--yellow)' }}>
                          {confInCat}/{svcs.length}
                        </span>
                        {!apiQuery && <Chevron open={isOpen} color="var(--text-muted)" style={{ marginLeft: 6 }} />}
                      </>}
                    >
                        {svcs.map(svc => (
                          <div key={svc.id} style={{
                            padding: '10px 12px', background: 'var(--bg-surface)', borderRadius: 6,
                            border: `1px solid ${svc.configured ? 'var(--green-dim, rgba(34,197,94,0.35))' : 'var(--border)'}`,
                            display: 'flex', flexDirection: 'column', gap: 7,
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600 }}>{svc.label}</span>
                              {svc.theharvester && (
                                <span title="Available as a theHarvester source" style={{ fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.02em', color: 'color-mix(in srgb, var(--blue) 64%, var(--text-primary))', background: 'color-mix(in srgb, var(--blue) 14%, transparent)', border: '1px solid color-mix(in srgb, var(--blue) 40%, transparent)', padding: '1px 5px', borderRadius: 3 }}>theHarvester</span>
                              )}
                              <span style={{ marginLeft: 'auto', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', color: svc.configured ? 'var(--green)' : 'var(--text-muted)' }}>
                                {svc.configured ? '✓ configured' : '— not set'}
                              </span>
                            </div>
                            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {svc.note}
                              {safeHref(svc.signup) && <> · <a href={safeHref(svc.signup)} target="_blank" rel="noreferrer" style={{ color: 'var(--bronze-bright)' }}>get key ↗</a></>}
                            </div>
                            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                              {svc.fields.map(f => (
                                <div key={f.key} style={{ flex: '1 1 160px', minWidth: 0 }}>
                                  <Input
                                    label={f.label}
                                    type={f.secret ? 'password' : 'text'} autoComplete="off"
                                    value={credDraft[f.key] ?? ''}
                                    onChange={e => setCredDraft(d => ({ ...d, [f.key]: e.target.value }))}
                                    placeholder={svc.configured ? 'leave blank to keep saved' : ''}
                                    surface="black"
                                    style={{ width: '100%', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', padding: '6px 8px', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text-primary)', boxSizing: 'border-box' }}
                                  />
                                </div>
                              ))}
                            </div>
                          </div>
                        ))}
                    </Disclosure>
                  </div>
                );
              })
            )}
          </>
        )}

        {tab === 'proxy' && (
          <div data-greek style={{ padding: '14px 14px 20px' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-base)', color: 'var(--text-primary)', fontWeight: 600, marginBottom: 4 }}>
              Distributed Egress
            </div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: 12 }}>
              Spread the active-recon funnel's target-facing requests across a pool of proxies so no
              single source IP shows the whole-cohort fan-out, the biggest scan tell. One proxy URL
              per line. <strong>Empty = disabled</strong> (every request leaves direct). Passive keyed-API
              calls (Shodan/Censys/NVD) always go direct and never use this pool.
            </div>

            <Textarea
              label="Proxy pool"
              value={proxyText}
              onChange={e => setProxyText(e.target.value)}
              spellCheck={false}
              placeholder={'socks5://127.0.0.1:1080\nhttp://user:pass@proxy2.example:8080'}
              rows={7}
              surface="black"
              style={{ width: '100%', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', padding: '8px 10px',
                border: '1px solid var(--border)', borderRadius: 6,
                color: 'var(--text-primary)', boxSizing: 'border-box', resize: 'vertical', lineHeight: 1.5 }}
            />
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 4, lineHeight: 1.5 }}>
              Schemes: <code style={{ fontSize: 'var(--text-2xs)' }}>socks5 · socks5h · socks4 · http · https</code>. Blend
              quality = pool quality (FireProx / residential best; VPS moderate; Tor exits are blocklisted, avoid).
            </div>

            <div style={{ display: 'flex', alignItems: 'flex-end', gap: 12, marginTop: 14, flexWrap: 'wrap' }}>
              <div style={{ minWidth: 180 }}>
                <Select
                  label="Rotation policy"
                  value={proxyPolicy}
                  onChange={e => setProxyPolicy(e.target.value)}
                  surface="elevated"
                  style={{ width: '100%', fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', padding: '7px 8px',
                    border: '1px solid var(--border)', borderRadius: 6,
                    color: 'var(--text-primary)', boxSizing: 'border-box' }}>
                  <option value="per-host">Per-Host: Stable Host→Proxy</option>
                  <option value="round-robin">Round-Robin: Rotate Every Request</option>
                </Select>
              </div>
              <Button variant="primary" style={{ fontSize: 'var(--text-sm)', padding: '8px 14px' }}
                disabled={proxySaving || !proxyLoaded}
                onClick={handleSaveProxies}>
                {proxySaving ? 'Saving…' : 'Save'}
              </Button>
              <Button variant="secondary" style={{ fontSize: 'var(--text-sm)', padding: '8px 14px' }}
                disabled={proxyTesting || !proxyLoaded || !proxyText.trim()}
                title="Ask each proxy in the box which IP it exits from (contacts an IP-echo service, never a target)"
                onClick={handleTestProxies}>
                {proxyTesting ? 'Testing…' : 'Test'}
              </Button>
            </div>

            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 10, lineHeight: 1.55, display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div>
                <strong>Per-Host.</strong> Each target keeps seeing one source IP, so it looks like a single
                client. Different hosts spread across the pool.
              </div>
              <div>
                <strong>Round-Robin.</strong> Rotates to the next proxy on every request. Maximal spread, but
                one host hops between IPs mid-scan.
              </div>
              <div style={{ opacity: 0.85 }}>
                Saved to <code style={{ fontSize: 'var(--text-2xs)' }}>config.yaml</code> under <code style={{ fontSize: 'var(--text-2xs)' }}>osint.egress</code>; applies to the next scan.
              </div>
            </div>

            {proxyResult && (
              <div style={{ marginTop: 12, padding: '6px 9px', borderRadius: 4, fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)',
                background: proxyResult.ok ? 'rgba(34,197,94,0.1)' : 'rgba(239,68,68,0.1)',
                border: `1px solid ${proxyResult.ok ? 'rgba(34,197,94,0.3)' : 'rgba(239,68,68,0.3)'}`,
                color: proxyResult.ok ? 'var(--green)' : 'var(--red)' }}>
                {proxyResult.msg}
              </div>
            )}

            {proxyProbe && (() => {
              const good = proxyProbe.results.filter(r => r.ok && !r.same_as_direct).length;
              const total = proxyProbe.results.length;
              return (
                <div style={{ marginTop: 12, fontSize: 'var(--text-sm)' }} aria-live="polite">
                  <div style={{ color: good === total ? 'var(--green)' : 'var(--text-primary)', fontWeight: 600, marginBottom: 6 }}>
                    {good} of {total} working
                    <span data-nogreek style={{ fontWeight: 400, color: 'var(--text-muted)', marginLeft: 8, fontFamily: 'var(--font-mono)' }}>
                      direct exit: {proxyProbe.direct_ip ?? 'unknown'}
                    </span>
                  </div>
                  <ul data-nogreek style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 4,
                    fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' }}>
                    {proxyProbe.results.map((r, i) => {
                      const leak = r.same_as_direct;
                      const color = !r.ok ? 'var(--red)' : leak ? 'var(--orange)' : 'var(--green)';
                      return (
                        <li key={i} style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'baseline' }}>
                          <span style={{ color, minWidth: 14 }}>{!r.ok ? '✕' : leak ? '!' : '✓'}</span>
                          <span style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>{r.proxy}</span>
                          <span style={{ color }}>
                            {!r.ok ? r.error
                              : leak ? `exits as ${r.ip}, your own IP (not hiding you)`
                              : `exits as ${r.ip} · ${r.ms} ms`}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              );
            })()}
          </div>
        )}

      </div>
    </div>
  );
}
