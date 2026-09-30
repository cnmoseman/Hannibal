// App shell: project selection, tabs, tiled panes, and the one execution path.
// Every run goes: input → streamRun (server validates/confirms/executes/audits)
// → control markers handled here. The client never decides authorization.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./styles.css";
import type { ProjectInfo, RunMeta } from "./shared/api";
import { DEFAULT_CATALOG, withTools, type Catalog } from "./shared/catalog";
import type { PolicyContext } from "./shared/policy";
import { isAllowed } from "./shared/resources";
import { AuditPanel, Toasts } from "./components/AuditPanel";
import { CommandPalette, type PaletteItem } from "./components/CommandPalette";
import { type DialogRequest, DialogHost } from "./components/Dialogs";
import { Icon } from "./components/icons";
import type { InputHandle } from "./components/InputLine";
import { Pane, type PaneActions } from "./components/Pane";
import { LayoutPicker, TabStrip } from "./components/TabStrip";
import { plainText } from "./lib/ansi";
import { api, streamRun } from "./lib/api";
import { downloadText, safeFilename } from "./lib/dom";
import { redact } from "./shared/redact";
import { addProjectHistory, getProjectHistory, getSnippets, getTheme, saveSnippet, setTheme, type Snippet, type Theme } from "./lib/storage";
import { mergeHistories } from "./model/history";
import {
  LAYOUTS,
  type LayoutKey,
  type OutputEntry,
  addSession,
  appendOutput,
  autoTitle,
  clearOutputs,
  closeSession,
  finalize,
  focusSession,
  getSession,
  recordHistory,
  renameSession,
  setDraft,
  setLayout,
  setSearch,
  startEntry,
  toggleCollapse,
  toggleWrap,
  updateEntry,
  visibleSessions,
} from "./model/sessionSet";
import { ConsoleStore, useSessionSet } from "./model/store";

const NARROW_ENTER = 720; // px: collapse tiled layouts to one pane below this…
const NARROW_EXIT = 780; // …and restore above this (hysteresis: no oscillation)

interface ActiveRun {
  controller: AbortController;
  entryId: number;
  haltNote: string;
}

const runKey = (projectId: string, sessionId: number) => `${projectId}:${sessionId}`;

function readStoredProject(): string | null {
  try {
    return localStorage.getItem("console.project");
  } catch {
    return null;
  }
}

export function App({ engagementId, onRun }: { engagementId?: string; onRun?: () => void } = {}) {
  // Embedded = mounted inside HC bound to the active engagement (no standalone project picker
  // or theme control; HC owns those). Standalone = the reference dev server.
  const embedded = engagementId !== undefined;
  const onRunRef = useRef(onRun);
  onRunRef.current = onRun;
  const store = useMemo(() => new ConsoleStore(), []);
  const [projects, setProjects] = useState<ProjectInfo[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [projectId, setProjectId] = useState<string>(() => engagementId ?? readStoredProject() ?? "");
  const projectRef = useRef(projectId);
  projectRef.current = projectId;

  const set = useSessionSet(store, projectId);
  const setRef = useRef(set);
  setRef.current = set;

  const runs = useRef(new Map<string, ActiveRun>());
  const [runningKeys, setRunningKeys] = useState<Set<string>>(new Set());
  const inputs = useRef(new Map<string, InputHandle>());

  const [dialogs, setDialogs] = useState<DialogRequest[]>([]);
  const dialogSeq = useRef(0);
  const [toasts, setToasts] = useState<Array<{ id: number; text: string }>>([]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [auditOpen, setAuditOpen] = useState(false);
  const [auditVersion, setAuditVersion] = useState(0);
  const [catalog, setCatalog] = useState<Catalog>(DEFAULT_CATALOG);
  const [toolsError, setToolsError] = useState(false);
  const [snippets, setSnippets] = useState<Snippet[]>([]);
  const [theme, setThemeState] = useState<Theme | null>(() => getTheme());
  const [narrow, setNarrow] = useState(false);
  const panesEl = useRef<HTMLElement>(null);

  // ---- projects --------------------------------------------------------------
  useEffect(() => {
    api
      .projects()
      .then((list) => {
        setProjects(list);
        setProjectId((cur) => {
          if (engagementId && list.some((p) => p.id === engagementId)) return engagementId;
          return list.some((p) => p.id === cur) ? cur : (list[0]?.id ?? "");
        });
      })
      .catch((err) => setLoadError((err as Error).message));
  }, [engagementId]);

  // When HC switches the active engagement while the console is mounted, follow it.
  useEffect(() => {
    if (engagementId) setProjectId(engagementId);
  }, [engagementId]);

  // Teach the catalog HC's real tools so commands like nmap are recognized. Best-effort, but a
  // failure is surfaced (toolsError) so the palette/completion isn't silently missing the registry.
  const loadTools = useCallback(() => {
    api.tools()
      .then((t) => { setCatalog(withTools(DEFAULT_CATALOG, t)); setToolsError(false); })
      .catch(() => setToolsError(true));
  }, []);
  useEffect(() => { loadTools(); }, [loadTools]);

  const project = projects?.find((p) => p.id === projectId) ?? null;
  const projectsRef = useRef(projects);
  projectsRef.current = projects;

  const ctx: PolicyContext = useMemo(
    () => ({ projectId, allowedResources: project?.allowedResources ?? [], user: "", scopeMode: project?.scopeMode, highImpact: project?.highImpact }),
    [projectId, project],
  );

  useEffect(() => {
    setSnippets(projectId ? getSnippets(projectId) : []);
    try {
      if (projectId) localStorage.setItem("console.project", projectId);
    } catch {
      /* ignore */
    }
  }, [projectId]);

  // ---- theme -------------------------------------------------------------------
  useEffect(() => {
    if (embedded) return; // HC owns the document theme when the console is embedded
    if (theme) document.documentElement.setAttribute("data-theme", theme);
  }, [theme, embedded]);
  const toggleTheme = useCallback(() => {
    const current = document.documentElement.getAttribute("data-theme") ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next: Theme = current === "dark" ? "light" : "dark";
    setTheme(next);
    setThemeState(next);
  }, []);

  // ---- width collapse with hysteresis -------------------------------------------
  useEffect(() => {
    const el = panesEl.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => {
      const w = entry.contentRect.width;
      setNarrow((n) => (n ? w < NARROW_EXIT : w < NARROW_ENTER));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [projects]);

  // ---- toasts & dialogs ------------------------------------------------------------
  const notify = useCallback((text: string) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-3), { id, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3200);
  }, []);

  function ask<T>(make: (id: number, resolve: (v: T) => void) => DialogRequest, cancelValue: T, signal?: AbortSignal): Promise<T> {
    return new Promise<T>((resolve) => {
      const id = ++dialogSeq.current;
      let settled = false;
      const done = (v: T) => {
        if (settled) return;
        settled = true;
        setDialogs((d) => d.filter((x) => x.id !== id));
        resolve(v);
      };
      setDialogs((d) => [...d, make(id, done)]);
      signal?.addEventListener("abort", () => done(cancelValue), { once: true });
    });
  }

  // ---- the execution path ------------------------------------------------------------
  const markRunning = (key: string, on: boolean) =>
    setRunningKeys((prev) => {
      const next = new Set(prev);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });

  const run = useCallback(async (sessionId: number, command: string, source: RunMeta["source"] = "input") => {
    const pid = projectRef.current;
    const cmd = command.trim();
    const key = runKey(pid, sessionId);
    if (!pid || !cmd || runs.current.has(key)) return;

    addProjectHistory(pid, cmd);
    let entryId = -1;
    store.update(pid, (s) => {
      let n = recordHistory(s, sessionId, cmd);
      n = autoTitle(n, sessionId, cmd);
      if (source === "input") n = setDraft(n, sessionId, "");
      const r = startEntry(n, sessionId, cmd);
      entryId = r.entryId;
      return r.set;
    });
    if (entryId < 0) return;

    const active: ActiveRun = { controller: new AbortController(), entryId, haltNote: "stopped" };
    runs.current.set(key, active);
    markRunning(key, true);
    const signal = active.controller.signal;

    let buffer = "";
    let timer: ReturnType<typeof setTimeout> | null = null;
    const flush = () => {
      if (timer) clearTimeout(timer);
      timer = null;
      if (!buffer) return;
      const text = buffer;
      buffer = "";
      store.update(pid, (s) => appendOutput(s, sessionId, entryId, text));
    };
    const onText = (t: string) => {
      buffer += t;
      if (!timer) timer = setTimeout(flush, 40);
    };
    const patch = (p: Partial<OutputEntry>) => {
      flush();
      store.update(pid, (s) => updateEntry(s, sessionId, entryId, (e) => ({ ...e, ...p })));
    };
    const stopNote = () => (signal.aborted ? { status: "halted" as const, note: active.haltNote } : null);

    const meta: RunMeta = { source };
    try {
      for (let round = 0; round < 4; round++) {
        const end = await streamRun({ projectId: pid, command: cmd, meta }, signal, onText);
        flush();
        if (end.kind === "exit") {
          patch({ status: "done", exitCode: end.code, endedAt: Date.now(), note: undefined });
          // Real completion only: finished side effects.
          setAuditVersion((v) => v + 1);
          onRunRef.current?.(); // let HC refresh its own Audit tab
          if (document.hidden || projectRef.current !== pid || setRef.current.activeId !== sessionId) notify(`✓ ${cmd} — exit ${end.code}`);
          return;
        }
        if (end.kind === "confirm") {
          patch({ status: "blocked", note: `awaiting confirmation (tier ${end.tier})` });
          const ok = await ask<boolean>((id, resolve) => ({ id, kind: "confirm", tier: end.tier, prompt: end.prompt, command: cmd, resolve }), false, signal);
          if (!ok) return patch({ ...(stopNote() ?? { status: "blocked", note: "not confirmed" }), endedAt: Date.now() });
          meta.approvalToken = end.token;
          patch({ status: "running", note: undefined });
          continue;
        }
        if (end.kind === "elevation") {
          patch({ status: "blocked", note: "awaiting elevation" });
          const secret = await ask<string | null>((id, resolve) => ({ id, kind: "elevation", command: cmd, resolve }), null, signal);
          if (secret === null) return patch({ ...(stopNote() ?? { status: "blocked", note: "elevation cancelled" }), endedAt: Date.now() });
          meta.elevationSecret = secret;
          patch({ status: "running", note: undefined });
          continue;
        }
        if (end.kind === "blocked") return patch({ status: "blocked", note: end.reason, endedAt: Date.now() });
        if (end.kind === "aborted") return patch({ status: "halted", note: active.haltNote, endedAt: Date.now() });
        return patch({ status: "halted", note: `interrupted: ${end.error}`, endedAt: Date.now() });
      }
      patch({ status: "blocked", note: "confirmation did not complete", endedAt: Date.now() });
    } finally {
      meta.elevationSecret = undefined;
      runs.current.delete(key);
      markRunning(key, false);
    }
  }, []);

  const stop = useCallback((sessionId: number) => {
    runs.current.get(runKey(projectRef.current, sessionId))?.controller.abort();
  }, []);

  // ---- project switching: stop streams, finalize, reset pane-local state ----------------
  const switchProject = useCallback(
    (next: string) => {
      const prev = projectRef.current;
      if (next === prev) return;
      for (const [key, r] of runs.current) {
        if (key.startsWith(`${prev}:`)) {
          r.haltNote = "stopped when leaving the project";
          r.controller.abort();
        }
      }
      store.update(prev, (s) => finalize(s));
      inputs.current.clear();
      setAuditOpen(false);
      setProjectId(next);
    },
    [store],
  );

  // ---- pane actions (all stable) -------------------------------------------------------
  const apply = useCallback((fn: Parameters<ConsoleStore["update"]>[1]) => store.update(projectRef.current, fn), [store]);

  const addResource = useCallback(
    async (host: string) => {
      const pid = projectRef.current;
      const p = projectsRef.current?.find((x) => x.id === pid);
      if (!p) return;
      const ok = await ask<boolean>((id, resolve) => ({ id, kind: "allow-list", host, projectName: p.name, resolve }), false);
      if (!ok) return;
      try {
        const updated = await api.addResource(pid, host);
        setProjects((list) => list?.map((x) => (x.id === updated.id ? updated : x)) ?? null);
        notify(`Added ${host} to the allow-list`);
      } catch (err) {
        notify(`Could not add ${host}: ${(err as Error).message}`);
      }
    },
    [notify],
  );

  const doSaveSnippet = useCallback(
    (name: string, text: string) => {
      setSnippets(saveSnippet(projectRef.current, name, redact(text)));
      notify(`Saved snippet “${name}”`);
    },
    [notify],
  );

  const allowedCheck = useCallback((host: string) => isAllowed(host, ctx.allowedResources), [ctx]);

  const actions: PaneActions = useMemo(
    () => ({
      onFocus: (id) => apply((s) => focusSession(s, id)),
      onRun: (id, cmd) => void run(id, cmd, "input"),
      onStop: stop,
      onDraft: (id, v) => apply((s) => setDraft(s, id, v)),
      onRename: (id, t) => apply((s) => renameSession(s, id, t)),
      onSearch: (id, t) => apply((s) => setSearch(s, id, t)),
      onClear: (id) => apply((s) => clearOutputs(s, id)),
      onCloseTab: (id) => {
        stop(id);
        apply((s) => closeSession(s, id));
      },
      onToggleCollapse: (id, e) => apply((s) => toggleCollapse(s, id, e)),
      onToggleWrap: (id, e) => apply((s) => toggleWrap(s, id, e)),
      onRerun: (id, cmd) => void run(id, cmd, "rerun"),
      onAddResource: (host) => void addResource(host),
      onSaveSnippet: doSaveSnippet,
      notify,
      isAllowed: allowedCheck,
      registerInput: (id, h) => {
        const key = runKey(projectRef.current, id);
        if (h) inputs.current.set(key, h);
        else inputs.current.delete(key);
      },
      getProjectHistory: () => getProjectHistory(projectRef.current),
    }),
    [apply, run, stop, addResource, doSaveSnippet, notify, allowedCheck],
  );

  // ---- global keys ----------------------------------------------------------------
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Ctrl/Cmd+K — HC's app-level Ctrl+K palette was removed so the console owns this key.
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // ---- palette ----------------------------------------------------------------------
  const focusedInput = () => inputs.current.get(runKey(projectRef.current, setRef.current.activeId));
  const fillInput = (text: string) => requestAnimationFrame(() => focusedInput()?.setValue(text));

  const exportSession = () => {
    const s = getSession(setRef.current, setRef.current.activeId);
    if (!s) return;
    const text = s.outputs.map((o) => `$ ${redact(o.command)}\n${plainText(o.lines.join(""))}\n[${o.status}${o.exitCode !== undefined && o.exitCode !== null ? ` exit ${o.exitCode}` : ""}${o.note ? ` — ${o.note}` : ""}]\n`).join("\n");
    downloadText(`${safeFilename(s.title)}.txt`, text);
  };

  const paletteItems = (): PaletteItem[] => {
    const s = setRef.current;
    const active = getSession(s, s.activeId);
    const items: PaletteItem[] = [
      { id: "a-new", group: "Actions", label: "New tab", run: () => apply(addSession) },
      ...(Object.keys(LAYOUTS) as LayoutKey[]).map((k) => ({ id: `a-layout-${k}`, group: "Actions" as const, label: `Layout: ${LAYOUTS[k].label}`, run: () => apply((x) => setLayout(x, k)) })),
      { id: "a-clear", group: "Actions", label: "Clear output", detail: active?.title, run: () => apply((x) => clearOutputs(x, x.activeId)) },
      { id: "a-export", group: "Actions", label: "Export session transcript", detail: active?.title, run: exportSession },
      ...(active?.command.trim() ? [{ id: "a-snip", group: "Actions" as const, label: "Save input as snippet", detail: active.command, run: () => doSaveSnippet(active.command.slice(0, 40), active.command) }] : []),
      ...(embedded ? [] : [{ id: "a-audit", group: "Actions" as const, label: auditOpen ? "Hide audit log" : "Show audit log", run: () => setAuditOpen((o) => !o) }]),
      { id: "a-theme", group: "Actions", label: "Toggle light/dark theme", run: toggleTheme },
      ...s.sessions.map((t) => ({ id: `t-${t.id}`, group: "Tabs" as const, label: t.title, detail: t.id === s.activeId ? "focused" : undefined, run: () => apply((x) => focusSession(x, t.id)) })),
      ...catalog.map((c) => ({ id: `c-${c.name}`, group: "Commands" as const, label: c.name, detail: c.detail, run: () => fillInput(`${c.name} `) })),
      ...snippets.map((sn) => ({ id: `s-${sn.id}`, group: "Snippets" as const, label: sn.name, detail: sn.text, run: () => fillInput(sn.text) })),
      ...mergeHistories(getProjectHistory(projectRef.current), active?.history ?? [])
        .slice(0, 100)
        .map((h, i) => ({ id: `h-${i}`, group: "History" as const, label: h, run: () => fillInput(h) })),
    ];
    return items;
  };

  // ---- render --------------------------------------------------------------------------
  if (loadError) {
    return (
      <div className="cc-root">
        <div className="boot">
          <h1>Command console unavailable</h1>
          <p>{loadError}</p>
        </div>
      </div>
    );
  }
  // Still fetching the engagement list.
  if (!projects) return <div className="cc-root"><div className="boot muted">Loading…</div></div>;
  // Loaded, but nothing to bind to (no active engagement, empty list, or an id that matches no row):
  // show why instead of spinning on "Loading…" indefinitely.
  if (!project) {
    return (
      <div className="cc-root">
        <div className="boot">
          <h1>No engagement selected</h1>
          <p className="muted">{embedded
            ? "Pick or create an engagement in Hannibal to open its console."
            : "No engagements are available yet — create one first."}</p>
        </div>
      </div>
    );
  }

  const maxPanes = narrow ? 1 : LAYOUTS[set.layout].panes;
  const visible = visibleSessions(set, maxPanes);
  const effectiveLayout: LayoutKey = narrow ? "single" : set.layout;
  const runningIds = new Set([...runningKeys].filter((k) => k.startsWith(`${projectId}:`)).map((k) => Number(k.slice(projectId.length + 1))));

  return (
    <div className="cc-root">
    <div className="app">
      <header className="topbar">
        {!embedded && (
        <label className="project-select">
          <span className="sr-only">Project</span>
          <select value={projectId} onChange={(e) => switchProject(e.target.value)} aria-label="Project">
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        )}
        {/* Tabs live in the topbar itself (no separate engagement-name row above them). */}
        <TabStrip
          sessions={set.sessions}
          activeId={set.activeId}
          visibleIds={visible.map((s) => s.id)}
          runningIds={runningIds}
          onFocus={actions.onFocus}
          onRename={actions.onRename}
          onClose={actions.onCloseTab}
          onAdd={() => apply(addSession)}
        />
        {toolsError && (
          <button type="button" className="tools-warn" onClick={loadTools}
            title="Tool registry didn't load — the command list shows built-ins only and may be incomplete. Click to retry.">
            <svg width="13" height="13" viewBox="0 0 24 24" aria-hidden="true">
              <path fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" d="M12 4 3 20h18L12 4Z" />
              <path fill="currentColor" d="M11 10h2v5h-2zM11 16.5h2v2h-2z" />
            </svg>
            <span className="hide-sm">tools registry unavailable</span>
          </button>
        )}
        <LayoutPicker layout={set.layout} collapsed={narrow} onChange={(l) => apply((s) => setLayout(s, l))} />
        <button type="button" className="btn btn-sm btn-ghost" onClick={() => setPaletteOpen(true)} title="Command palette (Ctrl+K)">
          {Icon.search()} <span className="hide-sm">Palette</span> <kbd className="hide-sm">Ctrl K</kbd>
        </button>
        {!embedded && (
        <button type="button" className="icon-btn" aria-label="Toggle theme" title="Toggle theme" onClick={toggleTheme}>
          {Icon.theme()}
        </button>
        )}
      </header>

      <div className="workspace">
        <main ref={panesEl} className={`panes layout-${effectiveLayout}`}>
          {visible.map((s, i) => (
            <Pane
              key={runKey(projectId, s.id)}
              projectId={projectId}
              session={s}
              active={s.id === set.activeId}
              running={runningIds.has(s.id)}
              ctx={ctx}
              catalog={catalog}
              paneLabel={`Pane ${i + 1}`}
              {...actions}
            />
          ))}
        </main>
        {!embedded && auditOpen && <AuditPanel projectId={projectId} version={auditVersion} onClose={() => setAuditOpen(false)} />}
      </div>

      {paletteOpen && <CommandPalette items={paletteItems()} onClose={() => setPaletteOpen(false)} />}
      <DialogHost request={dialogs[0] ?? null} />
      <Toasts toasts={toasts} />
    </div>
    </div>
  );
}
