// The cooked-mode input line (§3.2): editing, history recall, Tab completion,
// reverse history search (§6.2) and the live pre-flight indicator (§6.1).
// Everything here only fills the input; submitting hands one string to the run path.

import { memo, useCallback, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type Ref } from "react";
import type { Catalog } from "../shared/catalog";
import { type Analysis, type PolicyContext, analyze } from "../shared/policy";
import { type CompletionItem, type CompletionTarget, applyCompletion, complete, completePaths } from "../completion/completion";
import { api } from "../lib/api";
import { fuzzyFilter } from "../lib/fuzzy";
import { type HistoryNav, historyStep, idleNav, mergeHistories } from "../model/history";

export interface InputHandle {
  focus: () => void;
  /** Insert text at the cursor (with separating spaces). */
  insert: (text: string) => void;
  /** Replace the whole input and focus it. */
  setValue: (text: string) => void;
}

interface Props {
  handleRef: Ref<InputHandle>;
  sessionId: number;
  projectId: string;
  value: string;
  history: string[];
  running: boolean;
  /** Show the keyboard hint when the input is empty (only the focused pane does). */
  showHint: boolean;
  ctx: PolicyContext;
  catalog: Catalog;
  getProjectHistory: () => string[];
  onChange: (sessionId: number, value: string) => void;
  onSubmit: (sessionId: number, command: string) => void;
  onStop: (sessionId: number) => void;
  onClear: (sessionId: number) => void;
}

interface Chooser {
  items: CompletionItem[];
  index: number;
  target: CompletionTarget;
}

function Preflight({ analysis }: { analysis: Analysis | null; showHint: boolean }) {
  // No idle keyboard-hint line: the foot only shows live allow/confirm/deny preflight while typing.
  if (!analysis) return null;
  const d = analysis.decision;
  const chain = analysis.steps.length > 1 ? `${analysis.steps.length}-step chain · ` : "";
  if (d.kind === "allow") return <span className="preflight preflight-allow"><i aria-hidden="true" />{chain}allow</span>;
  if (d.kind === "confirm") return <span className="preflight preflight-confirm" title={d.prompt}><i aria-hidden="true" />{chain}needs confirm · tier {d.tier} — {d.prompt}</span>;
  const unknown = analysis.issues.find((i) => i.code === "unknown-command");
  return <span className="preflight preflight-deny" title={d.reason}><i aria-hidden="true" />{chain}{unknown ? "unknown command" : "deny"} — {d.reason}</span>;
}

/** Backdrop that highlights risky spans behind the (transparent) textarea. */
function Highlights({ value, analysis }: { value: string; analysis: Analysis | null }) {
  const ranges: Array<{ start: number; end: number; cls: string }> = [];
  if (analysis) {
    for (const r of analysis.resources) {
      if (r.inScope === false) ranges.push({ start: r.start, end: r.end, cls: "hl-deny" });
      else if (r.inScope === null) ranges.push({ start: r.start, end: r.end, cls: "hl-confirm" });
    }
    for (const i of analysis.issues) {
      if (i.code === "operator" || i.code === "unknown-command" || i.code === "unknown-subcommand" || i.code === "missing-value") ranges.push({ start: i.start, end: i.end, cls: "hl-deny" });
      if (i.code === "unknown-flag") ranges.push({ start: i.start, end: i.end, cls: "hl-confirm" });
    }
  }
  ranges.sort((a, b) => a.start - b.start);
  const parts: ReactNode[] = [];
  let pos = 0;
  ranges.forEach((r, k) => {
    if (r.start < pos) return;
    parts.push(value.slice(pos, r.start));
    parts.push(
      <mark key={k} className={r.cls}>
        {value.slice(r.start, r.end)}
      </mark>,
    );
    pos = r.end;
  });
  parts.push(value.slice(pos) + "​");
  return (
    <div className="input-backdrop" aria-hidden="true">
      {parts}
    </div>
  );
}

export const InputLine = memo(function InputLine(props: Props) {
  const { sessionId, projectId, value, history, running, ctx, catalog, onChange, onSubmit, onStop, onClear, getProjectHistory } = props;
  const ta = useRef<HTMLTextAreaElement>(null);
  const nav = useRef<HistoryNav>(idleNav);
  const pendingCursor = useRef<number | null>(null);
  const [chooser, setChooser] = useState<Chooser | null>(null);
  const [search, setSearch] = useState<{ query: string; index: number } | null>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const compSeq = useRef(0);

  const analysis = useMemo(() => (value.trim() ? analyze(value, ctx, catalog) : null), [value, ctx, catalog]);
  const compCtx = useMemo(() => ({ catalog, resources: ctx.allowedResources }), [ctx, catalog]);

  const setValueAt = useCallback(
    (v: string, cursor?: number) => {
      pendingCursor.current = cursor ?? v.length;
      onChange(sessionId, v);
    },
    [onChange, sessionId],
  );

  useLayoutEffect(() => {
    if (pendingCursor.current !== null && ta.current) {
      ta.current.setSelectionRange(pendingCursor.current, pendingCursor.current);
      pendingCursor.current = null;
    }
  });

  // Auto-size: start one line tall and grow with content (up to the CSS max-height,
  // after which it scrolls). Runs after every value change.
  useLayoutEffect(() => {
    const el = ta.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }, [value]);

  useImperativeHandle(
    props.handleRef,
    () => ({
      focus: () => ta.current?.focus(),
      insert: (text: string) => {
        const el = ta.current;
        const at = el ? el.selectionStart : value.length;
        const before = value.slice(0, at);
        const after = value.slice(at);
        const pre = before && !/\s$/.test(before) ? " " : "";
        const post = after && !/^\s/.test(after) ? " " : "";
        const next = before + pre + text + post + after;
        setValueAt(next, (before + pre + text).length);
        el?.focus();
      },
      setValue: (text: string) => {
        nav.current = idleNav;
        setValueAt(text);
        ta.current?.focus();
      },
    }),
    [value, setValueAt],
  );

  const accept = (target: CompletionTarget, item: CompletionItem) => {
    const r = applyCompletion(value, target, item);
    setChooser(null);
    setValueAt(r.value, r.cursor);
  };

  const runCompletion = async () => {
    const cursor = ta.current?.selectionStart ?? value.length;
    const seq = ++compSeq.current;
    const { target, items } = complete(value, cursor, compCtx);
    let all = items;
    if (all.length === 0) all = await completePaths(target, (prefix) => api.paths(projectId, prefix)).catch(() => []);
    if (seq !== compSeq.current) return; // input changed while waiting
    if (all.length === 1) accept(target, all[0]);
    else if (all.length > 1) setChooser({ items: all.slice(0, 50), index: 0, target });
  };

  // Keep an open chooser in sync with what is typed.
  useEffect(() => {
    if (!chooser) return;
    const cursor = ta.current?.selectionStart ?? value.length;
    const { target, items } = complete(value, cursor, compCtx);
    if (items.length === 0 && chooser.items[0]?.kind !== "path") setChooser(null);
    else if (items.length > 0) setChooser((c) => (c ? { items: items.slice(0, 50), index: Math.min(c.index, items.length - 1), target } : c));
  }, [value]);

  const submit = () => {
    const cmd = value.trim();
    if (!cmd || running) return;
    nav.current = idleNav;
    setChooser(null);
    onSubmit(sessionId, cmd);
  };

  const searchMatches = useMemo(() => {
    if (!search) return [];
    const pool = mergeHistories(getProjectHistory(), history);
    return fuzzyFilter(pool, search.query, (x) => x, 8).map((r) => r.item);
  }, [search, history, getProjectHistory]);

  const openSearch = () => {
    setChooser(null);
    setSearch({ query: "", index: 0 });
    requestAnimationFrame(() => searchInput.current?.focus());
  };
  const closeSearch = (fill?: string) => {
    setSearch(null);
    if (fill !== undefined) {
      nav.current = idleNav;
      setValueAt(fill);
    }
    requestAnimationFrame(() => ta.current?.focus());
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const el = e.currentTarget;
    const ctrl = e.ctrlKey || e.metaKey;

    if (chooser) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const d = e.key === "ArrowDown" ? 1 : -1;
        setChooser({ ...chooser, index: (chooser.index + d + chooser.items.length) % chooser.items.length });
        return;
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault();
        accept(chooser.target, chooser.items[chooser.index]);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        setChooser(null);
        return;
      }
    }

    if (e.key === "Tab" && !e.shiftKey && !ctrl && !e.altKey) {
      e.preventDefault();
      void runCompletion();
      return;
    }
    if (e.key === "Enter") {
      if (e.shiftKey && !ctrl) return; // newline for multi-line commands
      e.preventDefault();
      submit();
      return;
    }
    const collapsed = el.selectionStart === el.selectionEnd;
    if (e.key === "ArrowUp" && collapsed && !value.slice(0, el.selectionStart).includes("\n")) {
      const r = historyStep(history, nav.current, value, -1);
      e.preventDefault();
      if (r) {
        nav.current = r.nav;
        setValueAt(r.value);
      }
      return;
    }
    if (e.key === "ArrowDown" && collapsed && !value.slice(el.selectionEnd).includes("\n")) {
      const r = historyStep(history, nav.current, value, 1);
      if (r) {
        e.preventDefault();
        nav.current = r.nav;
        setValueAt(r.value);
      }
      return;
    }
    if (ctrl && e.key.toLowerCase() === "r") {
      e.preventDefault();
      openSearch();
      return;
    }
    if (ctrl && e.key.toLowerCase() === "c" && running && collapsed) {
      e.preventDefault();
      onStop(sessionId);
      return;
    }
    if (ctrl && e.key.toLowerCase() === "l") {
      e.preventDefault();
      onClear(sessionId);
    }
  };

  const onSearchKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!search) return;
    const n = searchMatches.length;
    if ((e.ctrlKey && e.key.toLowerCase() === "r") || e.key === "ArrowDown") {
      e.preventDefault();
      if (n) setSearch({ ...search, index: (search.index + 1) % n });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (n) setSearch({ ...search, index: (search.index - 1 + n) % n });
    } else if (e.key === "Enter") {
      e.preventDefault();
      closeSearch(searchMatches[search.index]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeSearch();
    }
  };

  const chooserId = `chooser-${projectId}-${sessionId}`;

  return (
    <div className="input-area">
      {search && (
        <div className="rsearch">
          <label className="rsearch-bar">
            <span className="rsearch-label">history search</span>
            <input
              ref={searchInput}
              value={search.query}
              placeholder="type to fuzzy-search this project's history…"
              aria-label="Search command history"
              onChange={(e) => setSearch({ query: e.target.value, index: 0 })}
              onKeyDown={onSearchKey}
              onBlur={() => setTimeout(() => setSearch(null), 150)}
            />
          </label>
          <ul className="rsearch-list" role="listbox" aria-label="History matches">
            {searchMatches.length === 0 && <li className="muted">no matches</li>}
            {searchMatches.map((m, i) => (
              <li key={m} role="option" aria-selected={i === search.index} className={i === search.index ? "is-active" : ""} onMouseDown={(e) => (e.preventDefault(), closeSearch(m))}>
                {m}
              </li>
            ))}
          </ul>
        </div>
      )}

      {chooser && (
        <ul className="chooser" id={chooserId} role="listbox" aria-label="Completions">
          {chooser.items.map((it, i) => (
            <li
              key={`${it.kind}:${it.value}`}
              id={`${chooserId}-${i}`}
              role="option"
              aria-selected={i === chooser.index}
              className={i === chooser.index ? "is-active" : ""}
              onMouseDown={(e) => {
                e.preventDefault();
                accept(chooser.target, it);
              }}
            >
              <span className={`kind kind-${it.kind}`}>{it.kind}</span>
              <span className="val">{it.label ?? it.value}</span>
              {it.detail && <span className="detail">{it.detail}</span>}
            </li>
          ))}
        </ul>
      )}

      <div className={`input-wrap ${running ? "is-running" : ""}`}>
        <span className="input-prompt" aria-hidden="true">{running ? "…" : "$"}</span>
        <div className="input-stack">
          <Highlights value={value} analysis={analysis} />
          <textarea
            ref={ta}
            className="input"
            rows={1}
            value={value}
            spellCheck={false}
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            aria-label="Command"
            aria-autocomplete="list"
            aria-controls={chooser ? chooserId : undefined}
            aria-activedescendant={chooser ? `${chooserId}-${chooser.index}` : undefined}
            placeholder={running ? "running — Ctrl+C or Stop to interrupt" : "type a command…"}
            onChange={(e) => {
              nav.current = idleNav;
              onChange(sessionId, e.target.value);
            }}
            onKeyDown={onKeyDown}
            onBlur={() => setChooser(null)}
          />
        </div>
      </div>
      <div className="input-foot">
        <Preflight analysis={analysis} showHint={props.showHint} />
      </div>
    </div>
  );
});
