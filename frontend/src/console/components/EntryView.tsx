// One output entry (§3.3): a header line with the command and actions, and the
// streamed body rendered from ANSI with recognized entities (§6.4).

import { type CSSProperties, type ReactNode, memo, useEffect, useMemo, useRef, useState } from "react";
import { type Line, type Style, lineText, plainText, renderAnsi } from "../lib/ansi";
import { copyText, downloadText, safeFilename } from "../lib/dom";
import { ENTITY_LABELS, ENTITY_NAMES, type Entity, type EntityKind, countEntities, entityHost, extractAll, findEntities } from "../lib/entities";
import type { OutputEntry } from "../model/sessionSet";
import { Icon } from "./icons";

export interface EntryActions {
  onToggleCollapse: (sessionId: number, entryId: number) => void;
  onToggleWrap: (sessionId: number, entryId: number) => void;
  onRerun: (sessionId: number, command: string) => void;
  onEdit: (sessionId: number, command: string) => void;
  onInsert: (sessionId: number, text: string) => void;
  onAddResource: (host: string) => void;
  onSaveSnippet: (name: string, text: string) => void;
  notify: (message: string) => void;
  isAllowed: (host: string) => boolean;
}

interface Props extends EntryActions {
  sessionId: number;
  entry: OutputEntry;
  wrap: boolean;
  filter: string;
  canRun: boolean;
}

const LINKIFY_LIMIT = 3000; // lines; beyond this, render plain for speed

function styleCss(s: Style): CSSProperties | undefined {
  if (s.fg === undefined && s.bg === undefined && !s.bold && !s.dim && !s.italic && !s.underline && !s.inverse) return undefined;
  const col = (c?: string) => (c === undefined ? undefined : /^\d+$/.test(c) ? `var(--ansi-${c})` : c);
  let fg = col(s.fg);
  let bg = col(s.bg);
  if (s.inverse) [fg, bg] = [bg ?? "var(--term-bg)", fg ?? "var(--term-fg)"];
  return {
    color: fg,
    background: bg,
    fontWeight: s.bold ? 700 : undefined,
    opacity: s.dim ? 0.65 : undefined,
    fontStyle: s.italic ? "italic" : undefined,
    textDecoration: s.underline ? "underline" : undefined,
  };
}

function renderLine(line: Line, linkify: boolean, onEntity: (e: Entity, el: HTMLElement) => void): ReactNode[] {
  const entities = linkify ? findEntities(lineText(line)) : [];
  const out: ReactNode[] = [];
  let offset = 0;
  let ei = 0;
  let key = 0;
  for (const seg of line) {
    const css = styleCss(seg.style);
    let pos = 0;
    while (pos < seg.text.length) {
      const abs = offset + pos;
      while (ei < entities.length && entities[ei].end <= abs) ei++;
      const e = entities[ei];
      if (e && e.start <= abs) {
        const take = Math.min(seg.text.length, e.end - offset);
        const ent = e;
        out.push(
          <button
            key={key++}
            type="button"
            className={`entity entity-${e.kind}`}
            style={css}
            title={`${ENTITY_NAMES[e.kind]}: ${e.value}`}
            onClick={(ev) => onEntity(ent, ev.currentTarget)}
          >
            {seg.text.slice(pos, take)}
          </button>,
        );
        pos = take;
      } else {
        const stop = e ? Math.min(seg.text.length, e.start - offset) : seg.text.length;
        out.push(
          <span key={key++} style={css}>
            {seg.text.slice(pos, stop)}
          </span>,
        );
        pos = stop;
      }
    }
    offset += seg.text.length;
  }
  return out;
}

function StatusBadge({ entry }: { entry: OutputEntry }) {
  const dur = entry.endedAt && entry.startedAt ? `${((entry.endedAt - entry.startedAt) / 1000).toFixed(1)}s` : "";
  switch (entry.status) {
    case "running":
      return <span className="badge badge-running"><span className="spinner" aria-hidden="true" />running</span>;
    case "done":
      return <span className={`badge ${entry.exitCode === 0 ? "badge-ok" : "badge-err"}`} title={dur}>exit {entry.exitCode ?? "?"}{dur && <span className="badge-dur"> · {dur}</span>}</span>;
    case "blocked":
      return <span className="badge badge-warn">blocked</span>;
    case "halted":
      return <span className="badge badge-muted">halted</span>;
  }
}

interface Menu {
  entity: Entity;
  x: number;
  y: number;
}

// Cap the input to the ANSI grid builder so a long streaming scan can't make rendering O(n^2).
// ~400KB comfortably covers renderAnsi's 5000-row display cap.
const RENDER_CAP = 400_000;

export const EntryView = memo(function EntryView(props: Props) {
  const { sessionId, entry, wrap, filter, canRun } = props;
  const root = useRef<HTMLDivElement>(null);
  const [menu, setMenu] = useState<Menu | null>(null);
  const [extractOpen, setExtractOpen] = useState(false);
  const [extracted, setExtracted] = useState<{ kind: EntityKind; values: string[] } | null>(null);

  const raw = useMemo(() => entry.lines.join(""), [entry.lines]);
  // Only the last ~maxLines rows are ever shown, but renderAnsi builds a cell grid over its WHOLE
  // input before slicing. On a long streaming scan `raw` grows every flush, so rendering the full
  // buffer each time is O(n^2) and freezes the pane — cap the grid input to the visible tail.
  // (extract/copy/download still operate on the full `raw`.)
  const renderSrc = useMemo(() => (raw.length > RENDER_CAP ? raw.slice(-RENDER_CAP) : raw), [raw]);
  const rendered = useMemo(() => renderAnsi(renderSrc), [renderSrc]);
  const counts = useMemo(() => (extractOpen ? countEntities(plainText(raw)) : null), [extractOpen, raw]);

  const f = filter.trim().toLowerCase();
  const commandMatches = !f || entry.command.toLowerCase().includes(f);
  const visibleLines = useMemo(() => {
    const all = rendered.lines.map((l, i) => ({ l, i }));
    return f ? all.filter(({ l }) => lineText(l).toLowerCase().includes(f)) : all;
  }, [rendered, f]);

  useEffect(() => {
    if (!menu && !extractOpen) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !root.current?.querySelector(".popover")?.contains(e.target as Node)) {
        setMenu(null);
        setExtractOpen(false);
      }
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", close);
    };
  }, [menu, extractOpen]);

  if (f && !commandMatches && visibleLines.length === 0) return null;
  const linesToShow = f && commandMatches && visibleLines.length === 0 ? rendered.lines.map((l, i) => ({ l, i })) : visibleLines;
  const linkify = rendered.lines.length <= LINKIFY_LIMIT;

  const openEntity = (e: Entity, el: HTMLElement) => {
    const box = root.current!.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    setMenu({ entity: e, x: r.left - box.left, y: r.bottom - box.top + 4 });
  };

  const copy = async (text: string, what: string) => props.notify((await copyText(text)) ? `Copied ${what}` : "Copy failed");

  const m = menu?.entity;
  const host = m ? entityHost(m) : null;

  return (
    <div className={`entry entry-${entry.status}`} ref={root}>
      <div className="entry-head">
        <button type="button" className="icon-btn chevron" aria-expanded={!entry.collapsed} aria-label={entry.collapsed ? "Expand output" : "Collapse output"} onClick={() => props.onToggleCollapse(sessionId, entry.id)}>
          {Icon.chevron(!entry.collapsed)}
        </button>
        <button type="button" className="entry-cmd" title="Copy command" onClick={() => copy(entry.command, "command")}>
          <span className="prompt" aria-hidden="true">$</span>
          {entry.command}
        </button>
        <StatusBadge entry={entry} />
        <div className="entry-actions">
          <button type="button" className="icon-btn" title="Re-run" aria-label="Re-run" disabled={!canRun} onClick={() => props.onRerun(sessionId, entry.command)}>
            {Icon.rerun()}
          </button>
          <button type="button" className="icon-btn" title="Edit & re-run" aria-label="Edit and re-run" onClick={() => props.onEdit(sessionId, entry.command)}>
            {Icon.edit()}
          </button>
          <button type="button" className="icon-btn" title="Copy output" aria-label="Copy output" onClick={() => copy(plainText(raw), "output")}>
            {Icon.copy()}
          </button>
          <button type="button" className={`icon-btn ${wrap ? "" : "is-on"}`} title={wrap ? "Disable soft wrap" : "Enable soft wrap"} aria-label="Toggle soft wrap" aria-pressed={!wrap} onClick={() => props.onToggleWrap(sessionId, entry.id)}>
            {Icon.wrap()}
          </button>
          <button type="button" className="icon-btn" title="Download as text" aria-label="Download output as text" onClick={() => downloadText(`${safeFilename(entry.command)}.txt`, `$ ${entry.command}\n${plainText(raw)}\n`)}>
            {Icon.download()}
          </button>
          <button type="button" className={`icon-btn ${extractOpen ? "is-on" : ""}`} title="Extract all…" aria-label="Extract all" aria-haspopup="menu" aria-expanded={extractOpen} onClick={() => setExtractOpen((o) => !o)}>
            {Icon.extract()}
          </button>
        </div>
        {extractOpen && counts && (
          <div className="popover popover-right" role="menu">
            <div className="popover-title">Extract all</div>
            {(Object.keys(counts) as EntityKind[]).map((k) => (
              <button
                key={k}
                type="button"
                role="menuitem"
                className="popover-item"
                disabled={counts[k] === 0}
                onClick={() => {
                  setExtracted({ kind: k, values: extractAll(plainText(raw), k) });
                  setExtractOpen(false);
                }}
              >
                <span>{ENTITY_LABELS[k]}</span>
                <span className="count">{counts[k]}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {entry.note && (entry.status === "blocked" || entry.status === "halted") && <div className={`entry-note note-${entry.status}`}>{entry.note}</div>}

      {extracted && (
        <div className="extract">
          <div className="extract-head">
            <strong>{ENTITY_LABELS[extracted.kind]}</strong> <span className="muted">({extracted.values.length})</span>
            <div className="extract-actions">
              <button type="button" className="btn btn-sm" onClick={() => copy(extracted.values.join("\n"), `${extracted.values.length} values`)}>Copy list</button>
              <button type="button" className="btn btn-sm" onClick={() => props.onInsert(sessionId, extracted.values.join(" "))}>Insert into input</button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  props.onSaveSnippet(`${ENTITY_LABELS[extracted.kind]} from “${entry.command}”`, extracted.values.join(" "));
                }}
              >
                Save as snippet
              </button>
              <button type="button" className="icon-btn" aria-label="Close extracted list" onClick={() => setExtracted(null)}>
                {Icon.close()}
              </button>
            </div>
          </div>
          <div className="chips">
            {extracted.values.map((v) => (
              <code key={v} className="chip">{v}</code>
            ))}
          </div>
        </div>
      )}

      {!entry.collapsed && (linesToShow.length > 0 || rendered.truncated > 0) && (
        <div className={`entry-body ${wrap ? "wrap" : "nowrap"}`}>
          {rendered.truncated > 0 && <div className="muted trunc">… {rendered.truncated} earlier lines not shown (download for the full output)</div>}
          {linesToShow.map(({ l, i }) => (
            <div key={i} className="line">
              {l.length ? renderLine(l, linkify, openEntity) : "​"}
            </div>
          ))}
        </div>
      )}

      {menu && m && (
        <div className="popover" role="menu" style={{ left: Math.max(0, menu.x), top: menu.y }}>
          <div className="popover-title">
            <code>{m.value}</code>
          </div>
          {m.kind === "url" && (
            <a className="popover-item" role="menuitem" href={m.value} target="_blank" rel="noopener noreferrer" onClick={() => setMenu(null)}>
              Open in new tab
            </a>
          )}
          <button type="button" role="menuitem" className="popover-item" onClick={() => (props.onInsert(sessionId, m.value), setMenu(null))}>
            Use in a follow-up command
          </button>
          <button type="button" role="menuitem" className="popover-item" onClick={() => (copy(m.value, m.value), setMenu(null))}>
            Copy
          </button>
          {host && (
            <button type="button" role="menuitem" className="popover-item" disabled={props.isAllowed(host)} onClick={() => (props.onAddResource(host), setMenu(null))}>
              {props.isAllowed(host) ? `${host} is allow-listed` : `Add ${host} to allow-list…`}
            </button>
          )}
        </div>
      )}
    </div>
  );
});
