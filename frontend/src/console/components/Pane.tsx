// One tiled console pane: its own header, output, input and run/stop (§3, Phase 2).
// Memoized; every callback it receives is stable, so typing in one pane does
// not re-render the others.

import { memo, useCallback, useLayoutEffect, useRef, useState } from "react";
import type { PolicyContext } from "../shared/policy";
import type { Catalog } from "../shared/catalog";
import type { Session } from "../model/sessionSet";
import { type EntryActions, EntryView } from "./EntryView";
import { Icon } from "./icons";
import { InlineRename } from "./InlineRename";
import { type InputHandle, InputLine } from "./InputLine";

export interface PaneActions extends Omit<EntryActions, "onInsert" | "onEdit"> {
  onFocus: (sessionId: number) => void;
  onRun: (sessionId: number, command: string) => void;
  onStop: (sessionId: number) => void;
  onDraft: (sessionId: number, value: string) => void;
  onRename: (sessionId: number, title: string) => void;
  onSearch: (sessionId: number, text: string) => void;
  onClear: (sessionId: number) => void;
  onCloseTab: (sessionId: number) => void;
  registerInput: (sessionId: number, handle: InputHandle | null) => void;
  getProjectHistory: () => string[];
}

interface Props extends PaneActions {
  projectId: string;
  session: Session;
  active: boolean;
  running: boolean;
  ctx: PolicyContext;
  catalog: Catalog;
  paneLabel: string;
}

export const Pane = memo(function Pane(props: Props) {
  const { projectId, session, active, running, ctx, catalog, onFocus, registerInput } = props;
  const scroller = useRef<HTMLDivElement>(null);
  const atBottom = useRef(true);
  const input = useRef<InputHandle | null>(null);
  const [filterOpen, setFilterOpen] = useState(session.search !== "");

  const handleRef = useCallback(
    (h: InputHandle | null) => {
      input.current = h;
      registerInput(session.id, h);
    },
    [registerInput, session.id],
  );

  // Follow the stream only while the user is already at the bottom; scoped to this pane.
  useLayoutEffect(() => {
    const el = scroller.current;
    if (el && atBottom.current) el.scrollTop = el.scrollHeight;
  }, [session.outputs]);

  const onInsert = useCallback((_sid: number, text: string) => input.current?.insert(text), []);
  const onEdit = useCallback((_sid: number, command: string) => input.current?.setValue(command), []);

  const last = session.outputs[session.outputs.length - 1];
  const status = running ? "running" : last?.status === "done" ? (last.exitCode === 0 ? "ok" : "err") : (last?.status ?? "idle");

  return (
    <section
      className={`pane ${active ? "is-active" : ""}`}
      aria-label={`${props.paneLabel}: ${session.title}`}
      onMouseDownCapture={() => !active && onFocus(session.id)}
      onFocusCapture={() => !active && onFocus(session.id)}
    >
      <header className="pane-head">
        <span className={`dot dot-${status}`} title={status} aria-hidden="true" />
        <InlineRename value={session.title} onRename={(t) => props.onRename(session.id, t)} className="pane-title" label="Rename console" />
        <div className="pane-actions">
          <button type="button" className={`icon-btn ${filterOpen ? "is-on" : ""}`} title="Filter output" aria-label="Filter output" aria-pressed={filterOpen} onClick={() => {
            if (filterOpen) props.onSearch(session.id, "");
            setFilterOpen(!filterOpen);
          }}>
            {Icon.filter()}
          </button>
          <button type="button" className="icon-btn" title="Clear output (Ctrl+L)" aria-label="Clear output" onClick={() => props.onClear(session.id)}>
            {Icon.trash()}
          </button>
          {running ? (
            <button type="button" className="btn btn-sm btn-stop" onClick={() => props.onStop(session.id)}>
              {Icon.stop()} Stop
            </button>
          ) : (
            <button type="button" className="btn btn-sm" disabled={!session.command.trim()} onClick={() => props.onRun(session.id, session.command)}>
              {Icon.play()} Run
            </button>
          )}
        </div>
      </header>

      {filterOpen && (
        <div className="filter-bar">
          {Icon.search()}
          <input
            autoFocus
            value={session.search}
            placeholder="Filter output lines…"
            aria-label="Filter output"
            onChange={(e) => props.onSearch(session.id, e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                props.onSearch(session.id, "");
                setFilterOpen(false);
              }
            }}
          />
        </div>
      )}

      <div
        className="output"
        ref={scroller}
        onScroll={(e) => {
          const el = e.currentTarget;
          atBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
      >
        {session.outputs.length === 0 ? null : (
          session.outputs.map((entry) => (
            <EntryView
              key={entry.id}
              sessionId={session.id}
              entry={entry}
              wrap={!session.noWrap.includes(entry.id)}
              filter={session.search}
              canRun={!running}
              onToggleCollapse={props.onToggleCollapse}
              onToggleWrap={props.onToggleWrap}
              onRerun={props.onRerun}
              onEdit={onEdit}
              onInsert={onInsert}
              onAddResource={props.onAddResource}
              onSaveSnippet={props.onSaveSnippet}
              notify={props.notify}
              isAllowed={props.isAllowed}
            />
          ))
        )}
      </div>

      <InputLine
        handleRef={handleRef}
        sessionId={session.id}
        projectId={projectId}
        value={session.command}
        history={session.history}
        running={running}
        showHint={active}
        ctx={ctx}
        catalog={catalog}
        getProjectHistory={props.getProjectHistory}
        onChange={props.onDraft}
        onSubmit={props.onRun}
        onStop={props.onStop}
        onClear={props.onClear}
      />
    </section>
  );
});
