// The tab strip: stable order, visible-in-pane markers, inline rename, close.

import { memo, useState } from "react";
import { LAYOUTS, type LayoutKey, type Session } from "../model/sessionSet";
import { Icon } from "./icons";
import { InlineRename } from "./InlineRename";

interface TabProps {
  session: Session;
  active: boolean;
  visible: boolean;
  running: boolean;
  onFocus: (id: number) => void;
  onRename: (id: number, title: string) => void;
  onClose: (id: number) => void;
}

const Tab = memo(function Tab({ session, active, visible, running, onFocus, onRename, onClose }: TabProps) {
  const [editRequest, setEditRequest] = useState(0);
  return (
    <div className={`tab ${active ? "is-active" : ""} ${visible ? "is-visible" : ""}`}>
      <div
        role="tab"
        tabIndex={active ? 0 : -1}
        aria-selected={active}
        className="tab-main"
        onClick={() => onFocus(session.id)}
        onKeyDown={(e) => {
          if (e.key === "F2") {
            e.preventDefault();
            setEditRequest((n) => n + 1);
          } else if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onFocus(session.id);
          }
        }}
      >
        {running && <span className="spinner spinner-sm" aria-label="running" />}
        <InlineRename value={session.title} onRename={(t) => onRename(session.id, t)} label="Rename tab" editRequest={editRequest} />
      </div>
      <button type="button" className="icon-btn tab-close" aria-label={`Close ${session.title}`} title="Close tab" onClick={() => onClose(session.id)}>
        {Icon.close()}
      </button>
    </div>
  );
});

interface Props {
  sessions: Session[];
  activeId: number;
  visibleIds: number[];
  runningIds: Set<number>;
  onFocus: (id: number) => void;
  onRename: (id: number, title: string) => void;
  onClose: (id: number) => void;
  onAdd: () => void;
}

export const TabStrip = memo(function TabStrip(props: Props) {
  const move = (e: React.KeyboardEvent) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const idx = props.sessions.findIndex((s) => s.id === props.activeId);
    const next = props.sessions[(idx + (e.key === "ArrowRight" ? 1 : -1) + props.sessions.length) % props.sessions.length];
    props.onFocus(next.id);
    requestAnimationFrame(() => (document.querySelector(".tab.is-active .tab-main") as HTMLElement | null)?.focus());
  };
  return (
    <nav className="tabstrip" aria-label="Console tabs">
      <div role="tablist" aria-label="Consoles" className="tabs" onKeyDown={move}>
        {props.sessions.map((s) => (
          <Tab
            key={s.id}
            session={s}
            active={s.id === props.activeId}
            visible={props.visibleIds.includes(s.id)}
            running={props.runningIds.has(s.id)}
            onFocus={props.onFocus}
            onRename={props.onRename}
            onClose={props.onClose}
          />
        ))}
      </div>
      <button type="button" className="icon-btn tab-add" aria-label="New tab" title="New tab" onClick={props.onAdd}>
        {Icon.plus()}
      </button>
    </nav>
  );
});

export const LayoutPicker = memo(function LayoutPicker({ layout, collapsed, onChange }: { layout: LayoutKey; collapsed: boolean; onChange: (l: LayoutKey) => void }) {
  return (
    <div className="layout-picker" role="group" aria-label="Pane layout">
      {(Object.keys(LAYOUTS) as LayoutKey[]).map((k) => (
        <button key={k} type="button" className={`icon-btn ${layout === k ? "is-on" : ""}`} aria-pressed={layout === k} title={`${LAYOUTS[k].label}${collapsed && k !== "single" ? " (collapsed: window too narrow)" : ""}`} aria-label={LAYOUTS[k].label} onClick={() => onChange(k)}>
          {Icon.layout(k)}
        </button>
      ))}
    </div>
  );
});
