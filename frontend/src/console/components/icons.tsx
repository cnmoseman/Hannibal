// Inline icons (stroke = currentColor). Decorative: callers label the button.

import type { ReactNode } from "react";

function Svg({ children, size = 16 }: { children: ReactNode; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {children}
    </svg>
  );
}

export const Icon = {
  chevron: (open: boolean) => (
    <Svg>
      <path d={open ? "M4 6l4 4 4-4" : "M6 4l4 4-4 4"} />
    </Svg>
  ),
  close: () => (
    <Svg size={14}>
      <path d="M4 4l8 8M12 4l-8 8" />
    </Svg>
  ),
  plus: () => (
    <Svg>
      <path d="M8 3v10M3 8h10" />
    </Svg>
  ),
  copy: () => (
    <Svg>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
      <path d="M10.5 5.5V3.5a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2" />
    </Svg>
  ),
  rerun: () => (
    <Svg>
      <path d="M13 8a5 5 0 1 1-1.5-3.5M13 2.5v3h-3" />
    </Svg>
  ),
  edit: () => (
    <Svg>
      <path d="M10.5 2.5l3 3L6 13H3v-3z" />
    </Svg>
  ),
  wrap: () => (
    <Svg>
      <path d="M2.5 4h11M2.5 8h9a2 2 0 0 1 0 4H9M10.5 10.5 9 12l1.5 1.5M2.5 12h4" />
    </Svg>
  ),
  download: () => (
    <Svg>
      <path d="M8 2.5v8M4.5 7 8 10.5 11.5 7M3 13.5h10" />
    </Svg>
  ),
  extract: () => (
    <Svg>
      <path d="M2.5 4h7M2.5 8h5M2.5 12h7M11 9.5l2.5 2.5L11 14.5" />
    </Svg>
  ),
  stop: () => (
    <Svg>
      <rect x="4" y="4" width="8" height="8" rx="1" />
    </Svg>
  ),
  play: () => (
    <Svg>
      <path d="M5 3.5v9l7-4.5z" />
    </Svg>
  ),
  filter: () => (
    <Svg>
      <path d="M2.5 3.5h11l-4.3 5v4l-2.4 1v-5z" />
    </Svg>
  ),
  trash: () => (
    <Svg>
      <path d="M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 9h5.8l.6-9" />
    </Svg>
  ),
  search: () => (
    <Svg>
      <circle cx="7" cy="7" r="4" />
      <path d="M10 10l3.5 3.5" />
    </Svg>
  ),
  shield: () => (
    <Svg>
      <path d="M8 1.8 13 3.8v4c0 3-2.2 5.2-5 6.4-2.8-1.2-5-3.4-5-6.4v-4z" />
    </Svg>
  ),
  theme: () => (
    <Svg>
      <circle cx="8" cy="8" r="5.2" />
      <path d="M8 2.8v10.4a5.2 5.2 0 0 0 0-10.4z" fill="currentColor" />
    </Svg>
  ),
  layout: (k: "single" | "duo" | "stack" | "quad") => (
    <Svg>
      <rect x="2" y="2.5" width="12" height="11" rx="1.5" />
      {k === "duo" && <path d="M8 2.5v11" />}
      {k === "stack" && <path d="M2 8h12" />}
      {k === "quad" && <path d="M8 2.5v11M2 8h12" />}
    </Svg>
  ),
};
