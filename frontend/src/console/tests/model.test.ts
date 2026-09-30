import { describe, expect, it } from "vitest";
import { DEFAULT_CATALOG } from "../shared/catalog";
import { applyCompletion, complete, completionTarget, rankItems } from "../completion/completion";
import { plainText, renderAnsi } from "../lib/ansi";
import { extractAll, findEntities } from "../lib/entities";
import { fuzzyFilter } from "../lib/fuzzy";
import { HISTORY_CAP, historyStep, idleNav, mergeHistories, pushHistory } from "../model/history";
import {
  addSession,
  appendOutput,
  autoTitle,
  clearOutputs,
  closeSession,
  createSessionSet,
  finalize,
  focusSession,
  renameSession,
  setLayout,
  startEntry,
  toggleCollapse,
  updateEntry,
  visibleSessions,
} from "../model/sessionSet";

const ids = (xs: { id: number }[]) => xs.map((x) => x.id);

describe("SessionSet", () => {
  it("creates one session and adds tabs with a per-set counter", () => {
    let s = createSessionSet();
    expect(ids(s.sessions)).toEqual([1]);
    s = addSession(addSession(s));
    expect(ids(s.sessions)).toEqual([1, 2, 3]);
    expect(s.activeId).toBe(3);
    expect(s.paneIds).toEqual([3]); // single layout: new tab replaces the focused pane
    expect(s.sessions[2].title).toBe("Console 3");
  });

  it("fills empty panes before replacing the focused one", () => {
    let s = setLayout(createSessionSet(), "quad");
    s = addSession(s);
    s = addSession(s);
    expect(s.paneIds).toEqual([1, 2, 3]);
  });

  it("focusing a hidden tab loads it into the focused pane without reordering the strip", () => {
    let s = setLayout(addSession(addSession(addSession(createSessionSet()))), "duo"); // tabs 1-4
    s = focusSession(s, 4);
    s = { ...s, paneIds: [1, 2], activeId: 2 };
    const f = focusSession(s, 4);
    expect(f.paneIds).toEqual([1, 4]);
    expect(f.activeId).toBe(4);
    expect(ids(f.sessions)).toEqual([1, 2, 3, 4]);
    expect(focusSession(f, 1).paneIds).toEqual([1, 4]); // visible: only focus moves
  });

  it("never leaves zero tabs and refills a freed pane", () => {
    let s = createSessionSet();
    s = closeSession(s, 1);
    expect(s.sessions.length).toBe(1);
    expect(s.activeId).toBe(s.sessions[0].id);

    let q = setLayout(addSession(addSession(createSessionSet())), "duo"); // 1,2,3
    q = { ...q, paneIds: [1, 2], activeId: 2 };
    q = closeSession(q, 2);
    expect(q.paneIds).toEqual([1, 3]);
    expect(q.paneIds).toContain(q.activeId);
  });

  it("setLayout grows in strip order and shrinks keeping the focused tab", () => {
    let s = addSession(addSession(addSession(createSessionSet()))); // active 4, panes [4]
    s = setLayout(s, "quad");
    expect(s.paneIds).toEqual([4, 1, 2, 3]);
    s = focusSession(s, 2);
    s = setLayout(s, "duo");
    expect(s.paneIds).toContain(2);
    expect(s.paneIds.length).toBe(2);
    expect(visibleSessions(setLayout(s, "single")).map((x) => x.id)).toEqual([2]);
  });

  it("visibleSessions can collapse to one pane while keeping focus", () => {
    const s = { ...setLayout(addSession(createSessionSet()), "duo"), activeId: 1 };
    expect(ids(visibleSessions(s, 1))).toEqual([1]);
  });

  it("renames, and a blank rename restores the default label", () => {
    let s = renameSession(createSessionSet(), 1, "  prod checks ");
    expect(s.sessions[0]).toMatchObject({ title: "prod checks", custom: true });
    expect(autoTitle(s, 1, "ping x").sessions[0].title).toBe("prod checks");
    s = renameSession(s, 1, " ");
    expect(s.sessions[0]).toMatchObject({ title: "Console 1", custom: false });
    expect(autoTitle(s, 1, "sudo ping x").sessions[0].title).toBe("ping · 1");
  });

  it("manages output entries and preserves untouched session identity", () => {
    const base = addSession(createSessionSet());
    const { set, entryId } = startEntry(base, 1, "ping x");
    expect(set.sessions[1]).toBe(base.sessions[1]);
    let s = appendOutput(set, 1, entryId, "a");
    s = appendOutput(s, 1, entryId, "b");
    expect(s.sessions[0].outputs[0].lines).toEqual(["a", "b"]);
    s = toggleCollapse(s, 1, entryId);
    expect(s.sessions[0].outputs[0].collapsed).toBe(true);
    expect(appendOutput(s, 1, entryId, "")).toBe(s);
    const f = finalize(s);
    expect(f.sessions[0].outputs[0].status).toBe("halted");
    expect(finalize(f)).toBe(f);
  });

  it("clear keeps running entries", () => {
    let { set } = startEntry(createSessionSet(), 1, "a");
    set = updateEntry(set, 1, 1, (e) => ({ ...e, status: "done" }));
    const r = startEntry(set, 1, "b");
    const c = clearOutputs(r.set, 1);
    expect(c.sessions[0].outputs.map((o) => o.command)).toEqual(["b"]);
  });
});

describe("history", () => {
  it("dedupes consecutive entries, skips blanks and caps", () => {
    let h: string[] = [];
    for (const c of ["a", "a", " ", "b", "a"]) h = pushHistory(h, c);
    expect(h).toEqual(["a", "b", "a"]);
    let big: string[] = [];
    for (let i = 0; i < HISTORY_CAP + 10; i++) big = pushHistory(big, `c${i}`);
    expect(big.length).toBe(HISTORY_CAP);
    expect(big[big.length - 1]).toBe(`c${HISTORY_CAP + 9}`);
  });

  it("navigates up/down with prefix filtering and restores the draft", () => {
    const h = ["ping a", "curl b", "ping c"];
    let r = historyStep(h, idleNav, "", -1)!;
    expect(r.value).toBe("ping c");
    r = historyStep(h, r.nav, r.value, -1)!;
    expect(r.value).toBe("curl b");
    r = historyStep(h, r.nav, r.value, 1)!;
    expect(r.value).toBe("ping c");
    r = historyStep(h, r.nav, r.value, 1)!;
    expect(r).toEqual({ nav: idleNav, value: "" });

    let p = historyStep(h, idleNav, "pi", -1)!;
    expect(p.value).toBe("ping c");
    p = historyStep(h, p.nav, p.value, -1)!;
    expect(p.value).toBe("ping a");
    expect(historyStep(h, p.nav, p.value, -1)).toBeNull();
  });

  it("merges histories newest-first without duplicates", () => {
    expect(mergeHistories(["a", "b"], ["b", "c"])).toEqual(["b", "a", "c"]);
  });

  it("fuzzy search prefers contiguous matches", () => {
    const r = fuzzyFilter(["curl -s https://example.com", "ping example.com", "git status"], "ping ex", (x) => x);
    expect(r[0].item).toBe("ping example.com");
    expect(fuzzyFilter(["git status"], "gst", (x) => x).length).toBe(1);
    expect(fuzzyFilter(["git status"], "zz", (x) => x).length).toBe(0);
  });
});

describe("completion", () => {
  const ctx = { catalog: DEFAULT_CATALOG, resources: ["example.com", "example.org", "*.corp.test", "10.0.0.0/8"] };

  it("identifies the position under the cursor", () => {
    expect(completionTarget("pi", 2, DEFAULT_CATALOG).position).toBe("command");
    expect(completionTarget("sudo pi", 7, DEFAULT_CATALOG).position).toBe("command");
    expect(completionTarget("git st", 6, DEFAULT_CATALOG).position).toBe("subcommand");
    expect(completionTarget("git log --on", 12, DEFAULT_CATALOG)).toMatchObject({ position: "flag", prefix: "--on" });
    expect(completionTarget("curl -x ", 8, DEFAULT_CATALOG).position).toBe("flag-value");
    expect(completionTarget("ping ex", 7, DEFAULT_CATALOG)).toMatchObject({ position: "argument", prefix: "ex", start: 5, end: 7 });
  });

  it("completes commands, subcommands, flags and resources", () => {
    expect(complete("pi", 2, ctx).items.map((i) => i.value)).toEqual(["ping"]);
    expect(complete("git st", 6, ctx).items.map((i) => i.value)).toEqual(["status"]);
    expect(complete("git log --on", 12, ctx).items.map((i) => i.value)).toEqual(["--oneline"]);
    expect(complete("curl --req", 10, ctx).items.map((i) => i.value)).toEqual(["--request"]);
    expect(complete("ping ex", 7, ctx).items.map((i) => i.value)).toEqual(["example.com", "example.org"]);
    expect(complete("whoami ", 7, ctx).items).toEqual([]); // no resources for this command
  });

  it("completes the chained step under the cursor", () => {
    expect(complete("whoami && pi", 12, ctx).items.map((i) => i.value)).toEqual(["ping"]);
    expect(complete("whoami; ping ex", 15, ctx).items.map((i) => i.value)).toEqual(["example.com", "example.org"]);
    const t = completionTarget("whoami && pi", 12, DEFAULT_CATALOG);
    expect(applyCompletion("whoami && pi", t, { value: "ping", kind: "command" }).value).toBe("whoami && ping ");
  });

  it("ranks exact prefix before substring", () => {
    const r = rankItems([{ value: "abc", kind: "command" }, { value: "xab", kind: "command" }, { value: "ab", kind: "command" }], "ab");
    expect(r.map((i) => i.value)).toEqual(["ab", "abc", "xab"]);
  });

  it("applies a completion over the token and positions the cursor", () => {
    const t = completionTarget("ping ex -n 2", 7, DEFAULT_CATALOG);
    expect(applyCompletion("ping ex -n 2", t, { value: "example.com", kind: "resource" })).toEqual({ value: "ping example.com -n 2", cursor: 17 });
    const t2 = completionTarget("pi", 2, DEFAULT_CATALOG);
    expect(applyCompletion("pi", t2, { value: "ping", kind: "command" })).toEqual({ value: "ping ", cursor: 5 });
  });
});

describe("ansi renderer", () => {
  it("applies SGR styles and resets", () => {
    const { lines } = renderAnsi("a\x1b[31;1mred\x1b[0mb");
    expect(lines[0].map((s) => s.text)).toEqual(["a", "red", "b"]);
    expect(lines[0][1].style).toEqual({ fg: "1", bold: true });
  });

  it("resolves carriage-return redraws and erase-in-line", () => {
    expect(plainText("[##  ] 50%\r\x1b[2K[####] 100%\ndone\n")).toBe("[####] 100%\ndone");
    expect(plainText("abcdef\rXY")).toBe("XYcdef");
    expect(plainText("line1\r\nline2\r\n")).toBe("line1\nline2");
  });

  it("supports 256 and truecolor, strips OSC, and tolerates a partial escape", () => {
    const { lines } = renderAnsi("\x1b]0;title\x07\x1b[38;5;196mX\x1b[48;2;1;2;3mY\x1b[3");
    expect(lines[0].map((s) => s.text).join("")).toBe("XY");
    expect(lines[0][0].style.fg).toBe("rgb(255,0,0)");
    expect(lines[0][1].style.bg).toBe("rgb(1,2,3)");
  });

  it("truncates to the last N lines", () => {
    const r = renderAnsi(Array.from({ length: 10 }, (_, i) => `l${i}`).join("\n"), 3);
    expect(r.truncated).toBe(7);
    expect(r.lines.length).toBe(3);
  });

  it("clamps crafted cursor moves so they cannot allocate unbounded geometry", () => {
    // Regression (DoS): \x1b[999999999B / C / G carry counts far larger than the input;
    // without a clamp these allocate ~1e9 rows/cells synchronously. Must return promptly
    // with bounded geometry.
    const started = Date.now();
    const down = renderAnsi("\x1b[999999999BX");
    expect(down.lines.length).toBeLessThanOrEqual(100_001);
    const right = renderAnsi("\x1b[999999999CX");
    expect(right.lines[0].map((s) => s.text).join("").length).toBeLessThanOrEqual(4097);
    renderAnsi("\x1b[999999999GX");
    expect(Date.now() - started).toBeLessThan(1000);
  });
});

describe("entities", () => {
  it("recognizes URLs, IPs, hosts, paths and ids without overlap", () => {
    const line = "open https://example.com:443/a, host api.test.io 10.0.1.14 saved to reports/x/scan-1.txt probe #48213 C:\\tmp\\log.txt index.js";
    const es = findEntities(line).map((e) => [e.kind, e.value]);
    expect(es).toEqual([
      ["url", "https://example.com:443/a"],
      ["host", "api.test.io"],
      ["ip", "10.0.1.14"],
      ["path", "reports/x/scan-1.txt"],
      ["id", "48213"],
      ["path", "C:\\tmp\\log.txt"],
    ]);
  });

  it("extracts all distinct values of a kind", () => {
    expect(extractAll("a 10.0.0.1\nb 10.0.0.2 10.0.0.1", "ip")).toEqual(["10.0.0.1", "10.0.0.2"]);
  });
});
