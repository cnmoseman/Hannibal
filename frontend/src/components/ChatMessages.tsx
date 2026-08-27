import { useState, useEffect, useRef, useMemo, memo, Fragment, type ReactNode } from 'react';
import type { ChatMessage, Engagement } from '../types';
import { runCommandStream, checkBinaries, fetchTools } from '../api';
import { SudoModal } from './SudoModal';
import { Button } from './ui';
import { CopyButton } from './CopyButton';
import {
  repairLooseCmdBlocks, unescapeInline, firstBinary, isWindowsShaped,
  looksLikeShellCommand as looksLikeShellCommandPure,
  googleDorkUrl as googleDorkUrlPure, parseInline, parseBlocks,
} from '../chatText';
import { sendChat as sessionSend, type ChatMode } from '../chatSession';

interface InlineOutput {
  lines: string[];
  running: boolean;
}

interface Props {
  engagement: Engagement;
  messages: ChatMessage[];
  sending: boolean;
  connected: boolean;
  lastUserMsg: string;
  mode: ChatMode;
  selTargets: Set<string>;
  activeThreadId: string | null;
  onRegenerate: () => void;
}

// Streaming command output box. Sticks to the bottom as new chunks arrive so a long scan's
// tail stays visible instead of the box freezing on the first 300px (which read as the output
// being "cut off" mid-run). Backs off the moment the operator scrolls up to read earlier lines.
function CmdOutput({ dep, children }: { dep: number; children: ReactNode }) {
  const ref = useRef<HTMLPreElement>(null);
  const stick = useRef(true);
  useEffect(() => {
    const el = ref.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [dep]);
  return (
    <pre className="cmd-output" ref={ref}
      onScroll={() => {
        const el = ref.current;
        if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
      }}>
      {children}
    </pre>
  );
}

// One message's rendered content, isolated behind React.memo. During a stream, the
// `messages` array (and so the whole list) re-renders on every token; without this,
// every message re-parses/re-renders each token (P3). `render` is a useMemo'd closure
// whose identity is stable across streamed tokens — it changes only when state that
// affects the output changes (targets, mode, inline command state, binary availability),
// none of which move mid-stream. So a memo keyed on {content, msgId, render} lets the
// message currently receiving tokens re-render while every completed message above it
// skips reconciliation entirely. Rendering output is unchanged (same `.message-content`
// div, same renderer).
const MessageContent = memo(function MessageContent({
  content, msgId, render,
}: {
  content: string;
  msgId: string;
  render: (content: string, msgKey: string) => ReactNode;
}) {
  return <div className="message-content">{render(content, msgId)}</div>;
});

// The message list + renderer + inline-:::cmd execution machinery. Rendered by both
// the HANNIBAL tab (ChatConsole) and the side panel; the shared conversation itself
// lives in the chatSession store — this component owns only per-view render state
// (inline outputs, edited command text, sudo prompt, binary-availability cache).
export function ChatMessages({
  engagement, messages, sending, connected, lastUserMsg, mode, selTargets, activeThreadId, onRegenerate,
}: Props) {
  // Per-command inline outputs: key = "msgId-cmdIdx" (message id, not array index,
  // so run-state stays glued to its message across regenerate/slice)
  const [inlineCmdOutputs, setInlineCmdOutputs] = useState<Map<string, InlineOutput>>(new Map());
  // Sudo popup for a privileged :::cmd block: {command, retry(pw)} when a run
  // reports [SUDO_REQUIRED]; the modal collects the password and re-runs.
  const [sudoReq, setSudoReq] = useState<{ command: string; retry: (pw: string) => void } | null>(null);
  const [inlineCmdValues, setInlineCmdValues] = useState<Map<string, string>>(new Map());
  // Edit-and-resend: id of the user message being edited + its live draft text.
  // Resending routes the edited text through the normal send path (appended as a
  // NEW turn — the store exposes no resend-from-midpoint, so earlier turns stay put).
  const [editingMsgId, setEditingMsgId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');
  const bottomRef = useRef<HTMLDivElement>(null);
  const chatScrollRef = useRef<HTMLDivElement>(null);
  const chatStick = useRef(true);   // auto-scroll only when the operator is already at the bottom
  // Abort controllers for inline runs
  const inlineAbortsRef = useRef<Map<string, AbortController>>(new Map());
  // DOM refs for each :::cmd block so we can scroll the clicked one into view.
  const cmdBlockRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  // Binaries/names from the tool registry — any of these as a command's first
  // token makes it runnable (keeps the allowlist in sync with installed tools).
  const toolBinsRef = useRef<Set<string>>(new Set());
  // Binaries of reference-only tools (runnable:false, e.g. mimikatz) — rendered
  // without a Run button no matter what.
  const nonRunnableBinsRef = useRef<Set<string>>(new Set());
  // Binaries of GUI desktop tools (gui:true, e.g. burpsuite) — their command just
  // opens the app, so the block shows an "Open" button instead of "Run".
  const guiBinsRef = useRef<Set<string>>(new Set());
  // Binary-availability cache: name -> true if installed, false if missing.
  // Used to mark Windows-shaped commands that can't run on this host.
  const [binAvail, setBinAvail] = useState<Map<string, boolean>>(new Map());
  const binCheckPendingRef = useRef<Set<string>>(new Set());

  useEffect(() => () => { inlineAbortsRef.current.forEach(c => c.abort()); }, []);

  // Operator-selected scope values, in scope order — passed to the store on auto-continue.
  function selectedTargets(): string[] {
    const s = engagement.scope;
    const allVals = [...(s.ips ?? []), ...(s.domains ?? []), ...(s.cidrs ?? [])];
    return allVals.filter(v => selTargets.has(v));
  }

  // Load the tool registry so command detection covers every installed tool.
  useEffect(() => {
    fetchTools().then(tools => {
      const s = new Set<string>();
      const nonRun = new Set<string>();
      const gui = new Set<string>();
      for (const t of tools) {
        if (t.binary) s.add(t.binary.toLowerCase());
        if (t.name) s.add(t.name.toLowerCase());
        // Reference-only tools (mimikatz): discussable, never runnable.
        if (t.runnable === false) {
          if (t.binary) nonRun.add(t.binary.toLowerCase());
          if (t.name) nonRun.add(t.name.toLowerCase());
        }
        // GUI tools (burpsuite …): the command just opens the app.
        if (t.gui === true) {
          if (t.binary) gui.add(t.binary.toLowerCase());
          if (t.name) gui.add(t.name.toLowerCase());
        }
      }
      toolBinsRef.current = s;
      nonRunnableBinsRef.current = nonRun;
      guiBinsRef.current = gui;
    }).catch(() => {});
  }, []);

  // Clear per-view inline-command state whenever the active conversation changes —
  // covers both a thread switch and an engagement switch (the store changes
  // activeThreadId on both). Also re-pin scroll to the latest message.
  useEffect(() => {
    setInlineCmdOutputs(new Map());
    setInlineCmdValues(new Map());
    setEditingMsgId(null);
    setEditDraft('');
    inlineAbortsRef.current.forEach(c => c.abort());
    inlineAbortsRef.current.clear();
    chatStick.current = true;
  }, [activeThreadId]);

  // Stick to the bottom as new messages/tokens arrive, but back off the moment the
  // operator scrolls up to re-read earlier chat (mirrors the CmdOutput box above).
  useEffect(() => { if (chatStick.current) bottomRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages]);

  function injectTargets(cmd: string): string {
    const ips = engagement.scope.ips ?? [];
    const domains = engagement.scope.domains ?? [];
    const cidrs = engagement.scope.cidrs ?? [];
    const fallbackPrimary = ips[0] ?? domains[0] ?? cidrs[0] ?? '';
    if (!fallbackPrimary) return cmd;

    // Honor the operator's target selection (preserving scope order); when a
    // category has selections they fill space-joined. Fallbacks keep a usable
    // value even if the operator clears a category.
    const j = (a: string[]) => a.join(' ');
    const selIps = ips.filter(v => selTargets.has(v));
    const selDoms = domains.filter(v => selTargets.has(v));
    const selCidrs = cidrs.filter(v => selTargets.has(v));
    const anySel = [...selIps, ...selDoms, ...selCidrs];
    // `<target>`: highest-priority category that has a selection (ip → domain → cidr).
    const primary = selIps.length ? j(selIps) : selDoms.length ? j(selDoms)
      : selCidrs.length ? j(selCidrs) : fallbackPrimary;
    const domain = selDoms.length ? j(selDoms) : (anySel.length ? j(anySel) : (domains[0] ?? fallbackPrimary));
    const ip = selIps.length ? j(selIps) : selCidrs.length ? j(selCidrs)
      : (anySel.length ? j(anySel) : (ips[0] ?? cidrs[0] ?? domain));
    const cidr = selCidrs.length ? j(selCidrs) : selIps.length ? j(selIps)
      : (anySel.length ? j(anySel) : (cidrs[0] ?? ip));
    // Safety net: if the model hardcoded a classic example/DNS IP that isn't in
    // this engagement's scope, swap it for the chosen IP target. Guarded by the
    // scope set so a legitimately in-scope address is never rewritten.
    const scopeIpSet = new Set(ips);
    const exampleIps = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9',
      '1.2.3.4', '10.0.0.1', '192.168.1.1', '192.168.0.1',
      '192.0.2.1', '192.0.2.10', '198.51.100.1', '203.0.113.1'];
    let out = cmd;
    const ip0 = ip.split(' ')[0];
    if (ip0 && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip0)) {
      for (const ex of exampleIps) {
        // Whole-IP match only: `198.51.100.1` must not clobber the in-scope
        // `198.51.100.10` — a naive substring split did, mangling real targets.
        if (!scopeIpSet.has(ex)) {
          const rx = new RegExp('(?<![\\d.])' + ex.replace(/\./g, '\\.') + '(?![\\d.])', 'g');
          out = out.replace(rx, ip0);
        }
      }
    }
    return out
      .replace(/<target>/gi, primary).replace(/\{target\}/gi, primary)
      // Angle-bracket placeholders the model commonly emits (e.g. `nmap -p 22 <ip>`).
      // Each maps to its scope type; `ip`/`domain`/`cidr` already fall back to one
      // another when that type isn't in the engagement scope.
      .replace(/<target[_-]?ip>/gi, ip).replace(/<target[_-]?domain>/gi, domain)
      .replace(/<ip(?:[_-]?addr(?:ess)?)?>/gi, ip)
      .replace(/<domain(?:[_-]?name)?>/gi, domain)
      .replace(/<(?:host|hostname|fqdn)>/gi, domain)
      .replace(/<cidr>/gi, cidr)
      .replace(/<(?:network|subnet|range|ip[_-]?range)>/gi, cidr)
      .replace(/<url>/gi, domain || primary)
      .replace(/TARGET_IP/g, ip).replace(/TARGET_DOMAIN/g, domain)
      .replace(/TARGET_HOST/g, primary).replace(/HOSTNAME/g, domain)
      .replace(/IP_RANGE/g, cidr).replace(/\[TARGET\]/g, primary)
      .replace(/\[IP\]/g, ip).replace(/\[DOMAIN\]/g, domain)
      // Only swap a STANDALONE `example.com` placeholder — never when it's the
      // suffix of a real in-scope host (e.g. portal.cannae.example.com), which the
      // old naive replace turned into portal.cannae.cannae.example.com. The
      // lookbehind/lookahead keep it from matching inside a larger hostname.
      .replace(/(?<![\w.])example\.com(?![\w.])/g, domain || 'example.com')
      .replace(/192\.168\.x\.x/g, cidr || ip);
  }

  async function runInlineCmd(cmd: string, key: string, sudoPassword?: string) {
    if (!cmd.trim()) return;
    inlineAbortsRef.current.get(key)?.abort();
    const abort = new AbortController();
    inlineAbortsRef.current.set(key, abort);

    setInlineCmdOutputs(prev => new Map(prev).set(key, { lines: [], running: true }));
    // Center the screen on the command being run instead of jumping to bottom.
    requestAnimationFrame(() => {
      cmdBlockRefs.current.get(key)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let completedNormally = false;
    try {
      const res = await runCommandStream(engagement.id, cmd.trim(), 'operator', '', abort.signal, sudoPassword);
      if (!res.body) return;
      reader = res.body.getReader();
      const dec = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done || abort.signal.aborted) { completedNormally = done && !abort.signal.aborted; break; }
        const text = dec.decode(value, { stream: true });  // stream:true → don't mangle a multi-byte char split across chunks
        if (text.includes('__PENDING_ID__:')) continue;
        // Privileged command needs a sudo password — pop the modal, then re-run
        // this same block with the password supplied.
        if (text.includes('[SUDO_REQUIRED]')) {
          const c = cmd.trim();
          setInlineCmdOutputs(prev => {
            const cur = prev.get(key) ?? { lines: [], running: true };
            return new Map(prev).set(key, { ...cur, lines: [...cur.lines, '▲ awaiting sudo password…\n'] });
          });
          setSudoReq({ command: c, retry: (pw: string) => runInlineCmd(c, key, pw) });
          break;
        }
        if (text.includes('[PENDING APPROVAL]')) {
          setInlineCmdOutputs(prev => {
            const cur = prev.get(key) ?? { lines: [], running: true };
            return new Map(prev).set(key, { ...cur, lines: [...cur.lines, '⚠ Approval mode is active — restart the backend server to run commands directly.\n'] });
          });
          continue;
        }
        setInlineCmdOutputs(prev => {
          const cur = prev.get(key) ?? { lines: [], running: true };
          return new Map(prev).set(key, { ...cur, lines: [...cur.lines, text] });
        });
      }
    } catch (err) {
      if ((err as Error).name === 'AbortError') return;
      setInlineCmdOutputs(prev => {
        const cur = prev.get(key) ?? { lines: [], running: false };
        return new Map(prev).set(key, { ...cur, lines: [...cur.lines, `[ERROR] ${err}`] });
      });
    } finally {
      try { reader?.releaseLock(); } catch {}
      setInlineCmdOutputs(prev => {
        const cur = prev.get(key);
        if (!cur) return prev;
        return new Map(prev).set(key, { ...cur, running: false });
      });
      // L2 closed loop: in Advise mode, after a completed run, auto-continue so the
      // Advisor ingests the fresh result (now in audit_log) and proposes the next step.
      // The operator still chooses whether to run that next command (operator-in-the-loop).
      if (completedNormally && mode === 'advise') {
        setTimeout(() => sessionSend(engagement, `Ran \`${cmd.trim()}\`. Based on the result, what's the next step?`, selectedTargets()), 350);
      }
    }
  }

  function cancelInlineCmd(key: string) {
    inlineAbortsRef.current.get(key)?.abort();
    inlineAbortsRef.current.delete(key);
    setInlineCmdOutputs(prev => {
      const cur = prev.get(key);
      if (!cur) return prev;
      return new Map(prev).set(key, { ...cur, running: false, lines: [...cur.lines, '\n■ Halted.\n'] });
    });
  }

  // Open the inline editor for a user message (seed the draft with its text).
  function startEdit(msgId: string, content: string) {
    setEditingMsgId(msgId);
    setEditDraft(content);
  }

  // Resend an edited operator message. The shared store has no resend-from-midpoint,
  // so this appends the edited text as a new turn via the normal send path (which
  // regenerates from there); sessionSend self-guards on connected/sending/empty.
  function resendEdit() {
    const text = editDraft.trim();
    // Guard BEFORE clearing the editor: the Cmd/Ctrl+Enter path is otherwise unguarded, so
    // pressing it while disconnected or mid-send would close the editor and drop the edit with
    // nothing sent (sessionSend no-ops when !connected||sending). Keep the draft until it can go.
    if (!text || !connected || sending) return;
    setEditingMsgId(null);
    setEditDraft('');
    sessionSend(engagement, text, selectedTargets());
  }

  function cmdBlockState(rawCmd: string, rawDescLines: string[], key: string) {
    const cmd = injectTargets(rawCmd);
    const editableCmd = inlineCmdValues.get(key) ?? cmd;
    const inlineOut = inlineCmdOutputs.get(key);
    const isRunning = inlineOut?.running ?? false;
    const injectedDescLines = rawDescLines.map(l => injectTargets(l)).filter(Boolean);
    const showDesc = injectedDescLines.length > 0 && !/^replace\s/i.test(injectedDescLines[0]);
    return { editableCmd, inlineOut, isRunning, injectedDescLines, showDesc };
  }

  // firstBinary / isWindowsShaped are pure and live in chatText.ts (unit-tested).

  // Reference-only tools (mimikatz): the assistant can discuss them, but they
  // must never get a Run button — independent of whether a binary is installed.
  function isReferenceOnly(cmd: string): boolean {
    const bin = firstBinary(cmd);
    return !!bin && nonRunnableBinsRef.current.has(bin.toLowerCase());
  }

  // GUI desktop tools (burpsuite etc.): the command just opens the app, so the
  // block's action button reads "Open <tool>" rather than "Run".
  function isGuiCommand(cmd: string): boolean {
    const bin = firstBinary(cmd);
    return !!bin && guiBinsRef.current.has(bin.toLowerCase());
  }

  // Thin wrappers over the pure helpers in chatText.ts, feeding in the live
  // installed-tool registry so the pure functions stay dependency-free and tested.
  const googleDorkUrl = (cmd: string) => googleDorkUrlPure(cmd, toolBinsRef.current);

  // Queue an availability check for a binary if we haven't already.
  function ensureBinaryChecked(bin: string) {
    if (!bin) return;
    if (binAvail.has(bin)) return;
    if (binCheckPendingRef.current.has(bin)) return;
    binCheckPendingRef.current.add(bin);
    checkBinaries([bin]).then(res => {
      binCheckPendingRef.current.delete(bin);
      if (bin in res) {
        setBinAvail(prev => new Map(prev).set(bin, res[bin]));
      }
    }).catch(() => {
      binCheckPendingRef.current.delete(bin);
    });
  }

  const looksLikeShellCommand = (text: string) => looksLikeShellCommandPure(text, toolBinsRef.current);

  // Inline formatter for a prose run: renders the pure parseInline() structure into
  // JSX — **bold** (which may itself wrap `code`) and `code`, with scope-target
  // injection applied to every text/code leaf and unescaping applied to prose only.
  // Bold is parsed before code, so a `**…`code`…**` span becomes one <strong>
  // containing a nested <code> — no orphaned literal `**`.
  function renderInlineText(text: string, keyBase: string): (JSX.Element | string)[] {
    const leavesOf = (node: ReturnType<typeof parseInline>[number], kb: string): (JSX.Element | string)[] =>
      node.segs.map((leaf, j) => leaf.code
        ? <code key={`${kb}-c${j}`}>{injectTargets(leaf.text)}</code>
        : injectTargets(unescapeInline(leaf.text)));
    return parseInline(text).flatMap((node, k) =>
      node.bold
        ? [<strong key={`${keyBase}-b${k}`}>{leavesOf(node, `${keyBase}-b${k}`)}</strong>]
        : leavesOf(node, `${keyBase}-s${k}`));
  }

  // Block formatter for a prose part: renders GFM pipe-tables (via the pure
  // parseBlocks()) as real <table>s and everything else as inline-formatted text
  // (parent .message-content is white-space:pre-wrap, so newlines are preserved).
  function renderRichText(text: string, keyBase: string): JSX.Element[] {
    return parseBlocks(text).map((block, bi) => {
      if (block.kind === 'text') {
        const key = `${keyBase}-seg${bi}`;
        return <span key={key}>{renderInlineText(block.text, key)}</span>;
      }
      const tkey = `${keyBase}-tbl${bi}`;
      return (
        <table key={tkey} className="chat-md-table">
          <thead><tr>{block.header.map((h, hi) =>
            <th key={hi}>{renderInlineText(h, `${tkey}-h${hi}`)}</th>)}</tr></thead>
          <tbody>{block.rows.map((r, ri) =>
            <tr key={ri}>{r.map((c, ci) =>
              <td key={ci}>{renderInlineText(c, `${tkey}-r${ri}c${ci}`)}</td>)}</tr>)}</tbody>
        </table>);
    });
  }

  // Shared render for a runnable command block — used by BOTH the :::cmd fence path
  // and the ``` code-fence promotion path (which passes no description lines). Factored
  // out of two ~130-line near-duplicates so the wordmark + run behavior live in one place.
  function renderCmdBlock(reactKey: string | number, key: string, rawCmd: string, rawDescLines: string[]) {
    const { editableCmd, inlineOut, isRunning, injectedDescLines, showDesc } =
      cmdBlockState(rawCmd, rawDescLines, key);
    const gui = isGuiCommand(editableCmd);
    const guiBin = gui ? firstBinary(editableCmd) : '';
    return (
      <div key={reactKey}
        ref={el => {
          if (el) cmdBlockRefs.current.set(key, el);
          else cmdBlockRefs.current.delete(key);
        }}
        style={{
          background: 'var(--bg-black)', border: '1px solid var(--border)',
          borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
        }}>
        <div style={{
          fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
          color: 'var(--purple-bright)', padding: '5px var(--space-2-5)',
          display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
          borderBottom: '1px solid var(--border)',
        }}>
          <span>{gui ? '▣ GUI TOOL' : '▶ COMMΔΠD'}</span>
          <button
            onClick={() => runInlineCmd(editableCmd, key)}
            disabled={isRunning}
            title={gui ? `Opens ${guiBin} on the Kali desktop` : undefined}
            style={{
              marginLeft: 'auto',
              background: isRunning ? 'transparent' : 'rgba(var(--purple-rgb),0.2)',
              border: '1px solid rgba(var(--purple-rgb),0.5)', color: 'var(--purple-bright)',
              borderRadius: 3, padding: '2px var(--space-2-5)', cursor: isRunning ? 'not-allowed' : 'pointer',
              fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.05em',
            }}
          >{isRunning
              ? (gui ? '⟳ opening…' : '⟳ running…')
              : (gui ? `▣ Open ${guiBin}` : (mode === 'advise' ? '▶ Run & advise next' : '▶ Run'))}</button>
          {isRunning && (
            <button
              onClick={() => cancelInlineCmd(key)}
              style={{
                background: 'rgba(239,68,68,0.15)',
                border: '1px solid rgba(239,68,68,0.5)', color: 'var(--red)',
                borderRadius: 3, padding: '2px var(--space-2-5)', cursor: 'pointer',
                fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.05em',
              }}
            >■ Halt</button>
          )}
        </div>
        <textarea
          value={editableCmd}
          onChange={e => setInlineCmdValues(prev => new Map(prev).set(key, e.target.value))}
          rows={editableCmd.split('\n').length || 1}
          style={{
            display: 'block', width: '100%', margin: 0,
            fontSize: 'var(--text-sm)', lineHeight: 1.35,
            fontFamily: 'var(--font-mono)', padding: 'var(--space-1) var(--space-2-5)',
            color: 'var(--text-primary)', background: 'transparent',
            border: 'none', resize: 'none', outline: 'none', boxSizing: 'border-box',
          }}
        />
        {showDesc && (
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: 'var(--space-1) var(--space-2-5)',
            fontFamily: 'var(--font-mono)', borderTop: '1px solid var(--border)',
            display: 'flex', flexDirection: 'column', gap: 2 }}>
            <div>{injectedDescLines[0]}</div>
            {injectedDescLines.slice(1).map((line, j) => (
              <div key={j} style={{ color: 'var(--text-secondary)', paddingLeft: 'var(--space-2-5)' }}>{line}</div>
            ))}
          </div>
        )}
        {inlineOut && (
          <div style={{ borderTop: '1px solid var(--border)' }}>
            <CmdOutput dep={inlineOut.lines.length}>
              {isRunning && !inlineOut.lines.length && '⟳ Starting…\n'}
              {inlineOut.lines.join('')}
              {isRunning && inlineOut.lines.length > 0 && ' ⟳'}
            </CmdOutput>
            {!isRunning && (
              <div style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)',
                padding: '3px var(--space-2-5)', borderTop: '1px solid var(--border)',
                display: 'flex', justifyContent: 'space-between' }}>
                <span>Done</span>
                <button
                  onClick={() => runInlineCmd(editableCmd, key)}
                  style={{ background: 'none', border: 'none', color: 'var(--purple-bright)',
                    cursor: 'pointer', fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', padding: 0 }}
                >↻ re-run</button>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  function renderContent(content: string, msgKey: string) {
    let cmdIdx = 0;
    // Repair malformed ::cmd markers into canonical :::cmd fences first.
    content = repairLooseCmdBlocks(content);
    // Order matters: :::cmd... :::  must be matched before ::name: so it isn't shortened.
    // Inline `code` is intentionally NOT split out here — it's handled inside the text
    // renderer (renderRichText → renderInlineText) so a **bold** span can wrap a `code`
    // span without the two severing each other (which used to leak literal `**`).
    const parts = content.split(
      /(:::cmd[\s\S]*?:::|```[\s\S]*?```|::[a-z][a-z0-9-]*:)/g,
    );
    return parts.map((part, i) => {
      // Stray ::skill-id: pseudo-citation the LLM sometimes emits — render as inline pill.
      if (/^::[a-z][a-z0-9-]*:$/.test(part)) {
        const skillName = part.slice(2, -1);
        return (
          <a
            key={i}
            href={`/api/skills/${skillName}`}
            target="_blank"
            rel="noopener noreferrer"
            title={`Open skill: ${skillName}`}
            style={{
              display: 'inline-block',
              fontSize: 'var(--text-xs)',
              fontFamily: 'var(--font-mono)',
              background: 'rgba(var(--purple-rgb),0.15)',
              border: '1px solid rgba(var(--purple-rgb),0.4)',
              color: 'var(--purple-bright)',
              padding: '0 var(--space-1-5)',
              borderRadius: 3,
              letterSpacing: '0.04em',
              textDecoration: 'none',
              verticalAlign: 'baseline',
              margin: '0 2px',
            }}
          >{skillName}</a>
        );
      }
      if (part.startsWith(':::cmd') && part.endsWith(':::')) {
        const inner = part.slice(6, -3).trim();
        const lines = inner.split('\n').map(l => l.trim()).filter(Boolean);
        const rawCmd = lines[0] ?? '';
        const rawDescLines = lines.slice(1);
        // Guard: the LLM occasionally stuffs a multi-line script into :::cmd.
        // Detect script-shaped content and downgrade to a read-only code block
        // so we don't render a Python comment as a runnable shell command.
        const scriptRe = /^(import |from |def |class |print\(|\w+\s*=\s*\w+\.\w+\()/;
        const looksLikeScript =
          rawCmd.startsWith('#') ||
          scriptRe.test(rawCmd) ||
          rawDescLines.some(l => scriptRe.test(l));
        if (looksLikeScript) {
          return (
            <pre key={i} style={{
              background: 'var(--bg-black)', border: '1px solid var(--border)',
              borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0', padding: 'var(--space-2) var(--space-2-5)',
              fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
              color: 'var(--text-secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
            }}>{inner}</pre>
          );
        }
        // Reference-only guard (mimikatz etc.): always read-only, never a Run
        // button — takes precedence over everything below.
        if (isReferenceOnly(rawCmd)) {
          return (
            <div key={i} style={{
              background: 'var(--bg-black)', border: '1px solid var(--border)',
              borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
            }}>
              <div style={{
                fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
                color: 'var(--blue)', padding: '5px var(--space-2-5)',
                display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                borderBottom: '1px solid var(--border)',
              }}>
                <span title="Reference-only — a Windows-native tool; discuss it, but it can't be run on this host">▣ REFERENCE-ONLY</span>
                <span style={{ marginLeft: 'auto', color: 'var(--text-muted)' }}>
                  Windows-only — not runnable here
                </span>
              </div>
              <pre style={{
                margin: 0, padding: 'var(--space-1) var(--space-2-5)',
                fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
                color: 'var(--text-primary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                background: 'transparent',
              }}>{rawCmd}</pre>
              {rawDescLines.length > 0 && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: 'var(--space-1) var(--space-2-5)',
                  fontFamily: 'var(--font-mono)', borderTop: '1px solid var(--border)',
                  display: 'flex', flexDirection: 'column', gap: 2 }}>
                  {rawDescLines.map((line, j) => (
                    <div key={j}>{line}</div>
                  ))}
                </div>
              )}
            </div>
          );
        }
        // Windows-only guard: if the first binary looks Windows-shaped, check
        // whether it's installed here. If not, render read-only with a Windows
        // icon and no Run button.
        const winShaped = isWindowsShaped(rawCmd);
        const winBin = winShaped ? firstBinary(rawCmd) : '';
        if (winShaped) ensureBinaryChecked(winBin);
        // Default Windows-shaped commands to "Windows-only" unless the
        // availability check has explicitly confirmed the binary is installed.
        // Otherwise undefined (pending / endpoint missing) would let a Windows
        // command render with a Run button.
        const winUnavailable = winShaped && binAvail.get(winBin) !== true;
        if (winUnavailable) {
          return (
            <div key={i} style={{
              background: 'var(--bg-black)', border: '1px solid var(--border)',
              borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
            }}>
              <div style={{
                fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
                color: 'var(--blue)', padding: '5px var(--space-2-5)',
                display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                borderBottom: '1px solid var(--border)',
              }}>
                <span title="Windows-only — not runnable on this Linux host">▢ WINDOWS-ONLY</span>
                <span style={{ marginLeft: 'auto', color: 'var(--text-muted)' }}>
                  `{winBin}` not installed
                </span>
              </div>
              <pre style={{
                margin: 0, padding: 'var(--space-1) var(--space-2-5)',
                fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
                color: 'var(--text-primary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                background: 'transparent',
              }}>{rawCmd}</pre>
              {rawDescLines.length > 0 && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: 'var(--space-1) var(--space-2-5)',
                  fontFamily: 'var(--font-mono)', borderTop: '1px solid var(--border)',
                  display: 'flex', flexDirection: 'column', gap: 2 }}>
                  {rawDescLines.map((line, j) => (
                    <div key={j} style={{ color: j === 0 ? 'var(--text-muted)' : 'var(--text-secondary)',
                      paddingLeft: j === 0 ? 0 : 10 }}>{line}</div>
                  ))}
                </div>
              )}
            </div>
          );
        }
        // Google dork: open in a new tab instead of running as a shell command.
        const dorkUrl = googleDorkUrl(rawCmd);
        if (dorkUrl) {
          return (
            <div key={i} style={{
              background: 'var(--bg-black)', border: '1px solid var(--border)',
              borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
            }}>
              <div style={{
                fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
                color: 'var(--blue)', padding: '5px var(--space-2-5)',
                display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                borderBottom: '1px solid var(--border)',
              }}>
                <span>◎ GOOGLE DORK</span>
                <a href={dorkUrl} target="_blank" rel="noopener noreferrer"
                  title="Open this Google dork in a new tab"
                  style={{
                    marginLeft: 'auto',
                    background: 'color-mix(in srgb, var(--blue) 18%, transparent)',
                    border: '1px solid color-mix(in srgb, var(--blue) 50%, transparent)',
                    color: 'var(--blue)', borderRadius: 3, padding: '2px var(--space-2-5)', cursor: 'pointer',
                    fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.05em',
                    textDecoration: 'none',
                  }}
                >◈ Open</a>
              </div>
              <pre style={{
                margin: 0, padding: 'var(--space-1) var(--space-2-5)',
                fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
                color: 'var(--text-primary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                background: 'transparent',
              }}>{rawCmd}</pre>
              {rawDescLines.length > 0 && (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', padding: 'var(--space-1) var(--space-2-5)',
                  fontFamily: 'var(--font-mono)', borderTop: '1px solid var(--border)',
                  display: 'flex', flexDirection: 'column', gap: 2 }}>
                  {rawDescLines.map((line, j) => (
                    <div key={j}>{line}</div>
                  ))}
                </div>
              )}
            </div>
          );
        }
        const key = `${msgKey}-${cmdIdx++}`;
        return renderCmdBlock(i, key, rawCmd, rawDescLines);
      }
      if (part.startsWith('```') && part.endsWith('```')) {
        const codeRaw = part.slice(3, -3).replace(/^\w+\n/, '').trim();
        // Safety net: if the LLM put a single shell command in ``` (instead of :::cmd),
        // promote it to a runnable cmd block so it still gets a Run button.
        if (looksLikeShellCommand(codeRaw)) {
          // Reference-only tools (mimikatz): read-only, never a Run button.
          if (isReferenceOnly(codeRaw)) {
            return (
              <div key={i} style={{
                background: 'var(--bg-black)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
              }}>
                <div style={{
                  fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
                  color: 'var(--blue)', padding: '5px var(--space-2-5)',
                  display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                  borderBottom: '1px solid var(--border)',
                }}>
                  <span title="Reference-only — a Windows-native tool; discuss it, but it can't be run on this host">▣ REFERENCE-ONLY</span>
                  <span style={{ marginLeft: 'auto', color: 'var(--text-muted)' }}>
                    Windows-only — not runnable here
                  </span>
                </div>
                <pre style={{
                  margin: 0, padding: 'var(--space-1) var(--space-2-5)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
                  color: 'var(--text-primary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                  background: 'transparent',
                }}>{codeRaw}</pre>
              </div>
            );
          }
          const winShaped = isWindowsShaped(codeRaw);
          const winBin = winShaped ? firstBinary(codeRaw) : '';
          if (winShaped) ensureBinaryChecked(winBin);
          if (winShaped && binAvail.get(winBin) !== true) {
            return (
              <div key={i} style={{
                background: 'var(--bg-black)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-xs)', margin: 'var(--space-1-5) 0',
              }}>
                <div style={{
                  fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.08em',
                  color: 'var(--blue)', padding: '5px var(--space-2-5)',
                  display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
                  borderBottom: '1px solid var(--border)',
                }}>
                  <span title="Windows-only — not runnable on this Linux host">▢ WINDOWS-ONLY</span>
                  <span style={{ marginLeft: 'auto', color: 'var(--text-muted)' }}>
                    `{winBin}` not installed
                  </span>
                </div>
                <pre style={{
                  margin: 0, padding: 'var(--space-1) var(--space-2-5)',
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.35,
                  color: 'var(--text-primary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                  background: 'transparent',
                }}>{codeRaw}</pre>
              </div>
            );
          }
          const key = `${msgKey}-${cmdIdx++}`;
          return renderCmdBlock(i, key, codeRaw, []);
        }
        const code = injectTargets(codeRaw);
        return <pre key={i} style={{ marginBottom: 'var(--space-1)' }}>{code}</pre>;
      }
      // Strip markdown header markers (#, ##, ### …) the LLM sometimes leaks
      // — the chat renders raw text, so they'd show literally otherwise.
      // Also strip stray `::` line-prefixes (LLM occasionally uses them as a
      // bullet marker; the only legitimate `::` form is the ::skill-id: pill
      // already handled above).
      // Finally, strip leaked `:::lang` opening fences and bare `:::` closing
      // fences (e.g. `:::markdown`). `:::cmd` is consumed upstream by the
      // split regex, so the negative-lookahead keeps it safe.
      const stripped = part
        .replace(/^[ \t]{0,3}#{1,6}[ \t]+/gm, '')
        .replace(/^[ \t]{0,3}::[ \t]+/gm, '')
        .replace(/^[ \t]*:::(?!cmd\b)[a-z][a-z0-9-]*[ \t]*\r?\n?/gim, '')
        .replace(/^[ \t]*:::[ \t]*$\r?\n?/gm, '');
      return <Fragment key={i}>{renderRichText(stripped, String(i))}</Fragment>;
    });
  }

  // Stable render closure for <MessageContent>. Identity only changes when state that
  // affects a message's output changes — NOT when `messages`/streaming content changes —
  // so streamed tokens don't invalidate the memo on completed messages. renderContent is
  // a hoisted declaration; it doesn't close over `messages`, so the cached closure stays
  // correct while these deps are unchanged.
  const render = useMemo(() => renderContent, [
    engagement, selTargets, mode, inlineCmdValues, inlineCmdOutputs, binAvail,
  ]);

  return (
    <>
      {sudoReq && (
        <SudoModal
          command={sudoReq.command}
          onSubmit={pw => { const r = sudoReq.retry; setSudoReq(null); r(pw); }}
          onCancel={() => setSudoReq(null)}
        />
      )}
      <div className="chat-messages" ref={chatScrollRef} role="log" aria-live="polite" aria-relevant="additions text"
        onScroll={() => { const el = chatScrollRef.current; if (el) chatStick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; }}>
        {!messages.some(m => m.role === 'user') ? (
          <div className="chat-welcome">
            <div className="chat-welcome-title">What are your orders for this campaign?</div>
            <div className="chat-welcome-hint">Ask for a validated command, next-step guidance, or open research across this engagement's own intelligence.</div>
          </div>
        ) : messages.map((msg, i) => (
          <div key={msg.id} className={`message ${msg.role} ${msg.streaming ? 'streaming' : ''}`}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)' }}>
              <div className="message-role">{msg.role === 'user' ? '▸ Operator' : '◈ ĦΔΠΠΙΒΔŁ'}</div>
              {msg.content && (
                <CopyButton
                  value={msg.content}
                  label="Copied message"
                  title="Copy message text"
                  style={{ color: 'var(--text-muted)', fontSize: 'var(--text-xs)', padding: 0 }}
                />
              )}
              {msg.role === 'user' && msg.content && !msg.streaming && editingMsgId !== msg.id && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => startEdit(msg.id, msg.content)}
                  title="Edit this order and resend it"
                  style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', padding: 0 }}
                >✎ Edit</Button>
              )}
            </div>
            {editingMsgId === msg.id ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1-5)', marginTop: 'var(--space-1)' }}>
                <textarea
                  value={editDraft}
                  onChange={e => setEditDraft(e.target.value)}
                  autoFocus
                  rows={Math.max(2, editDraft.split('\n').length)}
                  onKeyDown={e => {
                    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); resendEdit(); }
                    else if (e.key === 'Escape') { setEditingMsgId(null); setEditDraft(''); }
                  }}
                  style={{
                    width: '100%', boxSizing: 'border-box',
                    fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', lineHeight: 1.4,
                    color: 'var(--text-primary)', background: 'var(--bg-black)',
                    border: '1px solid var(--border)', borderRadius: 'var(--radius-xs)',
                    padding: 'var(--space-1-5) var(--space-2)', resize: 'vertical', outline: 'none',
                  }}
                />
                <div style={{ display: 'flex', gap: 'var(--space-1-5)', alignItems: 'center' }}>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={resendEdit}
                    disabled={!connected || sending || !editDraft.trim()}
                    title="Resend the edited order as a new turn"
                    style={{ fontFamily: 'var(--font-mono)' }}
                  >▸ Resend</Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => { setEditingMsgId(null); setEditDraft(''); }}
                    style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}
                  >Cancel</Button>
                  <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                    Resends as a new turn
                  </span>
                </div>
              </div>
            ) : msg.streaming && msg.content === '' ? (
              <span className="thinking-dots" role="status" aria-label="Generating reply" style={{ padding: 'var(--space-1-5) 0', display: 'flex' }}>
                <span className="dot" /><span className="dot" /><span className="dot" />
              </span>
            ) : (
              <MessageContent content={msg.content} msgId={msg.id} render={render} />
            )}
            {/* Regenerate: only on the last, completed assistant turn. Re-runs the
                last operator order through the normal send path. */}
            {i === messages.length - 1 && msg.role === 'assistant' && !msg.streaming && !sending && connected && lastUserMsg && (
              <div style={{ marginTop: 'var(--space-1-5)' }}>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={onRegenerate}
                  title="Re-run the last order"
                  style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}
                >↻ Regenerate</Button>
              </div>
            )}
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
    </>
  );
}
