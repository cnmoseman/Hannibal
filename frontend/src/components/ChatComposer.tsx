import { useState } from 'react';
import type { ChatMessage, Engagement } from '../types';
import type { LLMSettings } from '../api';
import { Button } from './ui';
import { copyText } from '../clipboard';
import { filterSlash, parseSlash, type SlashCommand } from '../slashCommands';
import {
  sendChat as sessionSend, stop as sessionStop, setMode,
  newThread as sessionNew, renameThread as sessionRename, clearMessages as sessionClear,
  type ChatMode,
} from '../chatSession';

// ── Chat model / context indicator ──────────────────────────────────────────
// Rough token estimate (~4 chars/token). Good enough to warn when a conversation
// is getting long; not exact tokenization.
function estimateTokens(messages: { content: string }[]): number {
  return Math.round(messages.reduce((n, m) => n + (m.content?.length ?? 0), 0) / 4);
}

// Best-effort context-window size (tokens) inferred from the model name so the
// meter can show a denominator. Includes the local/default models the app ships
// with (Granite / Gemini / Grok / Llama) so the meter isn't blind to them.
// Truly unknown models → a sane 32k default so the meter still renders a bar
// rather than breaking or showing nothing.
export function contextWindowFor(model: string): number | null {
  const m = (model ?? '').toLowerCase();
  if (m.includes('claude')) return 200_000;
  if (m.includes('gpt-4o') || m.includes('gpt-4.1') || /\bo[13]\b/.test(m)) return 128_000;
  if (m.includes('gpt-4-turbo') || m.includes('gpt-4-1106')) return 128_000;
  if (m.includes('gpt-3.5')) return 16_000;
  if (m.includes('gemini')) return 1_000_000;           // Gemini 1.5/2.0 Flash & Pro
  if (m.includes('grok')) return 256_000;               // Grok 4 (xAI)
  if (m.includes('granite')) return 128_000;            // IBM Granite 4 (default local)
  if (m.includes('qwen2.5') || m.includes('qwen3') || m.includes('qwen')) return 32_000;
  if (m.includes('llama-3') || m.includes('llama3') || m.includes('llama')) return 128_000;
  if (m.includes('mistral') || m.includes('mixtral')) return 32_000;
  if (m.includes('gemma')) return 8_000;
  // Unknown model → null (honest): the meter shows the raw token count with NO denominator,
  // rather than a confident-wrong 32k that would hide a small model overflowing its real window.
  return null;
}

function fmtTokens(n: number): string {
  if (n < 1000) return `${n}`;
  const k = n / 1000;
  // Whole thousands read cleaner without a trailing ".0" (200k, not 200.0k).
  return `${Number.isInteger(k) ? k.toFixed(0) : k.toFixed(1)}k`;
}

interface Props {
  engagement: Engagement;
  messages: ChatMessage[];
  mode: ChatMode;
  sending: boolean;
  connected: boolean;
  llm: LLMSettings | null;
  lastUserMsg: string;
  activeThreadId: string | null;
  selTargets: Set<string>;
  setSelTargets: (updater: Set<string> | ((prev: Set<string>) => Set<string>)) => void;
  input: string;
  setInput: (s: string) => void;
  inputRef: React.RefObject<HTMLTextAreaElement>;
  // Compact layout (the narrow side panel): drop the mode hint text so the
  // Command/Advise/Research switcher + token meter still fit on one row.
  compact?: boolean;
}

// Target picker + mode selector + LLM/context meter + slash typeahead + the input
// box. Rendered by both the HANNIBAL tab and the side panel; the conversation state
// lives in the chatSession store. Per-view state here is only the input draft, the
// target selection, and the slash-menu highlight.
export function ChatComposer({
  engagement, messages, mode, sending, connected, llm, lastUserMsg, activeThreadId,
  selTargets, setSelTargets, input, setInput, inputRef, compact,
}: Props) {
  // Slash-command typeahead: highlighted item in the "/…" menu.
  const [slashIdx, setSlashIdx] = useState(0);

  // Operator-selected scope values, in scope order — passed to the store per send.
  function selectedTargets(): string[] {
    const s = engagement.scope;
    const allVals = [...(s.ips ?? []), ...(s.domains ?? []), ...(s.cidrs ?? [])];
    return allVals.filter(v => selTargets.has(v));
  }

  function toggleTarget(v: string) {
    setSelTargets(prev => { const n = new Set(prev); n.has(v) ? n.delete(v) : n.add(v); return n; });
  }

  function sendChat(text: string) {
    sessionSend(engagement, text, selectedTargets());
  }

  function handleSend() {
    if (!input.trim()) return;
    const slash = parseSlash(input);
    if (slash) { runSlash(slash.cmd, slash.arg); return; }
    const msg = input.trim();
    setInput('');
    sendChat(msg);
  }

  // Interrupt the in-flight turn so the operator can edit and resend. The store
  // drops the partial reply + detaches the socket; restore the prompt to the input.
  function handleStop() {
    sessionStop();
    if (lastUserMsg) setInput(lastUserMsg);
  }

  // Run a client-side slash command (no LLM call). Clears the input afterwards.
  function runSlash(cmd: SlashCommand, arg: string) {
    switch (cmd.name) {
      case 'command': case 'advise': case 'research':
        setMode(cmd.name); break;
      case 'new': sessionNew(engagement); break;
      case 'rename': if (arg && activeThreadId) sessionRename(engagement, activeThreadId, arg); break;
      case 'clear': sessionClear(); break;
      case 'copy': {
        const last = [...messages].reverse().find(m => m.role === 'assistant' && m.content);
        if (last) copyText(last.content, 'Copied response');
        break;
      }
      case 'halt': if (sending) handleStop(); break;
    }
    setInput('');
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (slashOpen) {
      if (e.key === 'ArrowDown') { e.preventDefault(); setSlashIdx(i => Math.min(i + 1, slashMatches.length - 1)); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); setSlashIdx(i => Math.max(i - 1, 0)); return; }
      if (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey)) {
        e.preventDefault();
        const c = slashMatches[Math.min(slashIdx, slashMatches.length - 1)];
        if (c.takesArg) setInput('/' + c.name + ' ');   // fill; keep typing the argument
        else runSlash(c, '');
        return;
      }
      if (e.key === 'Escape') { e.preventDefault(); setInput(''); return; }
    }
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(); }
  }

  // Slash-command typeahead state (derived each render; read by handleKeyDown too).
  const slashMatches = filterSlash(input);
  const slashOpen = !sending && slashMatches.length > 0;
  const slashActive = Math.min(slashIdx, slashMatches.length - 1);

  return (
    <>
      {/* Target picker — fills <ip>/<domain>/<cidr>/<target> in command blocks.
          Shown only when the engagement has more than one target. */}
      {(() => {
        const s = engagement.scope;
        const groups = [
          { label: 'IP', icon: '•', items: s.ips ?? [] },
          { label: 'Domain', icon: '⊞', items: s.domains ?? [] },
          { label: 'CIDR', icon: '⊕', items: s.cidrs ?? [] },
        ].filter(g => g.items.length);
        const allVals = groups.flatMap(g => g.items);
        if (allVals.length < 1) return null;
        const allSel = allVals.every(v => selTargets.has(v));
        return (
          <div data-nogreek style={{
            borderTop: '1px solid var(--border)', background: 'var(--bg-panel)',
            padding: '7px var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-1-5)', flexWrap: 'wrap',
            position: 'relative', zIndex: 1,
          }}>
            <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.12em', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Targets</span>
            {groups.flatMap(g => g.items.map(v => {
              const on = selTargets.has(v);
              return (
                <button key={v} onClick={() => toggleTarget(v)} title={`${g.label}: ${v}`} aria-pressed={on} style={{
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: '2px 9px', borderRadius: 999,
                  cursor: 'pointer', whiteSpace: 'nowrap',
                  border: `1px solid ${on ? 'var(--purple)' : 'var(--border)'}`,
                  background: on ? 'var(--purple-bg)' : 'transparent',
                  color: on ? 'var(--purple-bright)' : 'var(--text-secondary)',
                }}>
                  <span style={{ opacity: 0.55, marginRight: 'var(--space-1)' }}>{g.icon}</span>{v}
                </button>
              );
            }))}
            <button
              onClick={() => setSelTargets(allSel ? new Set() : new Set(allVals))}
              title={allSel ? 'Deselect all targets' : 'Select all targets'}
              style={{
                marginLeft: 'auto', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: '2px 9px', borderRadius: 'var(--radius-xs)',
                cursor: 'pointer', border: '1px solid var(--border)', background: 'transparent', color: 'var(--text-secondary)',
              }}
            >{allSel ? 'Clear' : 'All'}</button>
          </div>
        );
      })()}

      {/* Mode: Command (runnable commands) vs Advise (Operator Advisor — situational
          tactical advice + commands). Advise also auto-triggers on situational phrasing. */}
      <div data-nogreek style={{
        borderTop: '1px solid var(--border)', background: 'var(--bg-panel)',
        padding: 'var(--space-1-5) var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)', position: 'relative', zIndex: 1,
      }}>
        <span style={{ fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', letterSpacing: '0.12em', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Mode</span>
        <div role="group" aria-label="Chat mode"
          style={{ display: 'inline-flex', border: '1px solid var(--border)', borderRadius: 999, overflow: 'hidden' }}>
          {(['command', 'advise', 'research'] as const).map(m => {
            const on = mode === m;
            const titles = {
              command: 'Return runnable commands',
              advise: 'Describe your situation; get tactical advice + commands',
              research: 'Search the web and answer with cited sources',
            } as const;
            return (
              <button key={m} className="seg-btn" onClick={() => setMode(m)} aria-pressed={on}
                title={titles[m]}
                style={{
                  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', padding: '2px var(--space-3)', cursor: 'pointer', border: 'none',
                  // AA-safe selected state: translucent accent tint + bright-accent text
                  // (matches the Targets toggle); white-on-solid-accent failed contrast.
                  background: on ? 'var(--purple-bg)' : 'transparent',
                  color: on ? 'var(--purple-bright)' : 'var(--text-secondary)', textTransform: 'capitalize',
                }}>{m}</button>
            );
          })}
        </div>
        {!compact && mode === 'advise' && (
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            Describe your situation — foothold, open ports, goal.
          </span>
        )}
        {!compact && mode === 'research' && (
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            Ask a question — searches the web, answers with cited sources.
          </span>
        )}
        {/* Model + context meter — which LLM is answering, and how full the
            conversation is against its (best-effort) context window. Hidden in the
            narrow side panel (compact), where the usage bar crowds the row and looks
            messy — the main HANNIBAL tab still shows it. */}
        {!compact && llm && (() => {
          const tok = estimateTokens(messages);
          const win = contextWindowFor(llm.model);   // null = window unknown → show tokens only, no bar
          const pct = win ? Math.min(100, Math.round((tok / win) * 100)) : 0;
          const title = win
            ? `LLM: ${llm.provider} · ${llm.model} — ~${fmtTokens(tok)} of ${fmtTokens(win)} context tokens`
            : `LLM: ${llm.provider} · ${llm.model} — ~${fmtTokens(tok)} tokens (context window unknown)`;
          return (
            <span title={title} style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 'var(--space-1-5)', fontSize: 'var(--text-2xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
              <span style={{ color: 'var(--purple-bright)' }}>◈</span>
              <span>{llm.model}</span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                {win !== null && (
                  <span style={{ width: 46, height: 4, borderRadius: 2, background: 'var(--border)', overflow: 'hidden' }}>
                    <span style={{ display: 'block', height: '100%', width: `${pct}%`, background: pct > 85 ? 'var(--red)' : 'var(--purple)' }} />
                  </span>
                )}
                <span>~{fmtTokens(tok)}{win !== null ? `/${fmtTokens(win)}` : ''}</span>
              </span>
            </span>
          );
        })()}
      </div>

      {/* Slash-command typeahead — deterministic, client-side; no LLM call. */}
      {slashOpen && (
        <div data-nogreek id="slash-listbox" role="listbox" aria-label="Slash commands" style={{
          margin: '0 var(--space-3)', border: '1px solid var(--border)', borderBottom: 'none',
          borderTopLeftRadius: 'var(--radius-sm)', borderTopRightRadius: 'var(--radius-sm)',
          background: 'var(--bg-panel)', boxShadow: '0 -6px 20px rgba(0,0,0,0.28)', overflow: 'hidden',
        }}>
          {slashMatches.map((c, i) => {
            const on = i === slashActive;
            return (
              <div key={c.name}
                id={`slash-opt-${i}`}
                role="option"
                aria-selected={on}
                onMouseEnter={() => setSlashIdx(i)}
                onMouseDown={e => { e.preventDefault(); if (c.takesArg) setInput('/' + c.name + ' '); else runSlash(c, ''); }}
                style={{
                  display: 'flex', alignItems: 'baseline', gap: 'var(--space-2)', cursor: 'pointer',
                  padding: '5px var(--space-3)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)',
                  background: on ? 'var(--purple-bg)' : 'transparent',
                  color: on ? 'var(--purple-bright)' : 'var(--text-secondary)',
                }}>
                <span style={{ minWidth: 78 }}>/{c.name}{c.takesArg ? ' …' : ''}</span>
                <span style={{ color: 'var(--text-muted)' }}>{c.description}</span>
              </div>
            );
          })}
        </div>
      )}

      {/* Connection grace: when the backend socket is down (restart, LLM host
          unreachable) the Send button is disabled — say so, and reassure the
          operator it's auto-reconnecting, instead of a silently dead button.
          Drafting stays enabled so orders written while offline aren't lost. */}
      {!connected && !sending && (
        <div data-nogreek role="status" style={{
          margin: '0 var(--space-3)', padding: '5px var(--space-2-5)',
          display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
          fontFamily: 'var(--font-mono)', fontSize: 'var(--text-2xs)', letterSpacing: '0.04em',
          color: 'var(--yellow)', background: 'rgba(var(--purple-rgb),0.05)',
          border: '1px solid var(--border)', borderBottom: 'none',
          borderTopLeftRadius: 'var(--radius-sm)', borderTopRightRadius: 'var(--radius-sm)',
        }}>
          <span aria-hidden="true">⟳</span>
          <span>Reconnecting to the backend — you can keep drafting; orders send once it's back.</span>
        </div>
      )}

      <div className="chat-input-area">
        <textarea ref={inputRef} className="chat-input" value={input} onChange={e => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          role="combobox"
          aria-expanded={slashOpen}
          aria-controls={slashOpen ? 'slash-listbox' : undefined}
          aria-activedescendant={slashOpen ? `slash-opt-${slashActive}` : undefined}
          aria-autocomplete="list"
          placeholder={sending
            ? 'ĦΔΠΠΙΒΔŁ is marshalling a response… (sound the Halt to edit)'
            : !connected
              ? 'Reconnecting to the backend…'
              : (compact ? 'Brief ĦΔΠΠΙΒΔŁ…' : 'Brief ĦΔΠΠΙΒΔŁ… (Enter to send, Shift+Enter for newline)')}
          disabled={sending} rows={1} />
        {sending ? (
          <Button
            variant="primary"
            onClick={handleStop}
            title="Halt the response and edit your orders"
            style={{
              background: 'linear-gradient(180deg, #b23b32, #8a2420)',  // oxblood — Carthage war-red
              borderColor: '#c0352f',
              color: '#f2e6d4',  // parchment
            }}
          >▮ Halt</Button>
        ) : (
          <Button variant="primary" onClick={handleSend} disabled={!connected || !input.trim()}
            title={!connected ? 'Waiting for the backend to reconnect' : undefined}>Send</Button>
        )}
      </div>
    </>
  );
}
