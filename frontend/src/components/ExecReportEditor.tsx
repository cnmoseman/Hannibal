import { useState, useRef, useEffect } from 'react';
import { toast } from '../toast';
import { Button, IconButton, Modal } from './ui';
import {
  execReportChat, fetchExecOverrides, resetExecOverrides,
  getExecInstructions, setExecInstructions, execReportPreviewUrl,
  type ExecChatMsg,
} from '../api';

interface ReportOpts { classification?: string; preparedFor?: string; title?: string }
interface Props {
  engagementId: string;
  engagementName: string;
  reportOpts: ReportOpts;
  sections?: string[];   // section-picker ids currently selected (undefined = all sections)
  onClose: () => void;
}

const MONO = 'var(--font-mono)';
const HINT = 'Ask me to retitle the report, rewrite or trim the executive summary, hide a '
  + 'section, add an analyst note, rename a table column, or add a finding.';

/** Focused modal for AI-assisted editing of the OSINT Findings Report. Chat on the
 *  left drives non-destructive, report-scoped overrides; a live iframe preview on the
 *  right re-renders after every edit. Reset reverts to the auto-generated report. */
export function ExecReportEditor({ engagementId, engagementName, reportOpts, sections, onClose }: Props) {
  const [history, setHistory] = useState<ExecChatMsg[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [bust, setBust] = useState(() => Date.now());
  const [instrOpen, setInstrOpen] = useState(false);
  const [instrText, setInstrText] = useState('');
  const [instrBusy, setInstrBusy] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  // Hide the global brand watermark while this popout is open (it would otherwise
  // peek through the modal's translucent backdrop).
  useEffect(() => {
    document.body.classList.add('scribe-open');
    return () => document.body.classList.remove('scribe-open');
  }, []);

  // Seed prior conversation/overrides so the modal resumes where the analyst left off.
  useEffect(() => {
    fetchExecOverrides(engagementId)
      .then(d => setHistory(d.history || []))
      .catch(() => { /* first-time / empty is fine */ });
  }, [engagementId]);

  // Stick to the bottom as the reply streams, but stop fighting the user once they
  // scroll up to re-read. The first populated load still opens at the latest message.
  const initialScrollRef = useRef(true);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
    if (initialScrollRef.current || atBottom) el.scrollTo({ top: el.scrollHeight });
    if (history.length) initialScrollRef.current = false;
  }, [history, busy]);

  async function send() {
    const msg = input.trim();
    if (!msg || busy) return;
    setInput('');
    const prior = history;                              // sent to the backend (it appends msg)
    const base = [...history, { role: 'user' as const, content: msg }];
    setHistory(base);
    setBusy(true);
    let acc = '';
    try {
      await execReportChat(engagementId, msg, prior, ev => {
        if (ev.type === 'reply' && ev.delta) {         // stream the reply as it types
          acc += ev.delta;
          setHistory([...base, { role: 'assistant', content: acc }]);
        } else if (ev.type === 'done') {
          setHistory([...base, { role: 'assistant', content: ev.reply || acc || 'Done.' }]);
          if (ev.changed) setBust(Date.now());          // overrides changed → reload preview
        } else if (ev.type === 'error') {
          setHistory([...base, { role: 'assistant', content: `⚠ ${ev.error}` }]);
        }
      }, sections);
    } catch (e) {
      setHistory([...base, { role: 'assistant', content: `⚠ ${(e as Error).message}` }]);
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    setConfirmReset(false);
    try {
      await resetExecOverrides(engagementId);
      setHistory([]);
      setBust(Date.now());
      toast.success('Report edits cleared');
    } catch (e) {
      toast.error(`Reset failed: ${(e as Error).message}`);
    }
  }

  async function openInstructions() {
    setInstrOpen(true);
    try { setInstrText(await getExecInstructions()); }
    catch (e) { toast.error(`Couldn't load instructions: ${(e as Error).message}`); }
  }

  async function saveInstructions() {
    setInstrBusy(true);
    try { await setExecInstructions(instrText); toast.success('Instructions saved'); setInstrOpen(false); }
    catch (e) { toast.error(`Save failed: ${(e as Error).message}`); }
    finally { setInstrBusy(false); }
  }

  // The shared Modal portals to <body>, so the overlay lives in the root stacking context —
  // otherwise its z-index is trapped inside the tab-content stacking context and the z-index:10
  // app banner paints over the top (the "banner cutting into the Scribe" bug), most visibly when
  // zoomed. A full-bleed workspace (92%×88%), so accent/padding are overridden off.
  return (
    <Modal onClose={onClose} ariaLabel="Findings Report · AI Scribe" align="center" accent={false}
      maxWidth={1400} width="92%" padding="0"
      card={{ height: '88%', display: 'flex', flexDirection: 'column', overflow: 'hidden',
        boxShadow: '0 12px 40px rgba(0,0,0,0.55)' }}>

        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px', borderBottom: '1px solid var(--border)', flexShrink: 0 }}>
          <span style={{ fontFamily: MONO, fontSize: 'var(--text-base)', fontWeight: 600, letterSpacing: '0.06em', textTransform: 'uppercase' }}>
            Findings Report · AI Scribe
          </span>
          <span style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {engagementName}
          </span>
          <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
            <Button variant="tool" title="Edit the global steering instructions" onClick={openInstructions}>⚙ Instructions</Button>
            <Button variant="tool" title="Open the report in a new tab" onClick={() => window.open(execReportPreviewUrl(engagementId, reportOpts, bust, sections), '_blank')}>▤ Open</Button>
            <Button variant="tool" title="Clear all AI edits" onClick={() => setConfirmReset(true)} style={{ color: 'var(--red)', borderColor: 'var(--red)' }}>⟲ Reset</Button>
            <IconButton title="Close" onClick={onClose}>✕</IconButton>
          </div>
        </div>

        {/* Body: chat | preview */}
        <div style={{ flex: 1, display: 'flex', minHeight: 0 }}>
          {/* Chat pane */}
          <div style={{ width: '38%', minWidth: 320, display: 'flex', flexDirection: 'column', borderRight: '1px solid var(--border)' }}>
            <div ref={scrollRef} style={{ flex: 1, overflowY: 'auto', padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
              {history.length === 0 && (
                <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)', lineHeight: 1.6 }}>{HINT}</div>
              )}
              {history.map((m, i) => (
                <div key={i} style={{ display: 'flex', flexDirection: 'column', gap: 3, alignItems: m.role === 'user' ? 'flex-end' : 'flex-start' }}>
                  <span style={{ fontFamily: MONO, fontSize: 'var(--text-xs)', letterSpacing: '0.08em', color: m.role === 'user' ? 'var(--blue)' : 'var(--purple)' }}>
                    {m.role === 'user' ? 'OPERATOR' : 'SCRIBE'}
                  </span>
                  <div style={{ maxWidth: '92%', fontSize: 'var(--text-base)', lineHeight: 1.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word', padding: '7px 10px', borderRadius: 6, background: m.role === 'user' ? 'rgba(var(--purple-rgb),0.10)' : 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-primary)' }}>
                    {m.content}
                  </div>
                </div>
              ))}
              {busy && history[history.length - 1]?.role !== 'assistant' &&
                <div style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>scribe is thinking…</div>}
            </div>
            <div style={{ display: 'flex', gap: 6, padding: 10, borderTop: '1px solid var(--border)', flexShrink: 0 }}>
              <textarea
                value={input}
                onChange={e => setInput(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } }}
                placeholder="Describe an edit…  (Enter to send, Shift+Enter for newline)"
                rows={2}
                style={{ flex: 1, fontSize: 'var(--text-base)', fontFamily: MONO, resize: 'none', background: 'var(--bg-black)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 4, padding: '6px 8px' }}
              />
              <Button variant="primary" style={{ fontSize: 'var(--text-base)', alignSelf: 'stretch' }} disabled={busy || !input.trim()} onClick={send}>Send</Button>
            </div>
          </div>

          {/* Live preview */}
          <div data-nogreek style={{ flex: 1, background: 'var(--bg-black)', minWidth: 0 }}>
            <iframe
              title="Findings Report preview"
              src={execReportPreviewUrl(engagementId, reportOpts, bust, sections)}
              style={{ width: '100%', height: '100%', border: 'none', background: '#fff' }}
            />
          </div>
        </div>

        {/* Instructions editor — stacked shared Modal (mount-to-open via instrOpen). */}
        {instrOpen && (
          <Modal onClose={() => setInstrOpen(false)} labelledById="scribe-instr-title" accent={false}
            maxWidth={820} width="70%" scroll
            card={{ height: '74%', display: 'flex', flexDirection: 'column' }}>
            <div id="scribe-instr-title" style={{ fontFamily: MONO, fontSize: 'var(--text-sm)', color: 'var(--purple)', letterSpacing: '0.08em', marginBottom: 8 }}>EXEC REPORT SCRIBE · STEERING INSTRUCTIONS (GLOBAL)</div>
            <textarea autoFocus value={instrText} onChange={e => setInstrText(e.target.value)}
              style={{ flex: 1, fontSize: 'var(--text-base)', fontFamily: MONO, resize: 'none', background: 'var(--bg-black)', color: 'var(--text-primary)', border: '1px solid var(--border)', borderRadius: 4, padding: 10, lineHeight: 1.5 }} />
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 10 }}>
              <Button size="sm" onClick={() => setInstrOpen(false)}>Cancel</Button>
              <Button variant="primary" size="sm" disabled={instrBusy} onClick={saveInstructions}>Save</Button>
            </div>
          </Modal>
        )}

        {/* Reset confirmation — stacked confirm Modal; Esc dismisses just this layer. */}
        {confirmReset && (
          <Modal onClose={() => setConfirmReset(false)} ariaLabel="Confirm reset" align="center"
            maxWidth={380} accent={false}>
            <div style={{ fontSize: 'var(--text-base)', lineHeight: 1.5, marginBottom: 14 }}>
              Clear all AI edits and revert to the generated report?
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
              <Button variant="tool" size="sm" onClick={() => setConfirmReset(false)}>Cancel</Button>
              <Button variant="primary" size="sm" onClick={reset} style={{ background: 'var(--red)', borderColor: 'var(--red)' }}>Clear edits</Button>
            </div>
          </Modal>
        )}
    </Modal>
  );
}
