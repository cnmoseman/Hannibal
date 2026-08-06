// Completion "ping" — a short, synthesized chime played when a long-running action
// finishes (a command, an OSINT scan, a Hannibal chat response, or a Surus run).
// Pure Web Audio (no asset to ship); respects a persisted on/off preference (default ON).

const KEY = 'hannibal.chime';

let enabled: boolean = (() => {
  try { return localStorage.getItem(KEY) !== '0'; } catch { return true; }
})();

const listeners = new Set<() => void>();
export function subscribeChime(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}
export function chimeEnabled(): boolean { return enabled; }
export function setChimeEnabled(v: boolean): void {
  enabled = v;
  try { localStorage.setItem(KEY, v ? '1' : '0'); } catch { /* ignore */ }
  for (const l of listeners) l();
  if (v) chime('surus'); // audible confirmation when turned on
}

export type ChimeKind = 'command' | 'scan' | 'chat' | 'surus';

// Distinct root note per kind, so you can tell what finished without looking:
// scan (D5) · command (E5) · surus (C5, the elephant's lower call) · chat (G5).
const BASE: Record<ChimeKind, number> = { command: 659.25, scan: 587.33, chat: 783.99, surus: 523.25 };

let ctx: AudioContext | null = null;
function audioCtx(): AudioContext | null {
  try {
    const AC = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    if (!AC) return null;
    if (!ctx) ctx = new AC();
    if (ctx.state === 'suspended') void ctx.resume();
    return ctx;
  } catch { return null; }
}

// A short algorithmic reverb, built once per context, so the horn keeps a soft
// bronze tail after the note stops. Voices send a copy of their signal here.
let verbSend: GainNode | null = null;
function reverb(ac: AudioContext): GainNode | null {
  if (verbSend) return verbSend;
  try {
    const len = Math.floor(ac.sampleRate * 1.6);
    const buf = ac.createBuffer(2, len, ac.sampleRate);
    for (let c = 0; c < 2; c++) {
      const d = buf.getChannelData(c);
      for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 3.2);
    }
    const conv = ac.createConvolver();
    conv.buffer = buf;
    const wet = ac.createGain();
    wet.gain.value = 0.09;              // subtle — a tail, not a hall
    const send = ac.createGain();
    send.connect(conv); conv.connect(wet); wet.connect(ac.destination);
    verbSend = send;
    return send;
  } catch { return null; }
}

// A low, swelling war-horn call — two sawtooth voices an octave down (root + a fifth),
// each swept open by a lowpass and given a slow swell, with a short reverb tail. A nod
// to Hannibal’s marching column; weighty and deliberate rather than a quick ping.
export function chime(kind: ChimeKind = 'command'): void {
  if (!enabled) return;
  const ac = audioCtx();
  if (!ac) return;
  const now = ac.currentTime;
  const root = BASE[kind] / 2;         // drop an octave into horn territory
  const master = ac.createGain();
  master.gain.value = 0.34;            // filtered & dark, so a touch louder than the old ping
  master.connect(ac.destination);
  const send = reverb(ac);

  // [freq, startOffset, peak, attack]
  const voices: Array<[number, number, number, number]> = [
    [root, 0, 1.0, 0.09],
    [root * 1.4983, 0.02, 0.6, 0.11],  // a perfect fifth above
  ];
  const dur = 0.92;
  for (const [freq, offset, peak, atk] of voices) {
    const osc = ac.createOscillator();
    const lp = ac.createBiquadFilter();
    const g = ac.createGain();
    osc.type = 'sawtooth';
    osc.frequency.value = freq;
    const start = now + offset;
    lp.type = 'lowpass';
    lp.frequency.setValueAtTime(500, start);
    lp.frequency.exponentialRampToValueAtTime(900, start + dur);   // slowly opens
    g.gain.setValueAtTime(0.0001, start);
    g.gain.exponentialRampToValueAtTime(peak, start + atk);        // slow swell
    g.gain.exponentialRampToValueAtTime(0.0001, start + dur);      // long fall
    osc.connect(lp); lp.connect(g); g.connect(master);
    if (send) g.connect(send);
    osc.start(start);
    osc.stop(start + dur + 0.05);
  }
}

// Best-effort: create/resume the audio context on the first user gesture so chimes
// that fire later (after an async action completes) are audible in strict browsers.
if (typeof window !== 'undefined') {
  const unlock = () => {
    audioCtx();
    window.removeEventListener('pointerdown', unlock);
    window.removeEventListener('keydown', unlock);
  };
  window.addEventListener('pointerdown', unlock, { once: true });
  window.addEventListener('keydown', unlock, { once: true });
}
