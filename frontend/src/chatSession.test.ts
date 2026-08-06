import { describe, it, expect, beforeEach } from 'vitest'
import {
  subscribe, getSnapshot, setMode, openEngagement, switchThread, newThread,
  __applyFrameForTest as applyFrame, __resetSessionForTest, __setEngContextForTest,
  __primeSendForTest, __interruptInFlightForTest as interruptInFlight,
} from './chatSession'
import type { Engagement } from './types'

// Minimal localStorage stub — the store persists threads through chatThreads.ts,
// which guards every access in try/catch but needs a working store to round-trip.
function installLocalStorage() {
  const map = new Map<string, string>()
  ;(globalThis as unknown as { localStorage: Storage }).localStorage = {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: string) => { map.set(k, String(v)) },
    removeItem: (k: string) => { map.delete(k) },
    clear: () => { map.clear() },
    key: (i: number) => Array.from(map.keys())[i] ?? null,
    get length() { return map.size },
  } as Storage
}

const ENG = { id: 'eng-1', scope: { ips: [], domains: [], cidrs: [] } } as unknown as Engagement

beforeEach(() => {
  installLocalStorage()
  __resetSessionForTest()
})

describe('streaming reducer (applyFrame)', () => {
  beforeEach(() => __setEngContextForTest('eng-1', 't-1'))

  it('start pushes a streaming placeholder and flips sending on', () => {
    applyFrame({ type: 'start' })
    const s = getSnapshot()
    expect(s.sending).toBe(true)
    expect(s.messages).toHaveLength(1)
    expect(s.messages[0]).toMatchObject({ role: 'assistant', content: '', streaming: true })
    expect(typeof s.messages[0].id).toBe('string')
  })

  it('chunk accumulates onto the last streaming message', () => {
    applyFrame({ type: 'start' })
    applyFrame({ type: 'chunk', content: 'Hel' })
    applyFrame({ type: 'chunk', content: 'lo' })
    expect(getSnapshot().messages[0].content).toBe('Hello')
    expect(getSnapshot().messages[0].streaming).toBe(true)
  })

  it('done settles the message IN PLACE, keeping the same id (no remount)', () => {
    applyFrame({ type: 'start' })
    const streamingId = getSnapshot().messages[0].id
    applyFrame({ type: 'chunk', content: 'partial' })
    applyFrame({ type: 'done', content: 'final answer' })
    const s = getSnapshot()
    expect(s.sending).toBe(false)
    expect(s.messages).toHaveLength(1)
    expect(s.messages[0].streaming).toBe(false)
    expect(s.messages[0].content).toBe('final answer')
    expect(s.messages[0].id).toBe(streamingId)   // ← the key that makes two views safe
  })

  it('error drops the partial placeholder and appends an error turn', () => {
    applyFrame({ type: 'start' })
    applyFrame({ type: 'chunk', content: 'half' })
    applyFrame({ type: 'error', content: 'boom' })
    const s = getSnapshot()
    expect(s.sending).toBe(false)
    expect(s.messages).toHaveLength(1)
    expect(s.messages[0].content).toBe('[Error] boom')
    expect(s.messages[0].streaming).toBeFalsy()
  })
})

describe('mid-turn disconnect grace (interruptInFlight)', () => {
  beforeEach(() => __setEngContextForTest('eng-1', 't-1'))

  it('settles a hanging turn when the socket drops mid-stream', () => {
    __primeSendForTest()
    applyFrame({ type: 'start' })
    applyFrame({ type: 'chunk', content: 'partial ans' })
    expect(getSnapshot().sending).toBe(true)
    interruptInFlight()                                 // socket closed mid-turn
    const s = getSnapshot()
    expect(s.sending).toBe(false)                       // spinner cleared, no hang
    expect(s.messages).toHaveLength(1)                  // orphaned partial dropped
    expect(s.messages[0].streaming).toBeFalsy()
    expect(s.messages[0].content).toContain('Connection lost')
  })

  it('is a no-op when no turn is in flight (idle disconnect)', () => {
    const before = getSnapshot().messages.length
    interruptInFlight()
    expect(getSnapshot().messages.length).toBe(before)
    expect(getSnapshot().sending).toBe(false)
  })
})

describe('two-subscriber parity', () => {
  it('both subscribers fire and observe the identical snapshot after a turn', () => {
    __setEngContextForTest('eng-1', 't-1')
    let aSnap = getSnapshot()
    let bSnap = getSnapshot()
    let aCount = 0, bCount = 0
    subscribe(() => { aCount++; aSnap = getSnapshot() })
    subscribe(() => { bCount++; bSnap = getSnapshot() })

    applyFrame({ type: 'start' })
    applyFrame({ type: 'chunk', content: 'yo' })
    applyFrame({ type: 'done', content: 'done text' })

    expect(aCount).toBeGreaterThan(0)
    expect(bCount).toBe(aCount)
    expect(aSnap).toBe(bSnap)                         // same object identity
    expect(aSnap.messages[0].content).toBe('done text')
  })
})

describe('threads', () => {
  it('openEngagement seeds a Main thread and a greeting', () => {
    openEngagement(ENG)
    const s = getSnapshot()
    expect(s.engId).toBe('eng-1')
    expect(s.threads).toHaveLength(1)
    expect(s.activeThreadId).toBeTruthy()
    expect(s.messages[0].id).toBe('greeting')
  })

  it('a settled turn persists and survives a thread round-trip', () => {
    openEngagement(ENG)
    const firstThread = getSnapshot().activeThreadId!
    // A real send clears the engagement-switch cancel guard before frames arrive.
    __primeSendForTest()
    // Simulate a completed turn on the first thread.
    applyFrame({ type: 'start' })
    applyFrame({ type: 'done', content: 'remembered reply' })
    // New thread, then switch back — the reply must still be there.
    newThread(ENG)
    expect(getSnapshot().activeThreadId).not.toBe(firstThread)
    switchThread(ENG, firstThread)
    const s = getSnapshot()
    expect(s.activeThreadId).toBe(firstThread)
    expect(s.messages.some(m => m.content === 'remembered reply')).toBe(true)
  })

  it('openEngagement is idempotent for the same engagement id', () => {
    openEngagement(ENG)
    const threadsRef = getSnapshot().threads
    openEngagement(ENG)                              // second consumer calling in
    expect(getSnapshot().threads).toBe(threadsRef)   // no reload, same array identity
  })
})

describe('mode', () => {
  it('setMode updates the snapshot', () => {
    expect(getSnapshot().mode).toBe('command')
    setMode('advise')
    expect(getSnapshot().mode).toBe('advise')
  })
})
