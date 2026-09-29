import { describe, it, expect, beforeEach } from 'vitest'
import {
  initialSet, newSession, addSession, closeSession, updateSession,
  activeSession, isSessionRunning, deriveTitle, finalizeRunning, __resetSeqForTest,
  type SessionSet, type OutputEntry,
} from './commandSessions'

beforeEach(() => { __resetSeqForTest(1) })

const running = (): OutputEntry => ({ id: 1, command: 'x', lines: [], status: 'running' })
const done = (): OutputEntry => ({ id: 2, command: 'y', lines: ['ok'], status: 'done' })

describe('initialSet / newSession', () => {
  it('starts with a single empty active tab', () => {
    const set = initialSet()
    expect(set.sessions).toHaveLength(1)
    expect(set.activeId).toBe(set.sessions[0].id)
    expect(set.sessions[0].command).toBe('')
    expect(set.sessions[0].outputs).toEqual([])
  })

  it('gives each tab a unique monotonic id', () => {
    const a = newSession(), b = newSession()
    expect(a.id).not.toBe(b.id)
    expect(b.id).toBeGreaterThan(a.id)
  })
})

describe('addSession', () => {
  it('appends a tab and focuses it', () => {
    const set = addSession(initialSet())
    expect(set.sessions).toHaveLength(2)
    expect(set.activeId).toBe(set.sessions[1].id)
  })
})

describe('closeSession', () => {
  it('removes a non-active tab and keeps the active one focused', () => {
    let set = addSession(initialSet())           // [1,2], active 2
    const firstId = set.sessions[0].id
    set = closeSession(set, firstId)             // remove 1
    expect(set.sessions.map(s => s.id)).toEqual([2])
    expect(set.activeId).toBe(2)
  })

  it('focuses the left neighbour when the active tab is closed', () => {
    let set = initialSet()                       // [1]
    set = addSession(set)                         // [1,2]
    set = addSession(set)                         // [1,2,3] active 3
    const midId = set.sessions[1].id             // 2
    set = { ...set, activeId: midId }            // focus middle
    set = closeSession(set, midId)               // close active middle → left neighbour (1)
    expect(set.sessions.map(s => s.id)).toEqual([1, 3])
    expect(set.activeId).toBe(1)
  })

  it('focuses the new first tab when the leftmost active tab is closed', () => {
    let set = addSession(initialSet())           // [1,2]
    set = { ...set, activeId: set.sessions[0].id } // focus first (1)
    set = closeSession(set, set.sessions[0].id)  // close first
    expect(set.sessions.map(s => s.id)).toEqual([2])
    expect(set.activeId).toBe(2)
  })

  it('replaces the last tab with a fresh empty one instead of leaving zero', () => {
    const set = initialSet()
    const onlyId = set.sessions[0].id
    const after = closeSession(set, onlyId)
    expect(after.sessions).toHaveLength(1)
    expect(after.sessions[0].id).not.toBe(onlyId)  // brand new tab
    expect(after.activeId).toBe(after.sessions[0].id)
  })

  it('is a no-op for an unknown id', () => {
    const set = initialSet()
    expect(closeSession(set, 9999)).toBe(set)
  })
})

describe('updateSession', () => {
  it('patches only the targeted tab', () => {
    let set: SessionSet = addSession(initialSet())
    const targetId = set.sessions[0].id
    set = updateSession(set, targetId, s => ({ ...s, command: 'nmap -sV host' }))
    expect(set.sessions[0].command).toBe('nmap -sV host')
    expect(set.sessions[1].command).toBe('')
  })

  it('leaves the set untouched structurally for a missing id', () => {
    const set = initialSet()
    const after = updateSession(set, 9999, s => ({ ...s, command: 'x' }))
    expect(after.sessions[0].command).toBe('')
  })
})

describe('activeSession / isSessionRunning', () => {
  it('resolves the active tab', () => {
    const set = addSession(initialSet())
    expect(activeSession(set)?.id).toBe(set.activeId)
  })

  it('reports running only when an output entry is running', () => {
    const idle = { ...newSession(), outputs: [done()] }
    const busy = { ...newSession(), outputs: [done(), running()] }
    expect(isSessionRunning(idle)).toBe(false)
    expect(isSessionRunning(busy)).toBe(true)
  })
})

describe('finalizeRunning', () => {
  it('marks running entries halted across all tabs and leaves settled ones alone', () => {
    let set = addSession(initialSet())               // two tabs
    const [a, b] = set.sessions.map(s => s.id)
    set = updateSession(set, a, s => ({ ...s, outputs: [done(), running()] }))
    set = updateSession(set, b, s => ({ ...s, outputs: [running()] }))
    const out = finalizeRunning(set)
    expect(out.sessions[0].outputs.map(e => e.status)).toEqual(['done', 'halted'])
    expect(out.sessions[1].outputs[0].status).toBe('halted')
    expect(out.sessions[1].outputs[0].lines.join('')).toContain('[DETACHED]')
  })

  it('returns the same reference when nothing is running', () => {
    let set = initialSet()
    set = updateSession(set, set.activeId, s => ({ ...s, outputs: [done()] }))
    expect(finalizeRunning(set)).toBe(set)
  })
})

describe('deriveTitle', () => {
  it('uses the first token of the command', () => {
    expect(deriveTitle('nmap -sV 10.0.0.1')).toBe('nmap')
  })
  it('strips a leading path to the basename', () => {
    expect(deriveTitle('/usr/bin/gobuster dir -u http://x')).toBe('gobuster')
    expect(deriveTitle('..\\tools\\nuclei.exe -u x')).toBe('nuclei.exe')
  })
  it('truncates very long program names', () => {
    expect(deriveTitle('supercalifragilistic --flag')).toBe('supercalifrag…')
  })
  it('returns empty for blank input so callers keep the prior title', () => {
    expect(deriveTitle('   ')).toBe('')
    expect(deriveTitle('')).toBe('')
  })
})
