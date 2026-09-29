import { describe, it, expect } from 'vitest'
import {
  initialSet, addSession, closeSession, updateSession, renameSession,
  activeSession, isSessionRunning, deriveTitle, finalizeRunning,
  visibleSessions, focusSession, setLayout, paneCountOf,
  type OutputEntry,
} from './commandSessions'

// Build a set of N tabs in a given layout for the tiling tests.
function setOf(n: number, layout: 'single' | 'duo' | 'stack' | 'quad' = 'single') {
  let set = initialSet()
  for (let i = 1; i < n; i++) set = addSession(set)
  set = focusSession(set, 1)   // neutral active so applying a layout doesn't reorder
  return setLayout(set, layout)
}

const running = (): OutputEntry => ({ id: 1, command: 'x', lines: [], status: 'running' })
const done = (): OutputEntry => ({ id: 2, command: 'y', lines: ['ok'], status: 'done' })

describe('initialSet', () => {
  it('starts with a single empty "Command 1" tab', () => {
    const set = initialSet()
    expect(set.sessions).toHaveLength(1)
    expect(set.sessions[0].id).toBe(1)
    expect(set.sessions[0].title).toBe('Command 1')
    expect(set.sessions[0].custom).toBe(false)
    expect(set.activeId).toBe(1)
    expect(set.seq).toBe(2)
    expect(set.sessions[0].command).toBe('')
    expect(set.sessions[0].outputs).toEqual([])
  })

  it('is pure — two calls produce identical ids (StrictMode-safe)', () => {
    expect(initialSet().sessions[0].id).toBe(initialSet().sessions[0].id)
  })
})

describe('addSession', () => {
  it('appends a tab numbered from the set counter and focuses it', () => {
    const set = addSession(initialSet())
    expect(set.sessions).toHaveLength(2)
    expect(set.sessions[1].id).toBe(2)
    expect(set.sessions[1].title).toBe('Command 2')
    expect(set.activeId).toBe(2)
    expect(set.seq).toBe(3)
  })

  it('keeps ids unique and increasing across adds', () => {
    const set = addSession(addSession(initialSet()))
    expect(set.sessions.map(s => s.id)).toEqual([1, 2, 3])
  })
})

describe('closeSession', () => {
  it('removes a non-active tab and keeps the active one focused', () => {
    let set = addSession(initialSet())           // [1,2], active 2
    set = closeSession(set, 1)
    expect(set.sessions.map(s => s.id)).toEqual([2])
    expect(set.activeId).toBe(2)
  })

  it('focuses the left neighbour when the active middle tab is closed', () => {
    let set = addSession(addSession(initialSet())) // [1,2,3] active 3
    set = { ...set, activeId: 2 }                   // focus middle
    set = closeSession(set, 2)
    expect(set.sessions.map(s => s.id)).toEqual([1, 3])
    expect(set.activeId).toBe(1)
  })

  it('focuses the new first tab when the leftmost active tab is closed', () => {
    let set = addSession(initialSet())           // [1,2]
    set = { ...set, activeId: 1 }
    set = closeSession(set, 1)
    expect(set.sessions.map(s => s.id)).toEqual([2])
    expect(set.activeId).toBe(2)
  })

  it('replaces the last tab with a fresh empty "Command 1"', () => {
    let set = updateSession(initialSet(), 1, s => ({ ...s, outputs: [done()], command: 'nmap' }))
    set = closeSession(set, 1)
    expect(set.sessions).toHaveLength(1)
    expect(set.sessions[0].title).toBe('Command 1')
    expect(set.sessions[0].command).toBe('')
    expect(set.sessions[0].outputs).toEqual([])
    expect(set.activeId).toBe(set.sessions[0].id)
  })

  it('is a no-op for an unknown id', () => {
    const set = initialSet()
    expect(closeSession(set, 9999)).toBe(set)
  })
})

describe('updateSession', () => {
  it('patches only the targeted tab', () => {
    let set = addSession(initialSet())
    set = updateSession(set, 1, s => ({ ...s, command: 'nmap -sV host' }))
    expect(set.sessions[0].command).toBe('nmap -sV host')
    expect(set.sessions[1].command).toBe('')
  })
})

describe('renameSession', () => {
  it('sets a custom title and marks the tab renamed', () => {
    const set = renameSession(initialSet(), 1, '  recon box  ')
    expect(set.sessions[0].title).toBe('recon box')
    expect(set.sessions[0].custom).toBe(true)
  })

  it('reverts to the default label and clears custom when cleared', () => {
    let set = renameSession(initialSet(), 1, 'recon')
    set = renameSession(set, 1, '   ')
    expect(set.sessions[0].title).toBe('Command 1')
    expect(set.sessions[0].custom).toBe(false)
  })
})

describe('activeSession / isSessionRunning', () => {
  it('resolves the active tab', () => {
    const set = addSession(initialSet())
    expect(activeSession(set)?.id).toBe(set.activeId)
  })

  it('reports running only when an output entry is running', () => {
    const set = updateSession(initialSet(), 1, s => ({ ...s, outputs: [done()] }))
    expect(isSessionRunning(set.sessions[0])).toBe(false)
    const busy = updateSession(set, 1, s => ({ ...s, outputs: [done(), running()] }))
    expect(isSessionRunning(busy.sessions[0])).toBe(true)
  })
})

describe('finalizeRunning', () => {
  it('marks running entries halted across all tabs and leaves settled ones alone', () => {
    let set = addSession(initialSet())               // tabs 1 and 2
    set = updateSession(set, 1, s => ({ ...s, outputs: [done(), running()] }))
    set = updateSession(set, 2, s => ({ ...s, outputs: [running()] }))
    const out = finalizeRunning(set)
    expect(out.sessions[0].outputs.map(e => e.status)).toEqual(['done', 'halted'])
    expect(out.sessions[1].outputs[0].status).toBe('halted')
    expect(out.sessions[1].outputs[0].lines.join('')).toContain('[DETACHED]')
  })

  it('returns the same reference when nothing is running', () => {
    const set = updateSession(initialSet(), 1, s => ({ ...s, outputs: [done()] }))
    expect(finalizeRunning(set)).toBe(set)
  })
})

describe('layout: paneCount / visibleSessions', () => {
  it('starts single-pane', () => {
    const set = initialSet()
    expect(set.layout).toBe('single')
    expect(paneCountOf(set)).toBe(1)
  })

  it('single-pane shows only the active session, whatever its position', () => {
    let set = setOf(3, 'single')          // tabs [1,2,3]
    set = focusSession(set, 3)
    expect(visibleSessions(set).map(s => s.id)).toEqual([3])
    set = focusSession(set, 1)
    expect(visibleSessions(set).map(s => s.id)).toEqual([1])
    expect(set.sessions.map(s => s.id)).toEqual([1, 2, 3])  // no reorder in single
  })

  it('duo shows the first two, quad the first four', () => {
    expect(visibleSessions(setOf(3, 'duo')).map(s => s.id)).toEqual([1, 2])
    expect(visibleSessions(setOf(5, 'quad')).map(s => s.id)).toEqual([1, 2, 3, 4])
  })
})

describe('layout: focusSession tiling', () => {
  it('loads a hidden tab into the focused pane without reshuffling the strip', () => {
    let set = setOf(5, 'quad')            // strip [1..5], panes [1,2,3,4], active 1
    set = focusSession(set, 5)            // 5 is hidden → takes the focused pane (slot of 1)
    expect(visibleSessions(set).map(s => s.id)).toEqual([5, 2, 3, 4])
    expect(set.activeId).toBe(5)
    expect(set.sessions.map(s => s.id)).toEqual([1, 2, 3, 4, 5])  // strip order untouched
  })

  it('focusing the already-active tab returns the same reference (no re-render)', () => {
    const set = setOf(3, 'quad')
    expect(focusSession(set, set.activeId)).toBe(set)
  })

  it('focusing an already-visible tab only moves the active marker', () => {
    let set = setOf(4, 'quad')
    const panesBefore = set.paneIds.slice()
    set = focusSession(set, 2)
    expect(set.paneIds).toEqual(panesBefore)
    expect(set.sessions.map(s => s.id)).toEqual([1, 2, 3, 4])
    expect(set.activeId).toBe(2)
  })
})

describe('layout: setLayout', () => {
  it('changes the arrangement and keeps the focused tab on screen', () => {
    let set = setOf(5, 'single')
    set = focusSession(set, 5)            // active 5, single
    set = setLayout(set, 'duo')           // only 2 panes now → 5 must stay visible
    expect(set.layout).toBe('duo')
    expect(visibleSessions(set).map(s => s.id)).toContain(5)
    expect(set.activeId).toBe(5)
  })
})

describe('layout: addSession keeps the new tab visible', () => {
  it('pulls a new tab into view when the panes are already full', () => {
    let set = setOf(4, 'quad')            // [1,2,3,4]
    set = addSession(set)                  // new id 5
    expect(set.activeId).toBe(5)
    expect(visibleSessions(set).map(s => s.id)).toContain(5)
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
