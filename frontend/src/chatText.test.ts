import { describe, it, expect } from 'vitest'
import {
  repairLooseCmdBlocks, unescapeInline, firstBinary, isWindowsShaped,
  looksLikeShellCommand, googleDorkUrl, parseInline, parseBlocks,
} from './chatText'

describe('repairLooseCmdBlocks', () => {
  it('leaves content with no loose marker untouched', () => {
    const s = 'Just some prose\nwith no command markers.'
    expect(repairLooseCmdBlocks(s)).toBe(s)
  })

  it('leaves a well-formed 3-colon :::cmd fence exactly as-is', () => {
    const s = ':::cmd\nnmap -sV 10.0.0.1\nService/version scan\n:::'
    expect(repairLooseCmdBlocks(s)).toBe(s)
  })

  it('repairs a 2-colon ::cmd marker into a canonical fenced block', () => {
    const input = '::cmd\nnmap -sV 10.0.0.1\nService scan'
    expect(repairLooseCmdBlocks(input)).toBe(
      ':::cmd\nnmap -sV 10.0.0.1\nService scan\n:::',
    )
  })

  it('repairs a 1-colon :cmd marker too', () => {
    expect(repairLooseCmdBlocks(':cmd\nwhoami')).toBe(':::cmd\nwhoami\n:::')
  })

  it('repairs multiple loose blocks and preserves surrounding prose', () => {
    const input = 'Try these:\n::cmd\nid\nprint uid\n::cmd\nhostname\nprint host\nDone.'
    expect(repairLooseCmdBlocks(input)).toBe(
      'Try these:\n:::cmd\nid\nprint uid\n:::\n:::cmd\nhostname\nprint host\nDone.\n:::',
    )
  })

  it('trims trailing blank lines inside a repaired block', () => {
    const input = '::cmd\nnmap 10.0.0.1\n\n\n'
    expect(repairLooseCmdBlocks(input)).toBe(':::cmd\nnmap 10.0.0.1\n:::')
  })

  it('drops a loose marker with an empty body (no fence emitted)', () => {
    expect(repairLooseCmdBlocks('::cmd\n\n')).toBe('')
  })

  it('does not treat a mid-word "::cmd" as a marker (anchored to a full line)', () => {
    const s = 'run the ::cmd helper inline'
    expect(repairLooseCmdBlocks(s)).toBe(s)
  })
})

describe('unescapeInline', () => {
  it('unescapes an escaped asterisk', () => {
    expect(unescapeInline('5 \\* 3 = 15')).toBe('5 * 3 = 15')
  })

  it('unescapes an escaped underscore', () => {
    expect(unescapeInline('file\\_name')).toBe('file_name')
  })

  it('unescapes backtick and tilde', () => {
    expect(unescapeInline('a \\` b \\~ c')).toBe('a ` b ~ c')
  })

  it('unescapes multiple occurrences', () => {
    expect(unescapeInline('\\*bold\\* and \\_em\\_')).toBe('*bold* and _em_')
  })

  it('leaves a backslash before a non-formatting char alone', () => {
    expect(unescapeInline('C:\\Users\\name and \\d+')).toBe('C:\\Users\\name and \\d+')
  })

  it('is a no-op when there is nothing to unescape', () => {
    expect(unescapeInline('plain text')).toBe('plain text')
  })
})

describe('firstBinary', () => {
  it('returns the first token of a plain command', () => {
    expect(firstBinary('nmap -sV 10.0.0.1')).toBe('nmap')
  })
  it('skips a leading sudo', () => {
    expect(firstBinary('sudo nmap -sS 10.0.0.1')).toBe('nmap')
  })
  it('skips leading env assignments', () => {
    expect(firstBinary('HTTP_PROXY=x FOO=y curl example.com')).toBe('curl')
  })
  it('strips a ./ prefix and a path', () => {
    expect(firstBinary('./run.sh')).toBe('run.sh')
    expect(firstBinary('/opt/tools/linpeas.sh -a')).toBe('linpeas.sh')
  })
  it('returns empty string for an empty command', () => {
    expect(firstBinary('   ')).toBe('')
  })
})

describe('isWindowsShaped', () => {
  it('flags PowerShell Verb-Noun cmdlets', () => {
    expect(isWindowsShaped('Get-ADUser -Filter *')).toBe(true)
  })
  it('flags .exe / .ps1 / .bat / .cmd binaries', () => {
    expect(isWindowsShaped('mimikatz.exe')).toBe(true)
    expect(isWindowsShaped('.\\payload.ps1')).toBe(true)
  })
  it('flags known Windows-only tools', () => {
    expect(isWindowsShaped('certutil -urlcache http://x/a')).toBe(true)
    expect(isWindowsShaped('powershell -enc AAAA')).toBe(true)
  })
  it('does not flag pure Linux tools even when uninstalled', () => {
    expect(isWindowsShaped('nmap -sV 10.0.0.1')).toBe(false)
    expect(isWindowsShaped('curl https://x')).toBe(false)
  })
  it('is false for an empty command', () => {
    expect(isWindowsShaped('')).toBe(false)
  })
})

describe('looksLikeShellCommand', () => {
  it('accepts a known CLI tool from the fallback list', () => {
    expect(looksLikeShellCommand('nmap -sV 10.0.0.1')).toBe(true)
  })
  it('accepts anything in the live tool registry', () => {
    expect(looksLikeShellCommand('rustscan -a 10.0.0.1', new Set(['rustscan']))).toBe(true)
  })
  it('accepts sudo- and ./-prefixed commands', () => {
    expect(looksLikeShellCommand('sudo whatever')).toBe(true)
    expect(looksLikeShellCommand('./exploit.py')).toBe(true)
  })
  it('rejects prose and unknown first tokens', () => {
    expect(looksLikeShellCommand('this is just a sentence')).toBe(false)
  })
  it('rejects multi-line and over-long bodies', () => {
    expect(looksLikeShellCommand('nmap 10.0.0.1\nnmap 10.0.0.2')).toBe(false)
    expect(looksLikeShellCommand('nmap ' + 'a'.repeat(600))).toBe(false)
  })
})

describe('googleDorkUrl', () => {
  it('passes a google search URL through unchanged', () => {
    const u = 'https://www.google.com/search?q=site:example.com'
    expect(googleDorkUrl(u)).toBe(u)
  })
  it('wraps a bare dork query into a search URL', () => {
    expect(googleDorkUrl('site:example.com filetype:pdf'))
      .toBe('https://www.google.com/search?q=' + encodeURIComponent('site:example.com filetype:pdf'))
  })
  it('returns null for a real command that merely uses a colon operator', () => {
    expect(googleDorkUrl('curl http://x/a', new Set(['curl']))).toBeNull()
  })
  it('does not treat a runnable tool with a dork operator as a dork', () => {
    // `nc` is a real tool; `after:` is a dork op, but the command is runnable.
    expect(googleDorkUrl('nc -v after:host 80', new Set(['nc']))).toBeNull()
  })
  it('returns null for ordinary prose', () => {
    expect(googleDorkUrl('just some text')).toBeNull()
  })
})

describe('parseInline', () => {
  const flat = (s: string) => parseInline(s).map(n =>
    n.bold ? `B[${n.segs.map(l => (l.code ? `c:${l.text}` : l.text)).join('|')}]`
           : n.segs.map(l => (l.code ? `c:${l.text}` : l.text)).join('|'))

  it('parses plain text as a single non-bold node', () => {
    expect(flat('hello world')).toEqual(['hello world'])
  })
  it('parses inline code', () => {
    expect(flat('run `nmap` now')).toEqual(['run |c:nmap| now'])
  })
  it('parses a bold span', () => {
    expect(flat('a **strong** b')).toEqual(['a ', 'B[strong]', ' b'])
  })
  it('lets a bold span wrap a code span (no orphaned **)', () => {
    expect(flat('**use `nmap` here**')).toEqual(['B[use |c:nmap| here]'])
  })
  it('round-trips leaf text so nothing is dropped', () => {
    const src = 'plain `code` and **bold `x`** end'
    const joined = parseInline(src)
      .map(n => (n.bold ? '**' : '') + n.segs.map(l => (l.code ? '`' + l.text + '`' : l.text)).join('') + (n.bold ? '**' : ''))
      .join('')
    expect(joined).toBe(src)
  })
})

describe('parseBlocks', () => {
  it('returns a single text block when there is no table', () => {
    const b = parseBlocks('just\ntwo lines')
    expect(b).toEqual([{ kind: 'text', text: 'just\ntwo lines' }])
  })
  it('parses a GFM pipe table into header + rows', () => {
    const src = '| Host | Port |\n|------|------|\n| a | 22 |\n| b | 80 |'
    expect(parseBlocks(src)).toEqual([
      { kind: 'table', header: ['Host', 'Port'], rows: [['a', '22'], ['b', '80']] },
    ])
  })
  it('keeps surrounding prose as separate text blocks', () => {
    const src = 'before\n| A | B |\n|---|---|\n| 1 | 2 |\nafter'
    const b = parseBlocks(src)
    expect(b[0]).toEqual({ kind: 'text', text: 'before' })
    expect(b[1].kind).toBe('table')
    expect(b[2]).toEqual({ kind: 'text', text: 'after' })
  })
  it('does not mistake a lone pipe row (no delimiter) for a table', () => {
    const src = '| not | a | table |'
    expect(parseBlocks(src)).toEqual([{ kind: 'text', text: src }])
  })
})
