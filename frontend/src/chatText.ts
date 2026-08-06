// Pure text helpers for the chat renderer (ChatConsole). Kept dependency-free
// (no React/DOM/api imports) so they're unit-testable in isolation.

// The model occasionally emits command blocks with a malformed marker — a 1- or
// 2-colon `::cmd` line (instead of the canonical 3-colon `:::cmd`) and no closing
// `:::` fence, using the marker as a header before each command. That matches
// nothing in the renderer, so the command shows as plain text with no Run button.
// Repair those into canonical `:::cmd\n<command>\n<description>\n:::` blocks before
// parsing. Only 1–2 colon markers are touched; well-formed 3-colon fenced blocks
// are matched by the negative count and left exactly as-is.
const LOOSE_CMD_MARKER = /^[ \t]*:{1,2}cmd[ \t]*$/;        // ":cmd" / "::cmd" only
const ANY_CMD_MARKER = /^[ \t]*:{1,3}cmd[ \t]*$/;          // block boundary
export function repairLooseCmdBlocks(content: string): string {
  if (!content.split('\n').some(l => LOOSE_CMD_MARKER.test(l))) return content;
  const lines = content.split('\n');
  const out: string[] = [];
  let i = 0;
  while (i < lines.length) {
    if (LOOSE_CMD_MARKER.test(lines[i])) {
      i++; // consume the marker line
      const body: string[] = [];
      // Body runs until the next cmd marker (loose or canonical) or end of input.
      while (i < lines.length && !ANY_CMD_MARKER.test(lines[i])) {
        body.push(lines[i]);
        i++;
      }
      while (body.length && !body[body.length - 1].trim()) body.pop();
      if (body.length) {
        out.push(':::cmd', ...body, ':::');
      }
    } else {
      out.push(lines[i]);
      i++;
    }
  }
  return out.join('\n');
}

// Unescape a backslash before inline-formatting punctuation (`\*`→`*`, `\_`→`_`,
// etc.). The model sometimes escapes these, which otherwise leak as a literal
// backslash in chat. Applied only to non-code prose (inline `code` is verbatim).
export function unescapeInline(s: string): string {
  return s.replace(/\\([*_`~])/g, '$1');
}

// ---------------------------------------------------------------------------
// Command classification — pure heuristics shared by the :::cmd renderer. The
// installed-tool registry is passed in (never read from a ref) so each stays a
// pure function of its inputs and can be unit-tested in isolation.
// ---------------------------------------------------------------------------

// Extract the binary name from a command line: strips `sudo`, leading env=val,
// and `./`/path prefixes. Returns '' if nothing usable.
export function firstBinary(cmd: string): string {
  const tokens = cmd.trim().split(/\s+/).filter(Boolean);
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t === 'sudo') { i++; continue; }
    if (/^[A-Z_][A-Z0-9_]*=/.test(t)) { i++; continue; }
    let bin = t;
    if (bin.startsWith('./')) bin = bin.slice(2);
    if (bin.includes('/')) bin = bin.split('/').pop() || bin;
    return bin;
  }
  return '';
}

// Windows-native / PowerShell tools — a Run button here would only fail on the
// Linux execution host, so the renderer marks them Windows-only. Mirrors the
// backend list in src/safeguards/executor.py.
const WIN_ONLY_BINS = new Set([
  'powershell', 'pwsh', 'mimikatz', 'certutil', 'wmic', 'reg', 'regedit', 'schtasks',
  'net', 'netsh', 'dsquery', 'dsget', 'dsadd', 'dsmod', 'lsadump', 'sharphound',
  'rundll32', 'msbuild', 'installutil', 'regsvr32', 'regasm', 'bitsadmin',
  'cscript', 'wscript', 'vssadmin', 'wevtutil', 'msiexec', 'tasklist', 'taskkill',
  'systeminfo', 'whoami', 'hostname', 'ipconfig', 'arp', 'route', 'tracert',
]);

// True if the command looks like PowerShell or a Windows-native tool. Pure Linux
// tools (nmap, curl, …) return false even when not installed on this host.
export function isWindowsShaped(cmd: string): boolean {
  const bin = firstBinary(cmd);
  if (!bin) return false;
  if (/^[A-Z][a-z]+-[A-Z][A-Za-z]+/.test(bin)) return true;   // PowerShell Verb-Noun
  const lc = bin.toLowerCase();
  if (lc.endsWith('.exe') || lc.endsWith('.ps1') || lc.endsWith('.bat') || lc.endsWith('.cmd')) return true;
  return WIN_ONLY_BINS.has(lc);
}

// Fallback allowlist of common CLI tools, used when the live tool registry hasn't
// loaded (or doesn't list a coreutil). Kept broad on purpose — a false negative
// just means a code fence renders without a Run button.
const KNOWN_TOOLS = new Set([
  'nmap', 'masscan', 'rustscan', 'nikto', 'gobuster', 'ffuf', 'dirb', 'dirbuster', 'wfuzz',
  'hydra', 'medusa', 'crackmapexec', 'nxc', 'impacket-secretsdump', 'impacket-getuserspns',
  'enum4linux', 'enum4linux-ng', 'smbclient', 'smbmap', 'rpcclient', 'ldapsearch',
  'curl', 'wget', 'httpx', 'dig', 'host', 'whois', 'nslookup', 'ping', 'traceroute',
  'ssh', 'scp', 'nc', 'ncat', 'socat', 'netcat', 'tcpdump', 'tshark',
  'az', 'aws', 'gcloud', 'kubectl', 'docker', 'terraform', 'ansible',
  'roadrecon', 'azurehound', 'sharphound', 'bloodhound', 'cloud-enum', 'microburst',
  'msfconsole', 'msfvenom', 'searchsploit', 'exploitdb',
  'python', 'python3', 'bash', 'sh', 'zsh', 'powershell', 'pwsh',
  'git', 'npm', 'pip', 'uv', 'cargo', 'go', 'make',
  'ls', 'cat', 'grep', 'find', 'awk', 'sed', 'head', 'tail', 'sort', 'uniq', 'wc', 'cut',
  'ps', 'top', 'kill', 'df', 'du', 'mount', 'lsof', 'netstat', 'ss', 'ip', 'ifconfig',
  'echo', 'cd', 'mkdir', 'rm', 'cp', 'mv', 'chmod', 'chown', 'tar', 'gzip', 'unzip',
]);

// Heuristic: does a single-line code-fence body look like a runnable shell command?
// `toolBins` is the live installed-tool registry (any first token in it is runnable).
export function looksLikeShellCommand(text: string, toolBins: Set<string> = new Set()): boolean {
  const t = text.trim();
  if (!t || t.includes('\n')) return false;
  if (t.length > 500) return false;
  const first = t.split(/\s+/)[0]?.toLowerCase() ?? '';
  if (!first) return false;
  if (first.startsWith('./') || first === 'sudo') return true;
  if (toolBins.has(first)) return true;
  return KNOWN_TOOLS.has(first);
}

const DORK_OP_RE = /(^|\s)(site|inurl|intitle|intext|allintext|allinurl|filetype|ext|inanchor|cache|related|around|before|after):/i;

// Google dorks are search queries, not shell commands. Returns the Google search
// URL to open, or null when the text is a real command that merely uses a `:`
// operator. `toolBins` disambiguates (a known first token = a runnable command).
export function googleDorkUrl(cmd: string, toolBins: Set<string> = new Set()): string | null {
  const t = cmd.trim();
  if (/^https?:\/\/(www\.)?google\.[a-z.]+\/search\b/i.test(t)) return t;
  const first = t.split(/\s+/)[0]?.toLowerCase() ?? '';
  const isRunnable = first.startsWith('./') || first === 'sudo' || toolBins.has(first);
  if (DORK_OP_RE.test(t) && !isRunnable) {
    return `https://www.google.com/search?q=${encodeURIComponent(t)}`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Inline + block structure — pure parsers the rich-text renderer builds JSX from.
// Structure only: scope-target injection and unescaping happen at render time on
// the leaf text, so these stay pure and testable.
// ---------------------------------------------------------------------------

export interface InlineLeaf { code: boolean; text: string; }
export interface InlineNode { bold: boolean; segs: InlineLeaf[]; }

// Split a prose run into **bold** nodes (which may themselves wrap `code`) and
// plain nodes. Bold is parsed BEFORE code so a `**…`code`…**` span becomes one
// bold node containing a nested code leaf — no orphaned literal `**`.
export function parseInline(text: string): InlineNode[] {
  const codeSegs = (t: string): InlineLeaf[] =>
    t.split(/(`[^`]+`)/g)
      .filter(s => s !== '')
      .map(s => (s.length > 2 && s.startsWith('`') && s.endsWith('`'))
        ? { code: true, text: s.slice(1, -1) }
        : { code: false, text: s });
  return text.split(/(\*\*[\s\S]+?\*\*)/g)
    .filter(s => s !== '')
    .map(seg => (seg.length > 4 && seg.startsWith('**') && seg.endsWith('**'))
      ? { bold: true, segs: codeSegs(seg.slice(2, -2)) }
      : { bold: false, segs: codeSegs(seg) });
}

export interface TableBlock { kind: 'table'; header: string[]; rows: string[][]; }
export interface TextBlock { kind: 'text'; text: string; }
export type Block = TableBlock | TextBlock;

const TABLE_ROW_RE = /^\s*\|(.+)\|\s*$/;                 // a `| … |` pipe row
const TABLE_SEP_RE = /^\s*\|?[\s:|-]*-[\s:|-]*\|?\s*$/;   // the `|---|---|` delimiter row

// Split text into GFM pipe-table blocks and plain-text blocks. A table needs a
// pipe row immediately followed by a dashed delimiter row; anything else stays
// text (so a lone `| a | b |` line doesn't get mistaken for a table).
export function parseBlocks(text: string): Block[] {
  const lines = text.split('\n');
  const cellsOf = (line: string) =>
    line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(s => s.trim());
  const blocks: Block[] = [];
  let buf: string[] = [];
  const flush = () => { if (buf.length) { blocks.push({ kind: 'text', text: buf.join('\n') }); buf = []; } };
  for (let li = 0; li < lines.length; li++) {
    const isTable = TABLE_ROW_RE.test(lines[li]) && li + 1 < lines.length
      && TABLE_SEP_RE.test(lines[li + 1]) && lines[li + 1].includes('-');
    if (!isTable) { buf.push(lines[li]); continue; }
    flush();
    const header = cellsOf(lines[li]);
    const rows: string[][] = [];
    let k = li + 2;
    while (k < lines.length && TABLE_ROW_RE.test(lines[k])) { rows.push(cellsOf(lines[k])); k++; }
    blocks.push({ kind: 'table', header, rows });
    li = k - 1;
  }
  flush();
  return blocks;
}
