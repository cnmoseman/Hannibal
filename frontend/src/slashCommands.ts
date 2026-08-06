// Client-side chat slash-commands. Deterministic and LLM-agnostic: the input is
// parsed in the browser and dispatched to local actions — no model call, zero tokens.
export interface SlashCommand {
  name: string;
  description: string;
  takesArg?: boolean;   // e.g. /rename <name>
}

export const SLASH_COMMANDS: SlashCommand[] = [
  { name: 'command',  description: 'Switch to Command mode (runnable commands)' },
  { name: 'advise',   description: 'Switch to Advise mode (tactical advice + commands)' },
  { name: 'research', description: 'Switch to Research mode (web search + citations)' },
  { name: 'new',      description: 'Start a new chat thread' },
  { name: 'rename',   description: 'Rename the current thread', takesArg: true },
  { name: 'clear',    description: 'Clear this thread' },
  { name: 'copy',     description: 'Copy the last response' },
  { name: 'halt',     description: 'Stop the response in progress' },
];

// Typeahead menu: commands whose name starts with the typed token (before any
// space). Once the operator types a space, args have begun — stop suggesting.
export function filterSlash(input: string): SlashCommand[] {
  if (!input.startsWith('/')) return [];
  const q = input.slice(1);
  if (q.includes(' ')) return [];
  const ql = q.toLowerCase();
  return SLASH_COMMANDS.filter(c => c.name.startsWith(ql));
}

// Parse a submitted "/name rest" into command + argument. Matches an exact name
// or a unique prefix; null when it isn't a recognized command.
export function parseSlash(input: string): { cmd: SlashCommand; arg: string } | null {
  if (!input.startsWith('/')) return null;
  const m = input.slice(1).match(/^(\S+)\s*([\s\S]*)$/);
  if (!m) return null;
  const token = m[1].toLowerCase();
  const arg = m[2].trim();
  let cmd = SLASH_COMMANDS.find(c => c.name === token);
  if (!cmd) {
    const pref = SLASH_COMMANDS.filter(c => c.name.startsWith(token));
    if (pref.length === 1) cmd = pref[0];
  }
  return cmd ? { cmd, arg } : null;
}
