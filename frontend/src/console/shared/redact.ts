// Redaction for inline secrets a user types in a command (Authorization headers,
// --password=, curl -u user:pass, URL credentials, query-string tokens). Elevation
// secrets never appear in the command string at all — they travel in request meta.
//
// Applied to the CLIENT-side surfaces that leave the running session: the exported
// transcript and saved snippets (see ConsoleApp). The live command sent to the executor
// is deliberately NOT redacted (it must run verbatim); the backend applies the SAME masking
// server-side before it writes the command to the audit log (src/safeguards/redact.py).

const MASK = "***";

const RULES: Array<[RegExp, (substring: string, ...groups: string[]) => string]> = [
  // scheme://user:pass@host
  [/([a-z][a-z0-9+.-]*:\/\/)([^\s/:@]+):([^\s/@]+)@/gi, (_m, scheme, user) => `${scheme}${user}:${MASK}@`],
  // --password=x, --token x, --api-key=x, --secret x
  [/(--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|access[-_]?key|client[-_]?secret)(?:=|\s+))("[^"]*"|'[^']*'|\S+)/gi, (_m, flag) => `${flag}${MASK}`],
  // curl -u user:pass / --user user:pass
  [/((?:^|\s)(?:-u|--user)(?:=|\s+))("?)([^\s:"]+):([^\s"]+)\2/g, (_m, flag, q, user) => `${flag}${q}${user}:${MASK}${q}`],
  // Authorization / token-ish headers
  [/((?:authorization|x-api-key|x-auth-token|cookie)\s*:\s*)(?:(bearer|basic|token)\s+)?([^"'\n]+)/gi, (_m, h, scheme) => `${h}${scheme ? scheme + " " : ""}${MASK}`],
  // query-string secrets
  [/([?&](?:token|access_token|api_key|apikey|key|password|secret|sig|signature)=)[^&\s"']+/gi, (_m, k) => `${k}${MASK}`],
];

export function redact(text: string): string {
  let out = text;
  for (const [re, fn] of RULES) out = out.replace(re, fn as (substring: string, ...args: unknown[]) => string);
  return out;
}
