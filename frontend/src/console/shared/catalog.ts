// The command catalog: the only commands the governed console will run.
// It drives the policy gate (risk + resource extraction), the client's
// pre-flight mirror, and completion providers 1–2. Unknown commands fail closed.

export type Risk = "read" | "write" | "delete";

export interface FlagSpec {
  name: string; // e.g. "-n", "--request", "/all"
  alias?: string; // short/long twin, e.g. "-X" <-> "--request"
  takesValue?: boolean;
  detail?: string;
  risk?: Risk; // presence of the flag escalates risk
  valueRisk?: Record<string, Risk>; // risk by (case-insensitive) value, e.g. -X DELETE
  resourceValue?: boolean; // the flag's value names a resource (checked against allow-list)
  secretValue?: boolean; // the flag's value is sensitive (redacted in audit)
}

/** Which positional arguments name resources. Numbers are 0-based positions after the (sub)command. */
export type ResourceArgs = "positional" | "none" | number[];

export interface SubcommandSpec {
  name: string;
  detail?: string;
  risk?: Risk;
  flags?: FlagSpec[];
  resourceArgs?: ResourceArgs;
}

export interface CommandSpec {
  name: string;
  detail: string;
  risk: Risk;
  flags?: FlagSpec[];
  subcommands?: SubcommandSpec[];
  resourceArgs?: ResourceArgs;
  /** Windows-style `/flag` switches (only for commands that use them). */
  slashFlags?: boolean;
}

export type Catalog = CommandSpec[];

const RISK_ORDER: Record<Risk, number> = { read: 0, write: 1, delete: 2 };
export function maxRisk(a: Risk, b: Risk): Risk {
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

/** Merge a host's tool registry into the catalog so real tools (nmap, ffuf, …) are recognized.
 * The rich built-in specs win; each unknown tool name gets a minimal spec (its positional args
 * are treated as resources so scope pre-flight still applies). Purely additive. */
export function withTools(base: Catalog, tools: Array<{ name?: string; purpose?: string }>): Catalog {
  const seen = new Set(base.map((c) => c.name));
  const extra: Catalog = [];
  for (const t of tools) {
    const name = (t.name ?? "").trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    extra.push({ name, detail: (t.purpose ?? "").trim() || name, risk: "read", resourceArgs: "positional" });
  }
  return extra.length ? base.concat(extra) : base;
}

const gitCommon: FlagSpec[] = [
  { name: "-v", alias: "--verbose", detail: "verbose output" },
  { name: "-q", alias: "--quiet", detail: "quiet" },
  { name: "--no-pager", detail: "do not page output" },
];

export const DEFAULT_CATALOG: Catalog = [
  {
    name: "ping",
    detail: "Send ICMP echo requests to a host",
    risk: "read",
    resourceArgs: "positional",
    flags: [
      { name: "-n", takesValue: true, detail: "count (Windows)" },
      { name: "-c", takesValue: true, detail: "count (POSIX)" },
      { name: "-w", takesValue: true, detail: "timeout" },
      { name: "-l", takesValue: true, detail: "payload size (Windows)" },
      { name: "-i", takesValue: true, detail: "TTL (Windows) / interval (POSIX)" },
      { name: "-t", detail: "ping until stopped (Windows)" },
      { name: "-4", detail: "force IPv4" },
      { name: "-6", detail: "force IPv6" },
    ],
  },
  {
    name: "nslookup",
    detail: "Query DNS for a host",
    risk: "read",
    resourceArgs: "positional",
    flags: [
      { name: "-type", takesValue: true, detail: "record type, as -type=MX" },
      { name: "-timeout", takesValue: true, detail: "seconds" },
      { name: "-debug", detail: "debug output" },
    ],
  },
  {
    name: "tracert",
    detail: "Trace the route to a host (Windows)",
    risk: "read",
    resourceArgs: "positional",
    flags: [
      { name: "-d", detail: "do not resolve addresses" },
      { name: "-h", takesValue: true, detail: "max hops" },
      { name: "-w", takesValue: true, detail: "timeout (ms)" },
      { name: "-4", detail: "force IPv4" },
      { name: "-6", detail: "force IPv6" },
    ],
  },
  {
    name: "traceroute",
    detail: "Trace the route to a host (POSIX)",
    risk: "read",
    resourceArgs: "positional",
    flags: [
      { name: "-n", detail: "numeric output" },
      { name: "-m", takesValue: true, detail: "max hops" },
      { name: "-w", takesValue: true, detail: "wait seconds" },
    ],
  },
  {
    name: "curl",
    detail: "Transfer data from or to a URL",
    risk: "read",
    resourceArgs: "positional",
    flags: [
      {
        name: "-X",
        alias: "--request",
        takesValue: true,
        detail: "HTTP method",
        valueRisk: { GET: "read", HEAD: "read", OPTIONS: "read", POST: "write", PUT: "write", PATCH: "write", DELETE: "delete" },
      },
      { name: "-d", alias: "--data", takesValue: true, risk: "write", detail: "send request body (POST)" },
      { name: "--data-raw", takesValue: true, risk: "write", detail: "send raw body" },
      { name: "--json", takesValue: true, risk: "write", detail: "send JSON body" },
      { name: "-F", alias: "--form", takesValue: true, risk: "write", detail: "multipart form field" },
      { name: "-T", alias: "--upload-file", takesValue: true, risk: "write", detail: "upload a file" },
      { name: "-o", alias: "--output", takesValue: true, risk: "write", detail: "write body to a local file" },
      { name: "-O", alias: "--remote-name", risk: "write", detail: "save with remote file name" },
      { name: "-H", alias: "--header", takesValue: true, detail: "extra request header" },
      { name: "-u", alias: "--user", takesValue: true, secretValue: true, detail: "user:password" },
      { name: "-x", alias: "--proxy", takesValue: true, resourceValue: true, detail: "use proxy host" },
      { name: "-A", alias: "--user-agent", takesValue: true, detail: "User-Agent" },
      { name: "-m", alias: "--max-time", takesValue: true, detail: "max seconds" },
      { name: "--connect-timeout", takesValue: true, detail: "connect timeout (s)" },
      { name: "-w", alias: "--write-out", takesValue: true, detail: "format after transfer" },
      { name: "-I", alias: "--head", detail: "fetch headers only" },
      { name: "-i", alias: "--include", detail: "include response headers" },
      { name: "-L", alias: "--location", detail: "follow redirects" },
      { name: "-s", alias: "--silent", detail: "silent" },
      { name: "-S", alias: "--show-error", detail: "show errors when silent" },
      { name: "-v", alias: "--verbose", detail: "verbose" },
      { name: "-k", alias: "--insecure", detail: "skip TLS verification" },
      { name: "--compressed", detail: "request compressed response" },
    ],
  },
  { name: "whoami", detail: "Print the current user", risk: "read", resourceArgs: "none", flags: [{ name: "/all", detail: "all info (Windows)" }], slashFlags: true },
  { name: "hostname", detail: "Print the host name", risk: "read", resourceArgs: "none" },
  {
    name: "ipconfig",
    detail: "Show network configuration (Windows)",
    risk: "read",
    resourceArgs: "none",
    slashFlags: true,
    flags: [
      { name: "/all", detail: "full configuration" },
      { name: "/displaydns", detail: "show DNS cache" },
      { name: "/flushdns", risk: "delete", detail: "purge DNS cache" },
      { name: "/release", risk: "write", detail: "release DHCP lease" },
      { name: "/renew", risk: "write", detail: "renew DHCP lease" },
      { name: "/registerdns", risk: "write", detail: "re-register DNS" },
    ],
  },
  {
    name: "git",
    detail: "Version control (in the project workspace)",
    risk: "read",
    resourceArgs: "none",
    flags: gitCommon,
    subcommands: [
      { name: "status", detail: "working tree status", flags: [{ name: "-s", alias: "--short", detail: "short format" }] },
      { name: "log", detail: "commit log", flags: [{ name: "--oneline" }, { name: "-n", takesValue: true, detail: "limit" }, { name: "--stat" }, { name: "--graph" }] },
      { name: "diff", detail: "show changes", flags: [{ name: "--stat" }, { name: "--cached" }] },
      { name: "show", detail: "show an object" },
      { name: "branch", detail: "list branches", flags: [{ name: "-a", alias: "--all" }, { name: "-D", risk: "delete", detail: "force-delete branch" }] },
      { name: "remote", detail: "list remotes", flags: [{ name: "-v", alias: "--verbose" }] },
      { name: "fetch", detail: "download refs from a remote", flags: [{ name: "--all" }, { name: "--prune", risk: "delete" }] },
      { name: "clone", detail: "clone a repository", risk: "write", resourceArgs: [0], flags: [{ name: "--depth", takesValue: true }] },
      { name: "init", detail: "create a repository", risk: "write" },
      { name: "add", detail: "stage changes", risk: "write", flags: [{ name: "-A", alias: "--all" }] },
      { name: "commit", detail: "record changes", risk: "write", flags: [{ name: "-m", alias: "--message", takesValue: true }, { name: "--amend" }] },
      { name: "push", detail: "update a remote", risk: "write", flags: [{ name: "-f", alias: "--force", risk: "delete" }, { name: "-u", alias: "--set-upstream" }] },
      { name: "pull", detail: "fetch and integrate", risk: "write" },
      { name: "checkout", detail: "switch branches / restore files", risk: "write", flags: [{ name: "-b", takesValue: true }] },
      { name: "reset", detail: "reset HEAD", risk: "write", flags: [{ name: "--hard", risk: "delete" }, { name: "--soft" }] },
      { name: "clean", detail: "remove untracked files", risk: "delete", flags: [{ name: "-f", alias: "--force" }, { name: "-d" }, { name: "-n", alias: "--dry-run" }] },
    ],
  },
  // Demo tools (Node scripts shipped in tools/) — exercise streaming, ANSI and governance.
  { name: "demo-color", detail: "Print ANSI colors and styles", risk: "read", resourceArgs: "none" },
  { name: "demo-progress", detail: "Animated progress bar (\\r redraws)", risk: "read", resourceArgs: "none", flags: [{ name: "--steps", takesValue: true, detail: "number of steps" }] },
  { name: "demo-scan", detail: "Stream a fake scan of a resource", risk: "read", resourceArgs: "positional", flags: [{ name: "--lines", takesValue: true, detail: "lines to emit" }, { name: "--delay", takesValue: true, detail: "ms between lines" }] },
  { name: "demo-deploy", detail: "Pretend to deploy to a resource (write)", risk: "write", resourceArgs: "positional" },
  { name: "demo-purge", detail: "Pretend to purge a resource (delete)", risk: "delete", resourceArgs: "positional" },
  { name: "demo-exit", detail: "Exit with the given status code", risk: "read", resourceArgs: "none" },
];

export function findCommand(catalog: Catalog, name: string): CommandSpec | undefined {
  const n = name.toLowerCase().replace(/\.exe$/, "");
  return catalog.find((c) => c.name === n);
}
