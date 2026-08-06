# Adding a tool

> [Documentation](README.md) / Adding a tool

**What it is.** Hannibal's tool registry is defined entirely by YAML files in the `tools/` directory. To teach Hannibal about a new command-line tool, so the assistant can suggest it and you can run it through the gates, you drop in a YAML file, with no code changes and no restart. This page covers the schema, hot-loading, and how to verify your tool loaded.

## The YAML schema

Each file in `tools/` describes one tool. A minimal definition needs a name, a purpose, the binary on `PATH`, and at least one invocation:

```yaml
name: mynewtool
purpose: Brief description of what the tool does.
binary: mynewtool
platform: linux           # linux | kali | windows | cross-platform
runnable: true            # false = reference-only (discussable, never executed)
invocations:
  - description: Basic scan
    template: "mynewtool {target} -o {output_file}"
    example: "mynewtool 192.168.1.10 -o out.txt"
attack_technique_ids: [T1046]
notes: Operator notes shown alongside the tool.
```

### Fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Unique tool name. **No spaces** allowed. |
| `purpose` | yes | One-line description of what the tool is for. |
| `binary` | yes | The executable name on `PATH` (e.g. `nmap`). |
| `invocations` | recommended | A list of ready-to-use command templates (see below). |
| `platform` | no | `linux` (default), `kali`, `windows`, or `cross-platform`. |
| `runnable` | no | Default `true`. `false` = reference-only (see below). |
| `gui` | no | Default `false`. `true` = graphical desktop app (see below). |
| `attack_technique_ids` | no | MITRE ATT&CK technique IDs this tool maps to (e.g. `T1046`). A single string is accepted and coerced to a list. |
| `output_parsing` | no | Notes on how to read the tool's output. |
| `notes` | no | Free-form operator notes. |
| `stage` | no | L3 autopilot playbook stage: `recon`, `fingerprint`, `vuln_scan`, `content_discovery`, `cms_enum`, or `exploit`. Omit if not part of the autonomous web-app playbook. |
| `tier` | no | L3 autopilot safety tier. `1` = passive (runs unattended); `2` = active/exploitation (pauses for operator confirm). Default `2`. |

### Invocations

An invocation is a template Hannibal can fill in and run. Each has a `description`, a `template` with `{placeholder}` slots, and an optional `example` showing it filled in:

```yaml
invocations:
  - description: Quick SYN scan of top 1000 ports
    template: "nmap -sS -T4 {target}"
    example: "nmap -sS -T4 192.168.1.0/24"
  - description: Service and version detection
    template: "nmap -sV -sC -p {ports} {target}"
    example: "nmap -sV -sC -p 22,80,443 192.168.1.10"
```

Common placeholders are `{target}`, `{ports}`, and `{output_file}`, but any `{name}` works: they are prompts for the operator (or the AI) to fill in before the command runs. Every filled-in command still passes through the scope gate and audit trail like any other; see [Commands](07-commands.md) and [Authorization & safety](15-authorization-and-safety.md).

## Special flags

### Reference-only tools (`runnable: false`)

Set `runnable: false` for a tool the assistant should be able to *discuss* but never *execute* here: typically a Windows-only binary that can't run on the Kali host, like `mimikatz`. The UI shows no Run button for it and the executor refuses to run it (it returns `[BLOCKED]`). The assistant can still explain it and suggest command syntax.

```yaml
name: mimikatz
purpose: Windows credential extraction tool
binary: mimikatz
platform: windows
runnable: false
invocations:
  - description: Dump credentials
    template: 'mimikatz "privilege::debug" "sekurlsa::logonpasswords" exit'
```

### GUI tools (`gui: true`)

Set `gui: true` for a graphical desktop app such as Burp Suite. The executor launches it **detached** and returns immediately instead of streaming output, so opening a GUI never blocks the command pipeline. A GUI tool should have a single "open the app" invocation:

```yaml
name: burpsuite
purpose: Integrated web application security testing platform
binary: burpsuite
gui: true
invocations:
  - description: Open Burp Suite
    template: "burpsuite &"
```

### Sudo-required tools

If a tool needs root (for example an Nmap SYN scan), note it in `notes` and include `sudo` in the template where appropriate. When a command needs elevation, Hannibal prompts for the password through a UI modal at run time and passes it over stdin; it is never written to a file or logged. See [Authorization & safety](15-authorization-and-safety.md).

## Hot-loading: no restart needed

The registry watches `tools/` (the directory set by `tools.definitions_dir` in `config.yaml`) and reloads on file changes:

1. Drop your `.yaml` (or `.yml`) file into `tools/`.
2. Within a couple of seconds it loads automatically; creating, modifying, or deleting a file is picked up live.
3. The new tool appears in the [Tools](11-tools.md) panel and becomes available to the assistant.

> [!IMPORTANT]
> Invalid definitions are **logged and skipped**, never silently accepted. If your file has a schema error (a missing required field, a name with spaces, a `tier` other than 1 or 2), the tool simply won't appear; check the server log for the reason, or the registry's error list.

## Categorizing your tool (optional)

Tools are grouped by category in the Tools panel. Categories are assigned in `src/api/routes/tools.py` via the `_CATEGORY` map (keyed by tool `name`). Existing categories include Information Gathering, Vulnerability Analysis, Web Application Analysis, Database Assessment, Password Attacks, Wireless Attacks, Reverse Engineering, and AI / LLM Testing. A tool whose name isn't in the map falls into **"Other"**: still fully usable, just ungrouped. To slot yours into a category, add its name to `_CATEGORY`.

## Verifying it loaded

1. Open the **Tools** tab and find your tool under its category (or "Other").
2. Confirm its invocations render with the right templates and examples.
3. If it's missing, check the server log for a "Bad tool definition" message naming your file, and fix the schema error.
4. Confirm the `binary` is actually installed on `PATH`: a definition can load fine while the underlying tool is absent (in which case running it will fail, not the load).

> _Screenshot pending: a newly added tool appearing in the Tools panel._

## Tips & gotchas

- **Name must be unique and space-free.** The registry keys tools by `name`; a duplicate name overwrites the earlier one, and a name with spaces fails validation.
- Editing a file re-loads it in place: you can iterate on templates without restarting the server.
- `runnable`, `gui`, `stage`, and `tier` all have safe defaults: leave them off and you get a runnable, non-GUI, tier-2 (confirm-before-run) tool that isn't part of the autonomous playbook.
- The full registry ships ~115 tool definitions. Yours joins them as a peer: same schema, same gates.
- For the deeper checklist when a tool needs matching skill metadata or a reindex, mirror how an existing tool of the same category is wired.

---
**Related:** [11. Tools](11-tools.md), [07. Commands](07-commands.md), [15. Authorization & safety](15-authorization-and-safety.md)
