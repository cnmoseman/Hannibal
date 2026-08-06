# Hannibal Chat

> [Documentation](README.md) / Hannibal Chat

**What it is.** The flagship tab: an AI assistant you brief in natural language. Ask what you want to accomplish and Hannibal answers with grounded, runnable commands, tactical advice, or cited web research, always within the active engagement's scope. Commands come back as **runnable blocks** you can execute inline, and every run is scope-gated and audited like a Commands-tab run.

## Briefing Hannibal

Type your orders in the input box and press **Enter** to send (**Shift+Enter** for a newline). Hannibal streams its reply token by token. While a response is in flight, the Send button becomes **Halt**: press it to stop the response, drop the partial text, and restore your prompt to the input box so you can edit and resend.

The assistant renders raw text, not full Markdown, so headings and stray fence markers the model may leak are stripped for a clean read. Inline `code` and `**bold**` are preserved.

Two controls sit on the messages themselves:

- **Copy** — every message (yours and Hannibal's) carries a small copy control next to its role label; it copies that message's text.
- **↻ Regenerate** — appears under the **last completed** assistant reply. It drops that reply and re-runs your last order through the normal send path, so you get a fresh answer without retyping. It is hidden while a response is streaming and while the socket is disconnected.

## The three modes

A **Mode** selector sits above the input. Each mode reshapes what Hannibal returns:

- **Command**: returns runnable commands only, grounded in your tool registry and scope. Best for "how do I scan X" or "enumerate Y".
- **Advise** (Operator Advisor): you describe your situation (foothold, open ports, goal) and get tactical advice plus commands. In Advise mode, after you run a suggested command Hannibal automatically continues, reads the fresh result from the audit log, and proposes the next step. It is a closed loop where **you still choose whether to run each command** (operator-in-the-loop).
- **Research**: searches the web and answers with cited sources. Best for background questions, CVE context, or technique lookups.

> [!NOTE]
> Advise mode's auto-continue only fires after a command **completes normally** in the chat. Cancelling or halting a run does not trigger the next-step suggestion.

## Target chips

When an engagement has one or more targets, a **Targets** row appears above the mode selector with a chip per IP, domain, and CIDR. Click chips to choose which targets this turn acts on; **All** / **Clear** toggles them at once. Your selection does two things:

1. It is sent with the turn so the agent acts on **only those targets**.
2. It fills the placeholders in returned command blocks (see below). Multiple selections fill space-joined.

By default Hannibal selects the first target in each scope category when you switch engagements.

## Runnable command blocks

When Hannibal proposes a command it renders a **COMMAND** block with the command in an editable box, an optional description, and a **Run** button. Clicking Run streams the output inline, right in the chat, exactly as the Commands tab would, through the scope gate and into the audit trail.

- **Edit before running**: the command box is editable; tweak flags or targets in place.
- **Halt / re-run**: a running block shows **Halt**; a finished one can be **re-run**.
- **Placeholders are auto-filled**: the model's `<ip>`, `<domain>`, `<cidr>`, `<target>`, `<url>`, `TARGET_IP`, `[DOMAIN]`, and similar tokens are replaced from your target selection. A bare `example.com` or a classic example IP (like `8.8.8.8`) that the model hardcodes is swapped for your in-scope target too.
- **Sudo**: if a command needs elevation, a password modal appears; the password is used in memory only and never logged (see [Commands](07-commands.md)).
- **Approval mode**: if the server runs with approval required, the block reports that commands are queued rather than run directly.

> [!IMPORTANT]
> Placeholder filling is boundary-safe: it will not turn an in-scope host like `portal.cannae.example.com` into a doubled `portal.cannae.cannae.example.com`, and it will not rewrite a real in-scope address that happens to match an example IP. This was hardened in a recent fix.

### Special block types

Not every block is a shell command. Hannibal recognizes several shapes and renders them differently:

- **GUI tools** (Burp Suite, Wireshark, …) show an **Open** button; running just launches the app on the Kali desktop.
- **Reference-only tools** (mimikatz and other Windows-native tools) render read-only with a **REFERENCE-ONLY** header and no Run button: the assistant can discuss them, but they cannot run on this Linux host.
- **Windows-only commands** whose binary is not installed here render read-only with a **WINDOWS-ONLY** header.
- **Google dorks** render with an **Open** button that opens the query in a new browser tab instead of running a shell command.
- **Multi-line scripts** the model stuffs into a command block are downgraded to a read-only code block so a Python comment is never run as a shell command.

## Grounding and context

Hannibal's answers are grounded, not generic:

- **Engagement intel (RAG)**: the assistant retrieves from the engagement's stored intelligence so answers reflect what you actually know about the target.
- **The engagement brief**: the AI memory generated at engagement creation is loaded into every turn.
- **Parser context**: if you linked parser output to chat, that identity/graph context is injected into every prompt (see [Parser](10-parser.md)).
- **MITRE technique citations**: where relevant, Hannibal cites ATT&CK techniques.
- **Skill citations**: a `::skill-id:` reference renders as a clickable pill that opens the underlying skill.

## Activity report

After a turn that ran commands, an **ACTIVITY** disclosure appears under the reply, summarizing the audit events that turn produced (proposed / approved / executed / blocked), each with its command, output, and exit code. It ties the conversation to the immutable [audit log](14-audit-log.md).

## History and connection

Chat is **persisted per engagement**: switching engagements swaps in that engagement's history, and a browser reload restores it. A small connection indicator reflects the live WebSocket to the server; it auto-reconnects if dropped. To clear a conversation, use **Purge Data** on the engagement (see [Engagements](05-engagements.md)).

> _Screenshot pending: a full chat exchange showing a `:::cmd` block with its Run button, the Targets chip row, and the Mode selector._

## Tips & gotchas

- **Use Advise mode for iterative work.** Describe your foothold and let the closed loop walk you step by step; you approve each command.
- **Select your targets first.** The chip row both narrows the turn and fills command placeholders; leaving everything selected can produce noisier, broader commands.
- **Halt is your friend.** If a response drifts, Halt restores your prompt so you can refine it instead of retyping.
- Commands run from chat are **real**: they go through the same scope gate, sudo flow, and audit trail as the Commands tab. There is no "practice" mode.
- If a proposed command shows as WINDOWS-ONLY or REFERENCE-ONLY, that is by design: it cannot run here, but you can still copy it for a Windows host.

---
**Related:** [07. Commands](07-commands.md), [08. OSINT](08-osint.md), [18. LLM providers](18-llm-providers.md)
