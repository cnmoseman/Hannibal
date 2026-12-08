# Settings

> [Documentation](README.md) / Settings

**What it is.** The Settings tab holds site-wide preferences: the interface's look (light/dark/beige mode and accent colour), a few display options, the LLM provider Hannibal uses for chat, and a command-execution scope switch. Appearance settings are saved in your browser; the LLM and command-execution configuration are written back to the server.

## Appearance mode

Pick **Light**, **Beige** (a parchment tone), or **Dark** for the whole interface. This is the neutral base palette and is independent of the accent colour.

## Theme colour

The accent colour drives every UI highlight, button, and selected state. Hannibal ships **12 accent hues** (Oxblood, Scarlet, Ember, Bronze, Saffron, Laurel, Verdigris, Aegean, Lapis, Amethyst, Tyrian, and Steel), each available in a **Dark**, **Normal**, and **Light** shade, for 36 variants in all. The default is **Bronze (Normal)**, the signature brand accent.

Pick a swatch from the grid (one row per hue, three shades across) and it applies instantly: Hannibal rebinds the theme's CSS variables live, with no reload. The active swatch is marked with a check.

> [!NOTE]
> The accent is purely cosmetic and lives in your browser. It doesn't affect scans, scope, or reports, though the generated [reports](12-report.md) do pick up the current theme colours when you open them.

## Display options

The theme section also carries a few smaller controls:

- **Intro**: choose which landing-to-tool intro animation plays, and **Replay intro** to see it again.
- **Header frieze**: lock a specific Roman ornament in the header, or let it auto-rotate each visit.
- **Time format**: 12-hour (am/pm) or 24-hour clock, plus a **timezone**. This applies live across the app, the [audit log](14-audit-log.md), and generated reports.

## LLM provider

This section sets the model Hannibal uses for chat. Non-secret fields are written to `config.yaml`; an API key entered here is loaded into the running process.

1. **Provider**: choose from Claude Code (Pro/Max subscription), Anthropic, OpenAI, OpenAI-compatible (Ollama / vLLM / etc.), AWS Bedrock, Grok (xAI), Google Gemini, or OpenRouter. Switching provider pre-fills the sensible default model and key-env for that backend.
2. **Model**: the model id. For several providers a hint lists valid ids (for Anthropic, e.g. `claude-opus-4-7`, `claude-sonnet-4-6`, `claude-haiku-4-5`, `claude-fable-5`).
3. **Base URL** *(OpenAI-compatible only)*: e.g. `http://localhost:11434/v1` for Ollama, with a **Skip TLS certificate verification** checkbox for a self-signed local endpoint (equivalent to `curl -k`).
4. **API key**: enter the key, or the key's environment-variable name. The label shows whether a key is currently set. Some providers need no key here: **Claude Code** uses your local `claude` login, and **Bedrock** uses the standard AWS credential chain (region/profile fields appear instead).
5. **Temperature** and **Max tokens** tune generation.
6. Click **Save**, then **Test connection**: Hannibal sends a one-word prompt to the saved model and reports whether it responded, with latency.

> [!WARNING]
> When the selected model isn't a local endpoint, Settings shows a **remote-model warning**: your prompts leave the machine. Don't submit sensitive or client engagement data to a cloud model; use a local model (Ollama) for anything confidential.

> [!IMPORTANT]
> A key entered here is loaded into the **running process only**. For it to survive a restart, also export it in your shell (or set it in `.env`). See [Configuration](03-configuration.md) and [LLM providers](18-llm-providers.md).

The **Claude Code** provider runs through your local Pro/Max subscription and consumes no API credits, but usage counts against your Claude Code rate limits, and it requires `ANTHROPIC_API_KEY` to be unset. Note the known offensive-prompt safeguard on newer Claude models, covered in [Troubleshooting](21-troubleshooting.md).

## Command execution

The **Command Execution** section governs **scope enforcement** for operator-typed commands. When it's on (the default), every command you run from the [Commands](07-commands.md) tab is validated against the engagement's authorized targets before it runs, and a command aimed outside scope is blocked.

Turn **Enforce scope on operator commands** off and the command tab will run against **any** target, including hosts outside the authorized scope. A persistent warning banner stays visible while enforcement is off, and **every command is still written to the [audit log](14-audit-log.md)** either way. The setting is server-side (`execution.enforce_scope` in `config.yaml`), so it persists across restarts and is shared by everyone using this instance.

> [!IMPORTANT]
> This switch only relaxes *operator-typed* commands. An autonomous recon run and any agent-issued command are **always** scope-gated and are not affected by it — turning enforcement off never widens what an agent may touch. You alone are responsible for staying within authorization.

## Recon autonomy

The **Recon Autonomy** section, in the same Execution & Security group, sets the defaults a [Surus](09-surus.md) recon run starts with.

- **Default autonomy level**: *Approve each* (pause before each host's probe at every active stage), *Approve per phase* (pause at each funnel stage, the default), or *Auto within scope* (run the funnel within the stealth budget).
- **SELECT auto-promotion cap**: how many hosts, ranked by score, an *Auto within scope* run promotes at the Select stage without asking. The default is 10. The field is only enabled under *Auto within scope*.

- **Run caps**: the time cap (in minutes), host cap, request cap, consecutive-failure cap, and passive API budget that stop a run on its own. Each is clamped to a safe range and none can be turned off. The same caps can be edited on the Surus tab, from its **Run settings** button. See [Surus](09-surus.md#run-caps).

All of these are stored in `config.yaml` under `recon` (see [Configuration](03-configuration.md#recon)). You can still override them for a single run on the Surus tab.

## Help

- **Guided tour**: replays the walkthrough of the workspace tabs on the demo engagements. It also opens on its own the first time you launch Hannibal.
- **Documentation**: opens this user guide in a new browser tab.

## Tips & gotchas

- **Appearance is browser-local; LLM settings are server-side.** Switching browsers or machines carries your model config but not your theme.
- **Test connection distinguishes failures**: a transport error means the backend or endpoint is unreachable; a model-side error comes back as "no response" with the provider's message.
- **OSINT provider keys live elsewhere**: API keys for Shodan, Censys, Dehashed, and the like are managed in [Tools to APIs](11-tools.md), stored server-side and encrypted at rest via `HANNIBAL_SECRET`, not in this panel.

---
**Related:** [03. Configuration](03-configuration.md), [18. LLM providers](18-llm-providers.md), [11. Tools](11-tools.md)
