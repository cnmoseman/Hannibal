# Configuration

> [Documentation](README.md) / Configuration

**What it is.** Every knob that controls Hannibal lives in three places: `config.yaml` (non-secret settings), `.env` (secrets), and the `HANNIBAL_SECRET` passphrase (which encrypts stored credentials). This page walks through each one.

## config.yaml vs .env vs HANNIBAL_SECRET

Hannibal splits configuration by sensitivity, so you can share or version-control settings without ever exposing secrets.

- **`config.yaml`**: all non-secret settings: which LLM provider to use, execution limits, file paths, server bind address. It references secrets *by environment-variable name* (for example `api_key_env: OPENAI_API_KEY`) but never contains the secret value itself. It is **gitignored**.
- **`.env`**: the actual secret values: API keys and `HANNIBAL_SECRET`. Loaded into the environment at startup before any module reads it. Also **gitignored**.
- **`HANNIBAL_SECRET`**: a master passphrase (stored in `.env`) used to encrypt OSINT API credentials saved through the UI. See [`HANNIBAL_SECRET`](#hannibal_secret) below.

`setup.sh` seeds both files from `config.yaml.example` and `.env.example`. Start from those examples; the comments in `config.yaml.example` document every provider variant inline.

> [!NOTE]
> If `config.yaml` is missing when the app starts, Hannibal raises a clear error telling you to copy `config.yaml.example` to `config.yaml`. It does not silently run on defaults when the example file is present.

## The LLM block

Selects the model that powers chat, command generation, and report writing.

> [!TIP]
> You don't have to hand-edit this block. The **Settings tab** has a full LLM configuration form (provider, model, API key, base URL, TLS-verification toggle, and a **Test connection** button), and saving it writes these same fields back to `config.yaml`. The GUI is the easy, everyday way to switch models; editing the file directly is for headless or first-run setup. See [Settings](13-settings.md).

```yaml
llm:
  provider: openai                # openai | anthropic | openai_compatible | bedrock | claude_code
  model: gpt-4o                   # model name as the provider accepts it
  api_key_env: OPENAI_API_KEY     # env var (in .env) that holds the key
  base_url:                       # for openai_compatible: your endpoint (Ollama, vLLM, ...)
  verify_ssl: true                # openai_compatible only; false = skip TLS check (self-signed local)
  temperature: 0.1
  max_tokens: 4096
```

Two fields are provider-specific:

- **`base_url`** applies to `openai_compatible` endpoints (Ollama, vLLM, OpenRouter, Gemini's OpenAI-compatible path). Leave it unset for native OpenAI/Anthropic.
- **`verify_ssl`** is an opt-in escape hatch for `openai_compatible` only. Setting it `false` is the equivalent of `curl -k`. Use it *only* for a trusted local endpoint (for example a self-signed Ollama proxy), never for an internet-facing keyed API.

AWS Bedrock uses two extra fields (`aws_region`, `aws_profile`) and no `api_key_env`: it authenticates through the standard AWS credential chain. The `claude_code` provider ignores `base_url` and `api_key_env` entirely and instead uses your local Claude Code CLI login.

The full provider matrix, example blocks for each backend, and the offline-ops guidance live in [LLM providers](18-llm-providers.md).

> [!WARNING]
> Free cloud LLM tiers may log or train on your prompts. Do not point Hannibal at a free public endpoint for sensitive engagement data; use a local Ollama model for that. See [LLM providers](18-llm-providers.md).

## Execution

Controls how commands run once they pass the scope gate.

```yaml
execution:
  require_approval: false          # false = run immediately on Run; true = queue as [PENDING APPROVAL]
  timeout_seconds: 300             # max seconds a command may run before it's killed
  workspace_dir: ./workspaces      # generated scripts land here (per-engagement subdirs auto-created)
```

- **`require_approval`** defaults to `false`, so a command runs the moment you click Run. Set it `true` to make every command queue for manual approval first. Either way, the scope gate always enforces server-side; approval mode is an *extra* checkpoint, not a replacement for it. See [Commands](07-commands.md).
- **`timeout_seconds`** caps runtime so a hung tool can't block forever.
- **`workspace_dir`** is where generated scripts are written; Hannibal creates a per-engagement subdirectory automatically.

## Recon

Defaults for a [Surus](09-surus.md) recon run. The section is optional; leave it out and the defaults below apply. The Settings tab writes the same keys.

```yaml
recon:
  autonomy: approve-per-phase     # approve-each | approve-per-phase | auto-within-scope
  select_top_n: 10                # hosts auto-promoted at Select under auto-within-scope (1-500)
  time_cap_secs: 3600             # time a run may spend working; paused time is not counted (60-86400)
  max_hosts: 500                  # hosts a run may carry into the active funnel (1-10000)
  max_requests: 5000              # footprint: paced requests plus one per host per batched pass (1-1000000)
  max_api_calls: 500              # external calls the passive phase may make (1-100000)
  max_consecutive_failures: 5     # failures in a row before the run stops (1-100)
```

- **`autonomy`** sets how often an active run pauses for you. Passive OSINT never pauses, because it never contacts the target.
- **`select_top_n`** only matters under `auto-within-scope`: it is the number of top-scoring hosts promoted at the Select stage without asking.
- **`time_cap_secs`**, **`max_hosts`**, **`max_requests`**, **`max_api_calls`**, and **`max_consecutive_failures`** are the run caps. A run that reaches one stops itself. Out-of-range values are clamped, and there is no "0 means unlimited". See [Surus](09-surus.md#run-caps).

The stealth profile is not set here. It is chosen per funnel, from the **Stealth** dropdown on the Active tab.

## Database, audit, tools, and attack data

```yaml
database:
  path: ./hannibal.db              # the SQLite database (engagements, findings, chat, audit rows)

audit:
  log_file: ./audit.log            # append-only text log, in addition to the SQLite audit table

tools:
  definitions_dir: ./tools         # watched for tool-definition YAMLs — hot-loaded, no restart

attack:
  data_file: ./data/attack_enterprise.json   # bundled MITRE ATT&CK taxonomy
```

- **`database.path`** is the single SQLite file holding engagements, findings, chat history, and the audit trail. See [Audit log](14-audit-log.md).
- **`audit.log_file`** is a durable append-only text mirror of the audit trail.
- **`tools.definitions_dir`** is watched for tool YAMLs. Drop a new one in and it loads within seconds, no restart. See [Adding a tool](19-adding-a-tool.md).
- **`attack.data_file`** points at the bundled MITRE ATT&CK Enterprise taxonomy that agents cite technique IDs from.

## Server

```yaml
server:
  host: 127.0.0.1                  # localhost only by default
  port: 8000
  static_dir: ./frontend/dist      # built React assets served by FastAPI
```

Hannibal binds to `127.0.0.1` by default so the app is reachable only from the local machine.

> [!IMPORTANT]
> Set `host: 0.0.0.0` only for a deliberate multi-machine setup, for example running the server on a separate Kali box you reach over the network. Exposing the app binds it to all interfaces; make sure that's what you intend.

`static_dir` is where FastAPI serves the built frontend from. If you change frontend source, rebuild it (`npm run build`); the app serves `dist/`, not the source tree.

## HANNIBAL_SECRET

`HANNIBAL_SECRET` lives in `.env` and is the passphrase Hannibal uses to encrypt OSINT API credentials you save through the UI (they are Fernet-encrypted at rest, never written in plaintext; see [Authorization & safety](15-authorization-and-safety.md)). `setup.sh` sets it during installation.

> [!WARNING]
> A lost `HANNIBAL_SECRET` is **not recoverable**. Back up your `.env`. Without the original secret, every stored API key must be re-entered. If you let `setup.sh` auto-generate one, store the `.env` (or the passphrase) somewhere safe, such as a password manager.

## Performance & tuning (environment variables)

A handful of optional environment variables tune Hannibal for the host it runs on. None are
required — the defaults are sensible — but they matter on **constrained boxes** (a small VM, a
laptop). Set them in `.env` (or your shell) before starting the server.

| Variable | Default | What it controls |
|---|---|---|
| `HANNIBAL_EMBED_BATCH` | `16` | Rows per intel-RAG embedding pass. **The dominant memory knob.** The embedder's transient buffers scale with this; the fastembed default of 256 pushes RSS to ~1.2 GB per pass. Lower it further (e.g. `8`) on very tight hosts, raise it for a little more throughput. |
| `HANNIBAL_EMBED_CONCURRENCY` | `2` | Max concurrent embeds. Each in-flight embed holds a batch's worth of memory, so this multiplies the peak. Set `1` to fully serialize on a tiny host. |
| `HANNIBAL_EMBED_THREADS` | auto (≤4) | onnxruntime CPU threads for the embedder. Lower (`1`–`2`) to stop a bulk embed pegging every core. |
| `HANNIBAL_DISABLE_INTEL_RAG` | unset | Set `1` to turn the local embedder **off** entirely. OSINT, reports, and chat keep working; only engagement intel *search* goes dark (chat falls back to the digest). Use on hosts where fastembed/onnxruntime OOMs or crashes. A startup self-test also flips this automatically if the embedder can't run. |
| `HANNIBAL_AMASS_TIMEOUT` | `180` | Seconds before a passive `amass` enum is killed (it can hang upstream). On timeout, partial results already written to amass's DB are still used. |
| `HANNIBAL_CHROMIUM` | auto-probe | Path to a Chromium/Chrome binary, used for server-side report→PDF export. Set it if the auto-probe can't find one. |
| `HANNIBAL_SECRET` | — | Credential-encryption passphrase — see [`HANNIBAL_SECRET`](#hannibal_secret) above. |

> **Low on RAM?** Start with `HANNIBAL_EMBED_BATCH=8` and `HANNIBAL_EMBED_CONCURRENCY=1`; if the
> embedder still misbehaves, set `HANNIBAL_DISABLE_INTEL_RAG=1` to skip it altogether.

## Reloading config

- **Tool definitions hot-reload.** Files in `definitions_dir` are watched; adding, editing, or removing a YAML takes effect within seconds with no restart.
- **`config.yaml` itself is read at startup.** Changing the LLM provider, ports, or paths means restarting the server (`uv run hannibal`).
- **LLM and API settings can also be changed in the UI.** The [Settings](13-settings.md) tab lets you adjust the LLM provider and manage API keys without hand-editing files; saved keys are encrypted with `HANNIBAL_SECRET`.

## Tips & gotchas

- Keep secrets out of `config.yaml`. It references keys by env-var name only; the values belong in `.env`.
- Both `config.yaml` and `.env` are gitignored; never commit them.
- The server logs are quieted for `httpx` at WARNING specifically so API keys passed as URL query parameters don't leak into logs. Keep that in mind if you raise the log level while debugging.

---
**Related:** [18. LLM providers](18-llm-providers.md), [15. Authorization & safety](15-authorization-and-safety.md), [13. Settings](13-settings.md)
