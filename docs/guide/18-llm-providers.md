# LLM providers

> [Documentation](README.md) / LLM providers

**What it is.** Hannibal's AI features (chat, advice, autonomous planning, report writing) run on whatever large-language-model backend you configure. You pick one provider, most easily from the **Settings tab** (a GUI over the same `llm` configuration), and the app builds the right client for it at startup. This page covers every supported provider, how to configure it, and how to keep engagement data offline.

## Choosing a provider

> [!TIP]
> The quickest way to switch models is the **[Settings](13-settings.md) tab**: pick the provider, model, and key in the form, click **Save**, then **Test connection**. It writes the same `llm` block described below, so the GUI and `config.yaml` are two views of one configuration; use whichever you prefer. The YAML examples on this page show exactly what each provider needs (handy for headless setups and for understanding what the form saves).

You can also set the provider directly in the `llm` block of `config.yaml`. The `provider` field selects the backend; the other fields (`model`, `api_key_env`, `base_url`, `temperature`, `max_tokens`, `verify_ssl`) tune it. Secrets are never written in `config.yaml`: you name an environment variable and put the actual key in `.env`.

| Provider | `provider:` value | Auth | Use when |
|---|---|---|---|
| OpenAI | `openai` | `api_key_env` | You have an OpenAI API key. |
| Anthropic | `anthropic` | `api_key_env` | You have an Anthropic API key. |
| OpenAI-compatible | `openai_compatible` | `api_key_env` (optional) + `base_url` | Ollama, vLLM, OpenRouter, Gemini, or any endpoint that speaks the OpenAI API. |
| xAI Grok | `grok` | `api_key_env` | Grok models (multimodal). |
| Google Gemini | `gemini` or `openai_compatible` | `api_key_env` | Gemini via its OpenAI-compatible endpoint. |
| OpenRouter | `openrouter` or `openai_compatible` | `api_key_env` | Wide free/paid model choice through one endpoint. |
| AWS Bedrock | `bedrock` | AWS credential chain (no `api_key_env`) | Claude and other models billed to your AWS account. |
| Claude Code CLI | `claude_code` | local `claude login` (subscription) | You have a Claude Pro/Max subscription and no API credits. |

> [!NOTE]
> `grok`, `gemini`, and `openrouter` are convenience aliases: internally they use the OpenAI-compatible client and auto-fill the endpoint's base URL, so you can also configure them explicitly as `openai_compatible` with an explicit `base_url`.

## OpenAI

```yaml
llm:
  provider: openai
  model: gpt-4o
  api_key_env: OPENAI_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

Put the key in `.env`:

```
OPENAI_API_KEY=sk-...
```

## Anthropic

```yaml
llm:
  provider: anthropic
  model: claude-3-5-sonnet-20241022
  api_key_env: ANTHROPIC_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

## OpenAI-compatible (Ollama, vLLM, OpenRouter, Gemini)

Any endpoint that implements the OpenAI Chat Completions API works with `provider: openai_compatible`. Point `base_url` at the endpoint's `/v1` path and name the key env var (which can be empty for local servers that ignore it).

**Local Ollama** (fully offline, nothing leaves the host):

```yaml
llm:
  provider: openai_compatible
  model: qwen2.5-coder:7b
  base_url: http://localhost:11434/v1   # Ollama default
  api_key_env: OLLAMA_API_KEY           # can be unset
```

**OpenRouter** (widest free model choice):

```yaml
llm:
  provider: openai_compatible
  model: meta-llama/llama-3.3-70b-instruct:free
  base_url: https://openrouter.ai/api/v1
  api_key_env: OPENROUTER_API_KEY
```

**Google Gemini** (free AI Studio key, OpenAI-compatible endpoint):

```yaml
llm:
  provider: openai_compatible
  model: gemini-2.0-flash
  base_url: https://generativelanguage.googleapis.com/v1beta/openai/
  api_key_env: GEMINI_API_KEY
```

> [!WARNING]
> Free cloud tiers may log or train on your prompts. Do **not** send sensitive engagement data (scope, findings, credentials) to a free tier. For anything sensitive, run a local model with Ollama so no prompt leaves the host.

### Self-signed local endpoints

If you reach a local model server (for example a friend's Ollama box) over HTTPS with a self-signed certificate, set `verify_ssl: false` to skip the TLS certificate check, the equivalent of `curl -k`:

```yaml
llm:
  provider: openai_compatible
  model: llama2
  base_url: https://SERVER_IP/v1
  verify_ssl: false          # self-signed LOCAL endpoint only
  api_key_env: OLLAMA_API_KEY
```

> [!WARNING]
> `verify_ssl: false` disables man-in-the-middle protection. Use it only for a local or trusted endpoint you control, never for an internet-facing keyed API. The backend logs a warning whenever TLS verification is disabled.

## xAI Grok

```yaml
llm:
  provider: grok
  model: grok-4
  base_url: https://api.x.ai/v1
  api_key_env: XAI_API_KEY
```

Grok's vision-capable models (for example `grok-4` / `grok-2-vision`) accept images.

## AWS Bedrock

Bedrock authenticates through the standard AWS credential chain, so there is **no** `api_key_env`. Supply credentials via environment variables (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`), a shared profile in `~/.aws/credentials`, or an instance/role. `model` is a Bedrock model id or an inference-profile id/ARN.

```yaml
llm:
  provider: bedrock
  model: anthropic.claude-3-5-sonnet-20241022-v2:0   # or us.anthropic.claude-...
  aws_region: us-east-1
  aws_profile: default                # optional — omit to use the default chain
```

Region falls back to `AWS_REGION` / `AWS_DEFAULT_REGION` if `aws_region` is unset.

## Claude Code CLI (Pro/Max subscription)

This provider drives a local, subscription-authenticated **Claude Code** CLI instead of the paid Anthropic API, so Hannibal runs on a Claude Pro/Max subscription with no API credits. Hannibal invokes `claude -p` headlessly and reads the completion; no Anthropic API key is read or sent.

```yaml
llm:
  provider: claude_code
  model: sonnet          # sonnet | opus | haiku, or a full model id
```

Requirements:

1. The `claude` binary is installed and on `PATH` for the user the backend runs as.
2. That user has run **`claude login`** and chosen the subscription option.
3. **`ANTHROPIC_API_KEY` is unset** in the backend environment, otherwise Claude Code bills the API instead of using the subscription.

`base_url`, `api_key_env`, `temperature`, and `max_tokens` are ignored for this provider (the CLI does not expose them).

> [!IMPORTANT]
> Usage shares your Claude Code rate limits (the rolling 5-hour and weekly windows). Heavy autonomous runs can exhaust the same budget your interactive Claude Code sessions use.

### The dual-use safeguard gotcha

Recent Claude models (Sonnet 5, and the `opus` alias pointing at Opus 4.8) apply a **dual-use cybersecurity safeguard** that can refuse offensive-security prompts, returning a message about applying for an exemption. Because this is a deterministic content decision, Hannibal surfaces the reason immediately and does not waste retries on it.

If offensive prompts get refused, you have three options:

1. **Pin an older model** in `config.yaml`, e.g. `model: claude-opus-4-1` (confirmed to work), or another model id that predates the safeguard.
2. **Apply for the exemption** referenced in the refusal message.
3. **Use a local model** (Ollama) for the offensive work, which also keeps that data offline.

> [!NOTE]
> Transient failures (a rolling-limit blip, an overloaded API, a token refresh, a timeout) are retried automatically with backoff. Permanent failures (a safeguard refusal, an invalid/expired login, an "unauthorized") fail fast with the cause shown, rather than retrying. A common cause is simply that the host is logged out: run `claude login` again.

## Testing your configuration

The [Settings](13-settings.md) tab has an LLM configuration panel with a **Test connection** button, so you can verify a provider (including a local Ollama endpoint and its `verify_ssl` toggle) without restarting the app or running a chat turn.

## Offline / air-gapped operation

For engagement boxes where nothing should leave the host, run a **local model with Ollama** (`provider: openai_compatible`, `base_url: http://localhost:11434/v1`). No API key leaves the machine, no prompt is logged by a third party, and the app keeps full AI functionality. This is the recommended setup for sensitive engagements.

## Tips & gotchas

- One provider is active at a time: the whole app uses whatever `config.yaml` selects; there is no per-tab provider.
- Keys live only in `.env`, referenced by name via `api_key_env`. `config.yaml` never contains a raw key, which is why it can be shared or committed as `config.yaml.example`.
- If the app reports an "Unknown LLM provider", check the spelling of `provider:`; the supported values are `openai`, `anthropic`, `openai_compatible`, `bedrock`, `claude_code`, `grok`, `gemini`, and `openrouter`.
- For Ollama, use the OpenAI-compatible `/v1` path, **not** Ollama's native `/api/generate`.
- If Bedrock fails, it is almost always the AWS credential chain or region; Hannibal reads no key of its own for Bedrock.

---
**Related:** [03. Configuration](03-configuration.md), [13. Settings](13-settings.md), [21. Troubleshooting](21-troubleshooting.md)
