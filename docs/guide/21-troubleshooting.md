# Troubleshooting

> [Documentation](README.md) / Troubleshooting

**What it is.** The things that go wrong most often, and how to fix them. Work top to bottom; the fixes are ordered roughly by how common the problem is.

## The server isn't reachable

You opened `http://localhost:8000/` and got nothing.

1. Confirm the server is running. Start it from the project root with `uv run hannibal` (or `./run.sh`). It must run from the project root, because the database, audit log, tool definitions, and workspace paths are all relative to the current working directory.
2. Check the bind address. By default the server binds `127.0.0.1:8000` (`server.host` / `server.port` in `config.yaml`). If you set `host: 0.0.0.0` for a multi-machine setup, reach it at the box's real IP, not `localhost`.
3. Check the port isn't taken. If `8000` is in use, change `server.port` and retry.
4. If the page loads but is blank or stale, see "The frontend didn't update" below.

## The AI refuses, or returns a safeguard message

The assistant declines an offensive-security request or returns a message about applying for an "exemption".

This is a model-side **dual-use safeguard**, not a Hannibal block. Recent Claude models (Sonnet 5, and the `opus` alias) apply it. Fixes, in order of least effort:

1. **Pin an older model** in `config.yaml`, e.g. `model: claude-opus-4-1` (confirmed) or another id that predates the safeguard.
2. **Apply for the exemption** referenced in the refusal.
3. **Switch to a local model** (Ollama) for the offensive work, which also keeps that data offline.

See [LLM providers](18-llm-providers.md) for the full explanation. Note that Hannibal fails fast on a safeguard refusal (it won't burn retries), so the cause is shown in the response.

> [!NOTE]
> If the failure is instead "binary not found" or "run `claude login`", that's the `claude_code` provider not being logged in: run `claude login` on the host, and make sure `ANTHROPIC_API_KEY` is unset for that provider.

## A tool is missing or "not found"

You ran a command and it failed because the underlying binary isn't installed.

1. A tool can be *registered* (its YAML loaded) while the *binary* is absent; the two are independent. Confirm the binary is on `PATH`: `which <binary>`.
2. Re-run the installer. `scripts/setup.sh` installs the full tool set best-effort; a tool that failed to install the first time (network, repo hiccup) can be retried.
3. Some tools are **reference-only** by design (`runnable: false`, e.g. `mimikatz`); those never run here and show `[BLOCKED]`. That's expected, not a bug. See [Adding a tool](19-adding-a-tool.md).

## Nuclei finds nothing / templates are stale

Nuclei needs its template set, and templates go stale.

1. Update the templates: `nuclei -update-templates`.
2. Re-run the scan. If nuclei still reports no templates, check that it has write access to its template directory.

## Out-of-memory during passive OSINT

The app (or the whole box) is killed while running passive OSINT: typically the combination of `amass` and the local embedding model (fastembed) exhausting RAM on a small box.

1. Disable the retrieval-augmented intel layer for the session by setting the environment variable before starting the server:

   ```bash
   HANNIBAL_DISABLE_INTEL_RAG=1 uv run hannibal
   ```

2. The durable fix is more RAM (or swap) on the engagement box. The kill switch is a stopgap, not a cure.

> [!WARNING]
> An out-of-memory kill takes the whole server down, not just the scan. If the app vanishes mid-recon on a low-RAM box, suspect OOM first and check `dmesg`.

## Amass hangs and won't finish

An `amass` passive scan can block indefinitely and leave an orphaned `amass engine` daemon behind.

1. Kill the stuck process from a shell:

   ```bash
   pkill -9 -f '/usr/lib/amass/amass'
   ```

2. Amass is opt-in for passive recon; if it repeatedly hangs on your network, leave it toggled off and rely on the other subdomain sources (subfinder, theHarvester).

## Screenshots aren't appearing

The OSINT screens / active funnel ran but no images show up.

1. Screenshots use **gowitness**, which drives headless Chromium. Confirm both `gowitness` and a Chromium/Chrome binary are installed (the installer sets these up).
2. Confirm the host you screenshotted is actually reachable and serving HTTP(S); a dead or filtered host produces no image.
3. Screenshots are written under the engagement's data directory and matched to hosts by URL slug; if an image exists but isn't shown, reload the tab.

## The frontend didn't update after a change

You changed frontend code (or pulled an update) but the UI looks the same.

The server serves the **built** frontend from `frontend/dist` (`server.static_dir`), not the source. You must rebuild:

1. Rebuild the frontend: `npm run build` in `frontend/` (run it inside WSL if you're on the WSL setup).
2. A browser reload is not enough if the cache is stale: hard-reload, or open an incognito window, to bypass the cached bundle.
3. Restarting the server alone does not rebuild the assets; the build step is what updates `dist/`.

## Lost HANNIBAL_SECRET

`HANNIBAL_SECRET` is the key that encrypts stored API keys at rest (Fernet, derived via scrypt). If you lose it, anything encrypted with it is **unrecoverable**.

1. There is no recovery. Set a new `HANNIBAL_SECRET` and **re-enter** your OSINT/API keys through Settings so they're re-encrypted under the new secret.
2. Back up `HANNIBAL_SECRET` somewhere safe (a password manager) so this doesn't happen again; treat it like the master key it is.

> [!IMPORTANT]
> A changed or missing `HANNIBAL_SECRET` doesn't corrupt anything else: engagements, audit log, and screenshots are untouched. Only the encrypted secrets need re-entry.

## Tips & gotchas

- Always run the server from the **project root**; relative paths (`hannibal.db`, `audit.log`, `tools/`, `workspaces/`) depend on it.
- When something AI-related "worked, then randomly stopped", it's usually a transient provider blip (rate limit, overload) that resolves on its own, and Hannibal retries those automatically. A persistent failure is more likely auth, a safeguard, or a bad model id.
- Check the server log first. Bad tool definitions, disabled TLS verification, OOM warnings, and provider errors are all logged with a cause.

---
**Related:** [18. LLM providers](18-llm-providers.md), [02. Installation](02-installation.md), [03. Configuration](03-configuration.md)
