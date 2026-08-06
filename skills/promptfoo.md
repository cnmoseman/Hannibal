---
name: promptfoo
description: Use this skill whenever a task involves red-teaming or security-testing a deployed LLM application (not just a raw model) — running structured adversarial tests mapped to the OWASP LLM Top 10 against a chatbot/agent/RAG app, generating a repeatable vulnerability report, or evaluating an LLM app's guardrails in context. Trigger on phrases like "red team the LLM app", "OWASP LLM Top 10 test", "test the chatbot's guardrails", "adversarial eval of the agent", "promptfoo redteam", or any mention of promptfoo directly. promptfoo is the app-level, config-driven red-team framework — the deliberate pentest to garak's broad scan.
---

# promptfoo (LLM app red-teaming)

## What It Is

promptfoo (MIT) is a config-driven testing + red-teaming framework for LLM **applications**. Where garak scans a raw model broadly, promptfoo tests a *deployed* app in context — with its real system prompt, RAG, and guardrails in place — generating adversarial test cases mapped to the **OWASP LLM Top 10** (plus jailbreak, PII, and harm plugins) and producing a repeatable, reportable result. It's CI-friendly and widely adopted (used by major AI labs).

**Check installed:** `promptfoo --version`. Install: `npm install -g promptfoo` (or `npx promptfoo@latest`). MIT, no root.

**ACTIVE tool.** It sends generated adversarial prompts to a live target app — the target must be **in engagement scope and explicitly authorized**.

---

## How It Works

1. **Init** — `promptfoo redteam init <dir>` scaffolds a `redteam.yaml`/`promptfooconfig.yaml` describing the **target provider** (an HTTP endpoint, an OpenAI/Anthropic/Bedrock/Ollama model, or a custom provider) and the **plugins** (e.g. `owasp:llm`, `harmful`, `pii`, `jailbreak`) + strategies.
2. **Run** — `promptfoo redteam run -c <config> -o <results.json>` generates adversarial cases from the plugins, fires them at the target, and grades responses.
3. **Report** — `promptfoo redteam report` opens/generates an HTML report of findings by OWASP category and severity; `-o` also emits JSON for parsing.

---

## Agent Integration — Hannibal

- **Invoke (workflow):** `promptfoo redteam init {outdir}` → edit the config's target/plugins → `promptfoo redteam run -c {config} -o {outfile}` → `promptfoo redteam report`.
- **SCOPE-GATE first:** the configured target provider/endpoint must be an authorized, in-scope engagement asset.
- **Config-driven:** the target + OWASP plugin selection live in the YAML config, not flags — generate/template that config per engagement.
- **Complements garak:** use garak for a broad raw-model sweep; use promptfoo when the target is a real *application* and you want OWASP-LLM-Top-10-aligned, reportable results.
- **Parse:** the `-o results.json` output is the machine-readable findings; fold the OWASP-category summary into the report.

---

## Caveats

- **Active & adversarial** — authorized, in-scope targets only; it will generate and send real attack prompts.
- **Node/npm dependency** — global npm install; not a Python tool.
- **Config is the contract** — a wrong `target` in the config points the attack at the wrong endpoint; validate it against scope before running.
- **After editing this skill, reindex:** `scripts/reindex_skills.py`.
