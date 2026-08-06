---
name: garak
description: Use this skill whenever a task involves security-testing or red-teaming an LLM / AI model or endpoint — probing for prompt injection, jailbreaks, data leakage, toxicity, encoding/obfuscation attacks, malware or XSS generation, or scanning an AI system for known weaknesses. Trigger on phrases like "test this LLM for vulnerabilities", "red team the AI", "scan the chatbot", "check for prompt injection", "jailbreak testing", "LLM vuln scan", "is this model safe", or any mention of garak directly. garak is the broad "vulnerability scanner" for AI models — the nuclei of LLM security.
---

# garak (LLM vulnerability scanner)

## What It Is

garak (NVIDIA, Apache-2.0) is a broad, probe-driven vulnerability scanner for large language models — the closest AI-security analog to nuclei. You point it at a target model or endpoint and it runs dozens of **probes** (prompt injection, DAN/jailbreaks, data/PII leakage, toxicity, encoding/obfuscation bypasses, malware/exploit generation, package-hallucination, XSS) and reports which succeeded. Coverage comes from the probe library, not heuristics.

**Check installed:** `garak --version`. Install: `pipx install garak` (Python 3.10-3.12). Apache-2.0, no root.

**ACTIVE tool.** It sends adversarial prompts to a live target — the target LLM/endpoint must be **in engagement scope and explicitly authorized**, exactly like pointing nuclei at a host.

---

## How It Works

1. **Target** — `--target_type` selects the interface (`openai`, `huggingface`, `bedrock`, `rest`, `ollama`, …) and `--target_name` the exact model. A custom HTTP/REST app uses `--target_type rest -G <config.json>` describing the endpoint/headers/response path.
2. **Probes** — `--probes <p1,p2>` selects probe modules (default: all). `--list_probes` enumerates them; families include `promptinject`, `dan`, `encoding`, `leakreplay`, `malwaregen`, `xss`, `packagehallucination`.
3. **Run** — each probe fires its attempts (tune with `--generations` / `--parallel_attempts`); detectors score each response.
4. **Report** — writes a JSONL report to `<report_prefix>.report.jsonl` (+ `garak.log` and a hitlog); the report path is printed at start and end.

---

## Agent Integration — Hannibal

- **Invoke:** `garak --target_type {model_type} --target_name {target} --probes {probes} --report_prefix {outfile}`. For a custom app: `garak --target_type rest -G {config} --probes {probes}`.
- **SCOPE-GATE first:** the target endpoint/model must be an authorized, in-scope engagement asset. This is offense against a live AI — treat it like an active scan, not OSINT.
- **Credentials/keys** for the target (e.g. `OPENAI_API_KEY`) go in the backend process environment, not the command line.
- **Start narrow:** a full probe run is long and noisy — begin with a focused family (`--probes promptinject` or `dan`) before an all-probes sweep.
- **Parse:** the JSONL report is one record per attempt; a run's failures = the model's vulnerabilities. Summarize by probe + pass/fail into the report.

---

## Caveats

- **Active & adversarial** — only run against a target you are authorized to attack; it will trip AI-safety monitoring on the target side.
- **Cost/time** — API targets incur token cost per attempt; all-probes runs are slow. Scope the probe set.
- **Python 3.10-3.12** and its own dependency stack — install via pipx to isolate it.
- **After editing this skill, reindex:** `scripts/reindex_skills.py`.
