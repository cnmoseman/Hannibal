# Contributing to Hannibal

Thanks for wanting to help. Hannibal is an AI-driven offensive-security cockpit, and
the bar for a change is that it keeps the platform **safe, honest, and operator-first**.

## Ground rules

- **Authorized use only.** Contributions must not add features whose only purpose is
  to make unauthorized access easier, weaken the scope gate, or evade the authorization
  safeguards. Dual-use capability is fine; removing the guardrails is not.
- **The scope gate is sacred.** Every command runs through server-side scope validation.
  Don't add a bypass, and don't move enforcement to the client.
- **No secrets in the repo.** Credentials are Fernet-encrypted at rest and live in
  `.env` (gitignored). Never commit keys, `.env`, or `config.yaml`.

## Dev setup

Hannibal targets a Kali Linux box, but the app itself runs anywhere with `uv` + Node 18+.

```bash
git clone https://github.com/cnmoseman/Hannibal.git
cd Hannibal
uv sync                       # Python deps
( cd frontend && npm install && npm run build )
uv run hannibal               # → http://localhost:8000
```

`scripts/setup.sh` does all of the above plus installs the Kali toolset — use it on a
real engagement box.

## Before you open a PR

```bash
uv run pytest -q              # all tests must pass
( cd frontend && npm run build )   # the UI must compile (tsc + vite)
```

- **Test what you change.** Bug fix → a test that fails before and passes after.
  Feature → tests for the new behavior. We work test-first here.
- **Keep files focused.** Aim to keep modules under ~500 lines; split when they grow.
- **Match the surrounding style.** Read the neighbouring code first; mirror its naming,
  comments, and idioms rather than importing your own.
- **Never suggest a command you can't verify is real** — invalid flags/tools are a
  correctness bug in this project, not a cosmetic one.

## Adding a tool

Drop a YAML into `tools/` — it hot-loads within seconds. See the *Adding a tool*
section of the [README](../README.md) for the schema. GUI apps get `gui: true`;
Windows-native reference tools get `runnable: false`.

## Commit & PR

- One logical change per PR; write a clear title and a body that says *what* and *why*.
- Reference any issue it closes.
- Green tests + a building frontend are required for review.

By contributing, you agree your work is licensed under the project's
[Apache License 2.0](../LICENSE).
