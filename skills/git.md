---
name: git
description: Use this skill whenever a task involves cloning a repository, recon or secret-hunting inside a git repo, searching commit history for leaked credentials/passwords/API keys/tokens, inspecting branches and old commits for sensitive data, auditing a source repository, dumping an exposed .git directory, or any use of git for engagement work. Trigger on phrases like "clone this repo", "search git history for secrets", "find credentials in the commit log", "dump the .git folder", "look for leaked keys", "audit this repository", "check old commits", or any mention of git directly — especially when the goal is finding secrets in source control or pulling down tool/target repos.
---

# Git

## What It Is

Git is the standard distributed version-control CLI. In an engagement it is used to clone tool and target repositories, and — critically — to mine a repository's **full commit history** for credentials, API keys, tokens, and other secrets that were committed and later "removed" but still live in history.

**Check installed:** `git --version`
**No root required.** Git runs as a normal user. Reading another user's repo needs filesystem/clone access, not elevated privileges.

---

## How It Works

1. **Clone / acquire** — `git clone` pulls the full repository, including every commit, branch, and tag — i.e. all historical file states, not just the current tree.
2. **History traversal** — `git log` walks commits; `-p` shows the diff each commit introduced, exposing values added then later deleted.
3. **Pickaxe search** — `git log -S/-G` finds the exact commits where a string or regex was added or removed.
4. **Object inspection** — `git show <commit>` / `git cat-file` reveal a specific commit or blob.
5. **Config / metadata** — `git config --list` and remote URLs can themselves contain embedded credentials (e.g. `https://user:pass@host`).

**Default behavior**: `git clone <url>` fetches the default branch's working tree **plus the complete history**. A "secret removed in a later commit" is still fully recoverable from the cloned `.git` directory until history is rewritten AND every clone/fork is purged.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `git <command> [options]`. Use `git -C <path>` to operate on a repo without `cd`.
- **Privileges:** none. Just needs network access to clone and a writable working dir.
- **Non-interactive:** set `GIT_TERMINAL_PROMPT=0` so a private/auth-required repo fails fast instead of hanging on a credential prompt. Avoid commands that open an editor (`commit` without `-m`, interactive rebase).
- **Timeouts:** clone time scales with repo size and history depth — small repos seconds, large monorepos minutes. Use `--depth 1` for a fast current-tree-only clone, but note that **strips history** (and thus most secrets) — for secret hunting clone full history (no `--depth`).
- **Exit codes:** `0` on success; non-zero on failure (auth required, repo not found, network error, merge conflict).
- **Nothing found vs failure:** a `git log -S 'password'` that prints nothing with exit `0` = that string never appeared, not a failure. Auth/404 errors return non-zero with a message on stderr.
- **Cleanup:** cloned repos are just directories — `rm -rf` the clone to clean up. No system state changed.
- **Chain output to:** gitleaks / trufflehog (automated high-signal secret scanning — prefer these over manual grep for breadth), grep/ripgrep (targeted patterns), the credential-using tool for any live keys found (aws-cli, curl, etc.).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Clone a target/tool repo (full history) | `git clone <url>` |
| Fast clone, current tree only (no history) | `git clone --depth 1 <url>` |
| Clone every branch's tips | `git clone --mirror <url>` (bare, all refs) |
| Grep ALL history diffs for secrets | `git log -p --all \| grep -iE '(password\|secret\|api_key\|token)'` |
| Find commits that added a string | `git log -S '<string>' --source --all` |
| Find commits matching a regex | `git log -G '<regex>' --source --all` |
| List all branches incl. remote | `git branch -a` |
| Reveal config / embedded creds | `git config --list` |
| Inspect a specific commit | `git show <commit>` |
| Show remote URLs (may hold creds) | `git remote -v` |
| Search a deleted/dangling blob | `git cat-file -p <hash>` |
| Recover dropped commits | `git reflog` / `git fsck --lost-found` |
| Update an existing tool repo | `git -C <path> pull` |

---

## Cloning & Acquisition

| Command | Purpose |
|---------|---------|
| `git clone <url>` | Full clone with complete history (best for secret hunting) |
| `git clone --depth 1 <url>` | Shallow — current tree only, fast, NO history |
| `git clone --mirror <url>` | Bare clone of ALL refs (every branch/tag) — exhaustive |
| `git clone --bare <url>` | Bare repo (`.git` contents only, no working tree) |
| `git -C <path> pull` | Update an already-cloned repo |
| `git fetch --all` | Fetch all remotes/branches into an existing clone |

> **Exposed `.git` over HTTP:** if a target web server serves `/.git/`, mirror it with a dedicated dumper (`git-dumper`, or wget-recursing the `.git` dir) then run the history-search commands below locally. Plain `git clone http://host/.git` works only if directory listing/dumb-HTTP is enabled.

---

## Secret & Credential Hunting

| Command | What it finds |
|---------|--------------|
| `git log -p --all` | Every diff across every branch — pipe to grep |
| `git log -S '<string>'` | "Pickaxe": commits where the count of `<string>` changed (added/removed) |
| `git log -G '<regex>'` | Commits whose diff text matches a regex |
| `git log --all --oneline` | Compact map of every commit to triage |
| `git show <commit>` | Full change set of one commit |
| `git grep -i <pattern> $(git rev-list --all)` | Grep a pattern across ALL historical commits |
| `git stash list` / `git stash show -p` | Secrets hidden in stashes |
| `git reflog` | Commits no longer on any branch (dropped/amended) |
| `git fsck --lost-found` | Dangling/unreachable objects (deleted commits, blobs) |

**High-value grep keywords:**
```
password  passwd  secret  api_key  apikey  token  access_key
aws_access_key_id  aws_secret_access_key  BEGIN RSA PRIVATE KEY
client_secret  authorization  bearer  connectionstring  .env
```

```bash
# One-liner: search all history diffs for common secret keywords
git log -p --all | grep -iE '(password|passwd|secret|api[_-]?key|token|aws_access|private key)'

# Pickaxe a specific high-value string and see which commit/author added it
git log -S 'AKIA' --source --all --oneline
```

---

## Repo Metadata & Recon

| Command | Reveals |
|---------|---------|
| `git config --list` | User, remotes, and any embedded credentials |
| `git remote -v` | Remote URLs (may contain `user:pass@`) |
| `git branch -a` | All local + remote branches (dev/staging may leak more) |
| `git tag` | Release tags (version targeting) |
| `git log --format='%an <%ae>' \| sort -u` | Author names/emails (user enumeration, phishing targets) |
| `git shortlog -sne --all` | Contributor list with commit counts |
| `cat .git/config` | Raw config incl. remote creds |

---

## Common Commands

```bash
# Clone a tooling repo
git clone https://github.com/NetSPI/MicroBurst

# Full-history secret sweep on a cloned target repo
git -C ./targetrepo log -p --all | grep -iE '(password|secret|api_key|token|aws_access)'

# Find exactly which commit introduced a leaked key
git -C ./targetrepo log -S 'AKIAIOSFODNN7EXAMPLE' --source --all

# Regex pickaxe for AWS-style keys across history
git -C ./targetrepo log -G 'AKIA[0-9A-Z]{16}' --source --all --oneline

# Enumerate all branches, then search each
git -C ./targetrepo branch -a

# Dump config and remotes for embedded credentials
git -C ./targetrepo config --list
git -C ./targetrepo remote -v

# Grep a pattern across EVERY historical commit (not just current tree)
git -C ./targetrepo grep -i 'BEGIN RSA PRIVATE KEY' $(git -C ./targetrepo rev-list --all)

# Recover deleted/dangling commits and inspect them
git -C ./targetrepo fsck --lost-found
git -C ./targetrepo reflog

# Harvest contributor emails for user enumeration
git -C ./targetrepo log --format='%an <%ae>' | sort -u

# Non-interactive clone that fails fast instead of prompting
GIT_TERMINAL_PROMPT=0 git clone https://host/private.git

# Update existing tool repos
git -C /opt/MicroBurst pull
```

---

## Caveats

- **Only clone/audit repositories you are authorized to access.** Pulling private or internal repos, or dumping an exposed `.git`, must be in engagement scope.
- **Secrets in history are valid findings even after "removal".** Deleting a secret in a later commit does NOT remove it from history — it remains in the clone until history is rewritten (`filter-repo`/BFG) and all forks/clones are purged. **Report it AND require rotation** — assume any leaked key is compromised.
- **`--depth 1` strips history** and therefore most secrets. For secret hunting clone full history; `--mirror` gets every ref.
- **Manual grep misses high-entropy secrets** (random tokens with no keyword). For real coverage run `gitleaks` or `trufflehog`, which use entropy + rule sets, then use git to confirm the commit/author.
- **Avoid interactive commands** in automation (editor-opening `commit`, `rebase -i`) — they hang a headless agent. Always use `-m`, and set `GIT_TERMINAL_PROMPT=0`.
- **Credentials may live in `.git/config` and remote URLs** of a cloned dev machine's repo — check those too, not just diffs.
- ATT&CK: T1552.001 (Unsecured Credentials: Credentials in Files), T1213 (Data from Information Repositories).
