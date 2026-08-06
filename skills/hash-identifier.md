---
name: hash-identifier
description: Use this skill whenever a task involves figuring out what kind of hash a string is, identifying a hash type or algorithm, determining whether something is MD5/SHA1/SHA256/NTLM/bcrypt, choosing the right hashcat mode or john format before cracking, or any use of hash-identifier or hashid. Trigger on phrases like "what hash is this", "identify this hash", "what type of hash", "which algorithm produced this", "what hashcat mode for this hash", "is this MD5 or SHA", "fingerprint this hash", or any mention of hash-identifier / hashid / name-that-hash directly — even if not named, when the task is classifying a hash before cracking it.
---

# hash-identifier

## What It Is

`hash-identifier` is an interactive Python tool that guesses the algorithm behind a password hash from its length and character set, producing a ranked list of likely types. Its purpose is to tell you which hashcat `-m` mode or john `--format` to use before you start cracking.

**Check installed:** `which hash-identifier` (also commonly available as `hashid` and `name-that-hash`/`nth`)
**No root required.** It does only local string analysis — no network, no privileges.

---

## How It Works

1. **Launch** — running `hash-identifier` opens an interactive `HASH:` prompt (no command-line hash argument).
2. **Paste a hash** — you type/paste a single hash and press Enter.
3. **Heuristic match** — it checks length and character composition (hex length, presence of `$id$` prefixes, base64-ish tails) against built-in signatures.
4. **Ranked output** — prints "Possible Hashes" (most likely first) and "Least Possible Hashes".
5. **Loop** — prompts for the next hash until you enter `exit` / Ctrl-C / EOF.

**Default behavior** (`hash-identifier`): interactive REPL, one hash per prompt, no exit code signal about confidence. It only narrows the candidate set — it cannot be certain, since many types share a length (e.g. any 32-hex string could be MD5, NTLM, MD4, or a dozen others).

---

## Agent Integration — Hannibal

- **Invoke:** `hash-identifier` is **interactive** — pipe the hash to stdin: `echo '<hash>' | hash-identifier`. For non-interactive, scriptable output, **prefer `hashid`** (`hashid '<hash>'`) or `name-that-hash` (`nth -t '<hash>'`), which take the hash as an argument and print directly.
- **`hashid -m`** appends the matching **hashcat mode number** to each candidate — the single most useful flag for chaining into hashcat. `hashid -j` gives the john format name.
- **Privileges:** none. Pure local computation; instantaneous.
- **Timeouts:** sub-second. No timeout handling needed.
- **Exit codes:** treat as best-effort; these tools generally exit `0` regardless. Do not rely on exit code to mean "identified" — parse the printed candidate list.
- **Nothing-found vs failure:** an empty/"Unknown hash" result means the format isn't recognized (unusual encoding, salted/peppered, or truncated), NOT a crash. Fall back to manual inspection of length/prefix.
- **Ambiguity is normal:** expect MULTIPLE candidates. The agent should carry the full ranked list forward and try the top hashcat modes in order rather than trusting only the first guess.
- **Cleanup:** none — no files written, no state.
- **Chain output to:** hashcat (`-m <mode>` from `hashid -m`) and john (`--format=<fmt>` from `hashid -j`). Use after dumping creds and before launching a crack.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Interactive identify (the classic tool) | `hash-identifier` then paste hash |
| One-shot identify, non-interactive | `echo '<hash>' \| hash-identifier` |
| Scriptable identify with hashcat modes | `hashid -m '<hash>'` |
| Scriptable identify with john formats | `hashid -j '<hash>'` |
| Identify many hashes from a file | `hashid -m hashes.txt` |
| Modern colorized identifier | `name-that-hash -t '<hash>'` (or `nth`) |
| Show full extended info | `hashid -e '<hash>'` |

---

## Recognized Format Cues

These are the structural hints the tools key off — useful for the agent to sanity-check a guess.

| Cue | Likely type(s) | hashcat `-m` |
|-----|----------------|--------------|
| 32 hex chars | MD5, NTLM, MD4, LM(half) | 0 / 1000 / 900 / 3000 |
| 40 hex chars | SHA1, MySQL4.1+ (`*`-prefixed) | 100 / 300 |
| 56 hex chars | SHA-224 | 1300 |
| 64 hex chars | SHA-256 | 1400 |
| 96 hex chars | SHA-384 | 10800 |
| 128 hex chars | SHA-512, Whirlpool | 1700 / 6100 |
| `$1$...` | md5crypt | 500 |
| `$2a$`/`$2b$`/`$2y$...` | bcrypt | 3200 |
| `$5$...` | sha256crypt | 7400 |
| `$6$...` | sha512crypt | 1800 |
| `$apr1$...` | Apache md5 (apr1) | 1600 |
| `aad3b435...:`<32hex> | LM:NTLM combo (pwdump) | 3000 / 1000 |
| `$krb5tgs$23$...` | Kerberoast TGS-REP | 13100 |
| `$krb5asrep$23$...` | AS-REP Roast | 18200 |
| `{SHA}`/`{SSHA}` | LDAP SHA/salted SHA | 101 / 111 |

> These mappings are guidance, not certainty. Always confirm the exact mode with `hashcat --example-hashes` and try alternates if the first crack attempt fails.

---

## hashid / name-that-hash Options

`hash-identifier` itself takes no flags (interactive only). The scriptable alternatives do:

| Tool / Flag | Description |
|-------------|-------------|
| `hashid '<hash>'` | Identify a single hash |
| `hashid -m` | Also print the **hashcat** mode number |
| `hashid -j` | Also print the **john** format name |
| `hashid -e` | Show extended/all candidate matches |
| `hashid <file>` | Identify each line of a file |
| `hashid -o <file>` | Write results to a file |
| `name-that-hash -t '<hash>'` | Identify one hash (rich output) |
| `name-that-hash -f <file>` | Identify a file of hashes |
| `nth -g` | Include very rare/greppable candidates |

> Confirm exact flags with `hashid --help` / `name-that-hash --help` — availability varies by distro/package.

---

## Common Commands

```bash
# Classic interactive tool (paste hash at the HASH: prompt)
hash-identifier

# Non-interactive one-shot via stdin
echo '5f4dcc3b5aa765d61d8327deb882cf99' | hash-identifier

# Scriptable: get the hashcat mode number directly
hashid -m '5f4dcc3b5aa765d61d8327deb882cf99'

# Get the john format name
hashid -j '$6$rounds=5000$abc$...'

# Identify every hash in a dump, with hashcat modes
hashid -m dumped_hashes.txt

# Modern identifier with cleaner output
name-that-hash -t '5f4dcc3b5aa765d61d8327deb882cf99'

# Chain: identify -> crack with hashcat
hashid -m '<hash>'                 # note the suggested -m mode, e.g. 0
hashcat -m 0 -a 0 hash.txt rockyou.txt
```

---

## Caveats

- **Identification is heuristic, never definitive.** Many algorithms share a length/charset (every 32-hex string looks like MD5, NTLM, and MD4 at once). Treat output as a ranked shortlist and try the top candidates.
- **`hash-identifier` is interactive only** — it has no flag to pass a hash on the command line; pipe via stdin or use `hashid`/`name-that-hash` for automation.
- **Salted, peppered, or prefixed hashes** may not match cleanly — strip usernames (`user:hash`) and look for `$id$` prefixes manually if results are "Unknown".
- **Confirm before committing GPU time.** A wrong mode wastes a long crack run; validate the guessed type against `hashcat --example-hashes` first.
- **Only handle hashes you are authorized to possess and crack.** Identifying a hash you have no right to is the first step of an action that may itself be unlawful — keep within engagement scope.
