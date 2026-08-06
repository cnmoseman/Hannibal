---
name: cloud-enum
description: Use this skill whenever a task involves unauthenticated discovery of public cloud assets, enumerating AWS S3 buckets / Azure blobs / GCP storage by guessing names, finding open or public cloud storage for an organization, brute-forcing cloud resource naming patterns (storage, web apps, key vaults, functions), OSINT discovery of a company's cloud footprint, or any use of cloud_enum / cloud-enum. Trigger on phrases like "find open S3 buckets", "enumerate Azure blobs", "look for public cloud storage", "discover their cloud assets", "brute force bucket names", "is there a public bucket for", "cloud OSINT for this company", or any mention of cloud-enum / cloud_enum directly — even if the user doesn't name the tool explicitly but the task is unauthenticated discovery of an organization's public cloud resources.
---

# cloud-enum

## What It Is

cloud-enum (initstring's `cloud_enum.py`) is an unauthenticated multi-cloud asset discovery tool. Given one or more keywords (typically a company name and its abbreviations), it brute-forces common naming patterns across AWS, Azure, and GCP and reports which buckets, blobs, web apps, key vaults, functions, and databases exist — and which are publicly/anonymously accessible — using only DNS lookups and HTTP requests.

**Check installed:** `python3 cloud_enum.py --help` (it is a cloned Python script, not a packaged binary — run from its repo dir)
**No root required.** It is a **cross-platform Python 3 script** and fully **unauthenticated/PASSIVE in the credentialing sense** — no cloud account or keys are needed. It does, however, send live DNS and HTTP traffic to cloud provider endpoints (attributable to your source IP).

---

## How It Works

1. **Mutation generation** — each keyword is combined with a built-in (or custom `-m`) mutation wordlist (e.g. `dev`, `prod`, `staging`, `backup`, `test`, `data`, `logs`) to produce candidate resource names.
2. **DNS pre-check** — candidate hostnames (e.g. `name.blob.core.windows.net`, `name.s3.amazonaws.com`) are resolved; non-existent names are dropped cheaply before any HTTP request.
3. **HTTP probing** — surviving candidates are requested over HTTP/HTTPS to determine existence and access level (open / protected / not found) from status codes and provider responses.
4. **Multi-provider sweep** — by default it checks AWS, Azure, and GCP service families in parallel across threads (`-t`).
5. **Classification** — each hit is labelled, with publicly readable resources flagged (look for "OPEN") as immediate findings.
6. **Output** — results stream to the console and can be written to a log file (`-l`).

**Default behavior** (`python3 cloud_enum.py -k <keyword>`): enumerates **all three** providers (AWS + Azure + GCP) for the keyword using the built-in mutation list and default thread count, printing discovered resources and flagging open ones.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell from the repo directory — `python3 cloud_enum.py -k <keyword> [options]`, or `-kf <file>` for multiple keywords. There is no system-wide binary; reference the script path.
- **Privileges:** none. No cloud credentials, no root. Outbound DNS + HTTP only.
- **Timeouts:** scales with keywords × mutations × providers × threads. A single keyword with default mutations ~1–5 min; large mutation files or many keywords can run much longer. Raise `-t` to speed up; bound large runs with an external timeout.
- **Exit codes:** `0` on normal completion (even when nothing is found); non-zero on a hard error (bad arguments, missing dependency, no network). Findings are reported in stdout/log, not via exit code — parse the output for "OPEN"/discovered lines.
- **Nothing-found vs failure:** an empty result set with a clean exit means the org has no guessable public assets under those keywords — not a failure. Widen with more keyword variants/abbreviations or a bigger mutation list (`-m`). Repeated network/timeout errors in stderr indicate a connectivity/rate problem, not "nothing found".
- **Output for parsing:** use `-l <logfile>` to capture results; grep for `OPEN` (public/anonymous access — highest priority) and for provider domains (`blob.core.windows.net`, `s3.amazonaws.com`, `storage.googleapis.com`, `azurewebsites.net`, `vault.azure.net`).
- **Cleanup:** writes only the log file you specify; no target-side state. Nothing to clean.
- **Chain output to:** `awscli`/`aws s3 ls --no-sign-request s3://<bucket>` and `gsutil`/Azure tooling to dump open storage; **cloudpeas** / **cloudsploit** / **ScoutSuite** once any credentials are obtained; `nuclei`/`httpx` against discovered web apps (`*.azurewebsites.net`); feed company-name variants discovered via `amass intel` back in as keywords.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Enumerate all providers for one keyword | `python3 cloud_enum.py -k targetcorp` |
| Multiple keywords from a file | `python3 cloud_enum.py -kf keywords.txt` |
| Azure only | `python3 cloud_enum.py -k targetcorp --disable-aws --disable-gcp` |
| AWS only | `python3 cloud_enum.py -k targetcorp --disable-azure --disable-gcp` |
| GCP only | `python3 cloud_enum.py -k targetcorp --disable-aws --disable-azure` |
| Faster (more threads) | add `-t 50` |
| Custom naming mutations | `python3 cloud_enum.py -k targetcorp -m mutations.txt` |
| Custom brute wordlist (names) | `python3 cloud_enum.py -k targetcorp -b names.txt` |
| Save results to a log | add `-l results.txt` |
| Quieter / less noise | add `--quickscan` (skips some slower mutation passes) |
| Through a proxy | add `--proxy http://127.0.0.1:8080` |

---

## Options Reference

> Confirm exact flags on your clone with `python3 cloud_enum.py --help` — options vary between commits.

### Keywords & wordlists
| Flag | Description |
|------|-------------|
| `-k, --keyword <kw>` | Keyword to enumerate (repeatable) |
| `-kf, --keyfile <file>` | File of keywords, one per line |
| `-m, --mutations <file>` | Custom mutation wordlist (suffixes/prefixes appended to keywords) |
| `-b, --brute <file>` | Custom brute-force wordlist of full names |

### Provider toggles
| Flag | Description |
|------|-------------|
| `--disable-aws` | Skip all AWS checks |
| `--disable-azure` | Skip all Azure checks |
| `--disable-gcp` | Skip all GCP checks |

### Performance & behavior
| Flag | Description |
|------|-------------|
| `-t, --threads <n>` | Thread count (default modest; raise for speed) |
| `--quickscan` | Faster scan, fewer mutation permutations |
| `-l, --logfile <file>` | Write results to a log file |
| `-f, --format <fmt>` | Output/log format (e.g. text/json — confirm with `--help`) |
| `--proxy <url>` | Route HTTP through a proxy |
| `-ns, --nameserver <ip>` | Use a specific DNS resolver |

---

## What Gets Checked (by provider)

| Provider | Resource families probed |
|----------|--------------------------|
| AWS | S3 buckets (incl. `*.s3.amazonaws.com`), AWS apps |
| Azure | Blob storage (`*.blob.core.windows.net`), File shares, Web Apps (`*.azurewebsites.net`), Key Vaults (`*.vault.azure.net`), Databases, Container Registry (`*.azurecr.io`) |
| GCP | Google Cloud Storage buckets (`storage.googleapis.com`), App Engine / Cloud Functions, Firebase |

**Result keywords to triage:** `OPEN` = public/anonymous access (highest priority — try to read it); `PROTECTED`/`AUTH` = exists but access-controlled (still useful intel that the org owns it).

---

## Common Commands

```bash
# All providers for a single keyword
python3 cloud_enum.py -k targetcorp

# Azure-only sweep (common when the engagement is Azure-focused)
python3 cloud_enum.py -k targetcorp --disable-aws --disable-gcp

# Multiple keywords + abbreviations, threaded, logged
python3 cloud_enum.py -kf keywords.txt -t 50 -l cloud_enum.log

# Custom mutations tuned to the org's naming convention
python3 cloud_enum.py -k targetcorp -m custom_mutations.txt -l results.txt

# Quicker pass for a first look
python3 cloud_enum.py -k targetcorp --quickscan

# Route through Burp to inspect the HTTP probes
python3 cloud_enum.py -k targetcorp --proxy http://127.0.0.1:8080

# Triage: pull only the open (public) hits from the log
grep -i "OPEN" cloud_enum.log

# Chain: read an open S3 bucket discovered above (no creds)
aws s3 ls --no-sign-request s3://targetcorp-backups
aws s3 sync --no-sign-request s3://targetcorp-backups ./loot

# Chain: scan discovered Azure web apps for vulns
grep "azurewebsites.net" cloud_enum.log | nuclei -silent -o webapp_findings.txt
```

---

## Caveats

- **Authorization required.** Only enumerate organizations you are authorized to test. Although unauthenticated, the DNS/HTTP probes are attributable to your IP and accessing/downloading data from an "open" bucket may exceed authorization even if the bucket is misconfigured — confirm scope before reading contents.
- **Keyword quality drives results.** Output is only as good as the keywords/mutations — supply the company name, brands, product names, acronyms, and common abbreviations; sparse output usually means too few keyword variants, not absence of assets.
- **"OPEN" is the finding.** A discovered-but-protected resource confirms ownership; a publicly readable one is the high-priority result — but validate access carefully and within scope.
- **Rate limiting / blocking.** High thread counts and large wordlists generate heavy DNS/HTTP traffic; providers or intermediate networks may throttle you. Dial `-t` to a sane value.
- **Not a packaged binary.** It runs from the cloned repo (`git clone … && pip3 install -r requirements.txt`); invoke `python3 cloud_enum.py` from that directory.
- **Snapshot in time.** Results reflect the moment of the scan — buckets can be created/locked down later; re-run to confirm.
