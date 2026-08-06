---
name: s3scanner
description: Use this skill whenever a task involves finding open, public, or misconfigured cloud-storage buckets — AWS S3 and S3-compatible providers (GCP, DigitalOcean Spaces, Linode, Scaleway, DreamHost). Trigger on phrases like "open S3 bucket", "public bucket", "find buckets", "exposed cloud storage", "bucket enumeration", "leaky bucket", "misconfigured S3", "check bucket permissions/ACL", "cloud storage recon", or any mention of s3scanner directly — even when the user doesn't name the tool but the task is discovering exposed object storage for a target organization. S3Scanner probes bucket existence and ACL grants (public read/write, full-control, any-AWS-account access) without needing AWS credentials.
---

# S3Scanner

## What It Is

S3Scanner (sa7mon) is a fast, **keyless** scanner that finds open/exposed cloud-storage buckets and reports their permissions. Given a bucket name (or a file of candidate names) it determines whether the bucket **exists**, what **region** it lives in, and which **ACL grants** are set — for both the public `AllUsers` group (anyone on the internet) and the `AuthenticatedUsers` group (any AWS account). Written in Go; supports AWS S3 and S3-compatible providers (GCP, DigitalOcean Spaces, Linode, Scaleway, DreamHost, and custom endpoints).

**Check installed:** `s3scanner -version` (or `which s3scanner`)
**No root, no AWS keys required** for public ACL checks. Passive recon — it only touches bucket metadata/ACLs, never the target's own web infrastructure.

---

## How It Works

1. **Bucket resolution** — for each candidate name, S3Scanner checks whether the bucket exists and (via a redirect/region probe) which region it is in.
2. **ACL grant check** — reads the bucket ACL and records, per permission, whether the public (`AllUsers`) and any-AWS-account (`AuthenticatedUsers`) groups are granted Read, Write, Read-ACP, Write-ACP, or Full-Control. Values are `1` (allowed), `0` (denied), `2` (unknown).
3. **(Optional) object enumeration** — `-enumerate` lists the objects inside a readable bucket.
4. **Output** — human-readable console (default) or **JSON-lines** (`-json`), one object per line, ideal for parsing. Results can also be persisted to PostgreSQL (`-db`).

A bucket that **exists** confirms the org uses that name; a bucket with any `perm_all_users_*` grant is a **public-exposure finding** (data disclosure, or worse, world-writable defacement/supply-chain risk).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess arg-list — `s3scanner -bucket-file <candidates> -json -threads 8` (never `shell=True`).
- **Privileges:** none. Passive; safe in the OSINT/recon phase (tier 1, stage `recon`).
- **Used in the passive OSINT scan** via `src/osint/passive.py::s3scanner_scan()` — it **auto-generates candidate bucket names** from the target domain (e.g. `acme.com` → `acme`, `acmecom`, `acme-prod`, `acme-backup`, `acme-assets`, `acme-static`, …), validates each against the S3 naming charset, writes them to a temp file, runs s3scanner, and keeps only buckets that **exist**. Degrades gracefully (`installed: false`) if the binary is missing.
- **Output shape** (per bucket): `{name, provider, region, permissions: [...], open}` where `permissions` is a subset of `public-read`, `public-write`, `auth-read`, `full-control`, and `open` is true when the bucket is publicly exposed. Top-level: `candidates_scanned`, `open_count`, `buckets`.
- **Always parse `-json`** (JSON-lines, `.bucket.{name,region,exists,perm_*}`) rather than scraping the console.
- **Timeouts:** ~25 candidate names resolve in seconds; cap with a subprocess timeout (Hannibal uses 90s) to prevent agent hang.
- **Chain output to:** `s3scanner -enumerate` (list objects in an open bucket), then download/inspect for secrets; feed discovered subdomains/org names back as additional candidate prefixes.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Check one known bucket | `s3scanner -bucket <name>` |
| Scan many candidate names | `s3scanner -bucket-file <file> -json -threads 8` |
| List objects in an open bucket | `s3scanner -bucket <name> -enumerate` |
| Non-AWS provider (Spaces, etc.) | add `-provider <name>` |
| Machine-readable output | add `-json` (one object per line) |
| Persist results | add `-db` (PostgreSQL) |
| Faster wide sweep | raise `-threads` |

---

## Common Commands

```bash
# Single known bucket
s3scanner -bucket flaws.cloud

# Many candidate names, JSON for parsing
s3scanner -bucket-file candidates.txt -json -threads 8

# Keep only buckets that exist, print name + region
s3scanner -bucket-file candidates.txt -json | jq -r '. | select(.bucket.exists==1) | [.bucket.name, .bucket.region] | join(" - ")'

# Enumerate objects in a readable bucket
s3scanner -bucket open-bucket -enumerate

# DigitalOcean Spaces instead of AWS
s3scanner -bucket-file candidates.txt -provider digitalocean -json
```

---

## Output Parsing

**JSON-lines (`-json`, preferred for agents):** one JSON object per line, wrapping a `bucket` object.

```python
import json
open_buckets = []
for line in proc_stdout.splitlines():
    line = line.strip()
    if not line.startswith("{"):
        continue
    b = json.loads(line).get("bucket") or {}
    if b.get("exists") != 1:               # 1 = exists, 0 = does not
        continue
    public_read  = b.get("perm_all_users_read")  == 1
    public_write = b.get("perm_all_users_write") == 1   # world-writable = critical
    open_buckets.append({"name": b.get("name"), "region": b.get("region"),
                         "public_read": public_read, "public_write": public_write})
```

Permission keys: `perm_all_users_{read,write,read_acl,write_acl,full_control}` and `perm_auth_users_{read,write,read_acl,write_acl,full_control}`. Each is `1` allowed / `0` denied / `2` unknown.

---

## Caveats

- **Authorization is required.** Only scan buckets belonging to organizations you are authorized to test. Candidate-name guessing can probe third-party buckets — keep the name list scoped to the engagement target.
- **Reading/enumerating an exposed bucket may still be sensitive.** Existence + ACL checks are low-touch, but `-enumerate` and object downloads access actual data — confirm it is in scope before pulling contents.
- **Name guessing is heuristic.** Orgs use unpredictable bucket names; a clean result is not proof of "no buckets," only that the guessed names did not resolve. Augment with names seen in JS/HTML, DNS (CNAMEs to `*.s3.amazonaws.com`), and CT logs.
- **`AuthenticatedUsers` ≠ public.** An `auth-read` grant exposes the bucket to *any* AWS account (still a real finding), but is distinct from `AllUsers` (the whole internet). Hannibal counts only the latter as `open`.
- **Provider matters.** Default is AWS; use `-provider` for S3-compatible services or the existence/region probe will be wrong.
- **Rate limits / throttling.** Large candidate sweeps against a provider can be throttled; tune `-threads` and spread runs.
