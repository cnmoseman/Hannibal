"""Cloud / object-storage exposure discovery (S3Scanner + cloud-enum).

Passive: every pass talks only to the cloud providers' own storage/app APIs
(AWS, GCP, Azure, and S3-compatible namespaces) — it never connects to the
target's own infrastructure.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile

from src.osint import audit_exec

from ._common import _host_of

# Common bucket-name affixes used by orgs for S3/cloud storage. Applied to the
# domain's base label (and the dotless host) to build a candidate list. Passive:
# S3Scanner only probes bucket existence + ACLs, it never touches the target site.
_S3_AFFIXES = (
    "", "-prod", "-dev", "-staging", "-test", "-backup", "-backups", "-assets",
    "-static", "-media", "-images", "-data", "-files", "-public", "-private",
    "-uploads", "-logs", "-cdn", "-app", "-www",
)


def _s3_candidates(target: str) -> list[str]:
    """Derive candidate bucket names from a target domain (e.g. acme.com →
    acme, acmecom, acme-prod, acme-backup, …). Names are normalised to the S3
    charset (lowercase, [a-z0-9.-], 3-63 chars)."""
    host = _host_of(target)
    if host.startswith("www."):
        host = host[4:]
    base = host.split(".")[0]
    dotless = host.replace(".", "")
    roots = {r for r in (base, dotless) if r}
    cands: set[str] = set()
    for root in roots:
        for affix in _S3_AFFIXES:
            cands.add(root + affix)
        cands.add("www-" + root)
    valid = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    return sorted(c for c in cands if 3 <= len(c) <= 63 and valid.match(c))


def _s3_perm(b: dict, key: str) -> bool:
    """S3Scanner encodes ACL grants as uint8: 1=allowed, 0=denied, 2=unknown."""
    return b.get(key) == 1


# Providers S3Scanner can sweep. AWS + GCP are the named targets; the rest are
# S3-compatible namespaces it also understands. NOTE: Azure Blob Storage is NOT
# S3-compatible, so S3Scanner cannot enumerate it — Azure coverage needs cloud-enum.
# Every pass talks only to the cloud provider's storage API, never to the target's
# own infrastructure.
_S3_PROVIDERS = ("aws", "gcp", "digitalocean", "dreamhost", "linode")


def _s3_parse_buckets(out: bytes, provider: str) -> list[dict]:
    """Parse S3Scanner JSONL stdout into bucket dicts tagged with `provider`.
    Keeps only buckets that exist and maps ACL grants to a compact vocabulary
    the UI + report render ('public-*' = AllUsers/anyone, 'auth-read' =
    AuthenticatedUsers/any cloud account). Permission order = worst-first."""
    buckets: list[dict] = []
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            b = json.loads(line).get("bucket") or {}
        except Exception:
            continue
        if not isinstance(b, dict) or b.get("exists") != 1:
            continue
        perms: list[str] = []
        if _s3_perm(b, "perm_all_users_write"):
            perms.append("public-write")
        if _s3_perm(b, "perm_all_users_full_control") or _s3_perm(b, "perm_auth_users_full_control"):
            perms.append("full-control")
        if _s3_perm(b, "perm_all_users_read"):
            perms.append("public-read")
        if _s3_perm(b, "perm_auth_users_read") or _s3_perm(b, "perm_auth_users_write"):
            perms.append("auth-read")
        # "open" = exposed to the public (AllUsers) or world-writable / world-full-control.
        is_open = any(p in ("public-read", "public-write", "full-control") for p in perms)
        buckets.append({
            "name": str(b.get("name", "")),
            "provider": provider,
            "region": str(b.get("region", "") or ""),
            "permissions": perms,
            "open": is_open,
        })
    return buckets


async def _s3_run_provider(binary: str, provider: str, tmp_path: str) -> tuple[list[dict], str]:
    """Run one S3Scanner pass for `provider` over the candidate bucket-file.
    Returns (buckets, error); error is "" on success. Never raises — a failed
    provider must not sink the whole sweep."""
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-bucket-file", tmp_path, "-json", "-threads", "8", "-provider", provider,
            timeout=90,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return [], f"{provider} timed out"
    except Exception as exc:
        return [], f"{provider}: {str(exc)[:100]}"
    return _s3_parse_buckets(out, provider), ""


async def s3scanner_scan(target: str) -> dict:
    """Open cloud-storage discovery via S3Scanner across every supported provider
    (AWS, GCP, and S3-compatible namespaces) in parallel. Generates candidate
    bucket names from the target domain and probes each for existence + public/auth
    ACL grants (read/write/full-control). It only checks bucket metadata + ACLs on
    the cloud provider's own API — it never connects to the target's own
    infrastructure.

    Returns existing buckets (each tagged with its `provider`) and their exposure;
    `open_count` counts those granting access to public ('AllUsers') or any-account
    ('AuthenticatedUsers') principals — the real findings."""
    binary = shutil.which("s3scanner")
    if not binary:
        return {"installed": False, "buckets": [], "candidates_scanned": 0, "open_count": 0}

    candidates = _s3_candidates(target)
    if not candidates:
        return {"installed": True, "buckets": [], "candidates_scanned": 0, "open_count": 0}

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(candidates) + "\n")
            tmp_path = fh.name
        # Sweep every provider in parallel; each pass is independently capped/guarded.
        passes = await asyncio.gather(
            *(_s3_run_provider(binary, p, tmp_path) for p in _S3_PROVIDERS)
        )
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    buckets: list[dict] = []
    errors: list[str] = []
    seen: set[tuple] = set()
    for bks, err in passes:
        if err:
            errors.append(err)
        for b in bks:
            key = (b["provider"], b["name"])
            if key in seen:
                continue
            seen.add(key)
            buckets.append(b)

    # Worst-exposed first: write > full-control > public-read > auth-read > locked.
    _rank = {"public-write": 4, "full-control": 3, "public-read": 2, "auth-read": 1}
    def _sev(x: dict) -> int:
        return max((_rank.get(p, 0) for p in x["permissions"]), default=0)
    buckets.sort(key=lambda x: (-_sev(x), x["provider"], x["name"]))
    open_count = sum(1 for x in buckets if x["open"])

    result = {"installed": True, "buckets": buckets,
              "candidates_scanned": len(candidates), "open_count": open_count}
    # Only surface an error when EVERY provider pass failed and nothing was found
    # (partial failures are normal — a provider may be unreachable).
    if errors and len(errors) == len(_S3_PROVIDERS) and not buckets:
        result["error"] = errors[0]
    return result


# ── Multi-cloud asset exposure (cloud-enum) ──────────────────────────────────
# cloud-enum brute-forces AWS + Azure + GCP namespaces for a keyword — crucially
# it covers AZURE (Blob/Files/Vaults/Web Apps), which S3Scanner structurally
# cannot. Keyless. We bound runtime with a small custom mutation list (-m) and a
# hard timeout; cloud-enum appends to its JSON logfile as it goes, so a timeout
# still yields partial findings. Like S3Scanner it only touches the cloud
# providers' own APIs, never the target's infrastructure.
_CLOUD_ENUM_MUTATIONS = (
    "prod", "dev", "staging", "test", "backup", "backups", "assets", "static",
    "media", "images", "data", "files", "public", "private", "uploads", "logs",
    "cdn", "app", "www",
)


def _cloud_enum_keyword(target: str) -> str:
    """Derive a single safe keyword (the registrable label) for cloud-enum, which
    does its own mutation. Validated charset so it can't inject CLI args."""
    host = _host_of(target)
    if host.startswith("www."):
        host = host[4:]
    base = host.split(".")[0]
    return base if re.match(r"^[a-z0-9][a-z0-9-]{0,39}$", base) else ""


def _cloud_enum_parse(text: str) -> tuple[list[dict], int]:
    """Parse cloud-enum's JSON logfile (one object per line, '#'-prefixed header
    lines skipped) into deduped findings. Each line: {platform, msg, target,
    access}. 'public'/'open' access (or msg) = the real exposure finding."""
    findings: list[dict] = []
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        url = str(o.get("target") or "")
        if not url or url in seen:
            continue
        seen.add(url)
        access = str(o.get("access") or "").lower()
        msg = str(o.get("msg") or "")
        is_open = (access in ("public", "open")
                   or "open" in msg.lower() or "public" in msg.lower())
        findings.append({
            "platform": str(o.get("platform") or ""),
            "type": msg,
            "url": url,
            "access": "public" if is_open else (access or "protected"),
        })
    open_count = sum(1 for f in findings if f["access"] == "public")
    return findings, open_count


async def cloud_enum_scan(target: str) -> dict:
    """Multi-cloud (AWS + Azure + GCP) asset exposure discovery via cloud-enum.
    Brute-forces storage/app/vault namespaces from the target's keyword across a
    bounded mutation list. Returns discovered cloud assets and their access;
    `open_count` counts publicly-accessible ones — the real findings."""
    binary = shutil.which("cloud_enum")
    if not binary:
        return {"installed": False, "findings": [], "open_count": 0, "keyword": ""}

    keyword = _cloud_enum_keyword(target)
    if not keyword:
        return {"installed": True, "findings": [], "open_count": 0, "keyword": ""}

    mut_path = log_path = ""
    err = None
    text = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as mf:
            mf.write("\n".join(_CLOUD_ENUM_MUTATIONS) + "\n")
            mut_path = mf.name
        fd, log_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            await audit_exec.run_with_timeout(
                binary, "-k", keyword, "-m", mut_path, "-t", "10", "-f", "json", "-l", log_path,
                timeout=240,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
        except asyncio.TimeoutError:
            # Partial logfile is still parsed below — cloud-enum appends as it finds.
            pass
        try:
            with open(log_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            pass
    except Exception as exc:
        err = str(exc)[:120]
    finally:
        for p in (mut_path, log_path):
            if p:
                try:
                    os.unlink(p)
                except OSError:
                    pass

    if err:
        return {"installed": True, "error": err, "findings": [], "open_count": 0, "keyword": keyword}
    findings, open_count = _cloud_enum_parse(text)
    return {"installed": True, "keyword": keyword, "findings": findings, "open_count": open_count}
