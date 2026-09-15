"""Sensitive-information scanner — reimplemented from leebaird/discover's
dev-sensitive-scanner.sh (MIT) as a native, testable module.

Greps a target for exposed secrets and PII using a curated pattern set (API keys, cloud
keys, private keys, JWTs, DB connection strings, bearer tokens, plus CC/SSN PII). Two
modes, chosen by the target:
  • a URL  → fetch the page body + /robots.txt, scan the text, and flag sensitive
    Disallow paths (read-only GETs only);
  • a path → walk the directory tree and scan readable text files.

Matched secrets are REDACTED in output (never printed in full). Invoked by the autopilot
as ``hannibal-secretscan <url-or-path>``.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional
from urllib.parse import urljoin

from src.osint import http_client
from src.common.redact import redact

# category -> compiled pattern. Ordered most-specific first so a JWT isn't also a "token=".
SECRET_PATTERNS: list[tuple[str, "re.Pattern[str]"]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    # Modern prefixed credential formats. All carry a distinctive, unambiguous prefix so they
    # cannot false-match ordinary markup/CSS/data-URIs, and all are HTML-safe (see secrets_scan).
    ("github_token", re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[0-9A-Za-z]{36}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b")),
    # Anthropic MUST precede the generic OpenAI `sk-` shape so `sk-ant-…` is masked as itself.
    ("anthropic_key", re.compile(r"\bsk-ant-[0-9A-Za-z_-]{20,}")),
    # Stripe uses an underscore after `sk`/`rk`; OpenAI uses a dash — the two never collide.
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z_-]{20,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("db_connection_string",
     re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|sqlserver)://[^\s\"'<>]+")),
    ("bearer_token", re.compile(r"\bbearer\s+[A-Za-z0-9._\-]{16,}", re.I)),
    ("generic_secret", re.compile(
        r"(?i)(?:api[_-]?key|api[_-]?token|secret|client[_-]?secret|access[_-]?token|"
        r"auth[_-]?token|password|passwd)['\"]?\s*[:=]\s*['\"][0-9A-Za-z\-_./+]{12,}['\"]")),
    ("credit_card", re.compile(r"\b[4-5][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}\b")),
    ("ssn", re.compile(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b")),
]

_ROBOTS_SENSITIVE = re.compile(
    r"(admin|backup|config|db|database|auth|password|user|login|private|secret|key|"
    r"internal|api|token|\.git|\.env|staging|test)", re.I)

# Dirs that are noise / huge — skipped in directory mode.
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
              ".next", ".cache", "vendor", ".idea", ".vscode"}
_MAX_FILE_BYTES = 1_000_000
_MAX_FILES = 5000


def redact_text(text: str) -> str:
    """Mask every secret-looking token in free text, leaving the rest intact.

    A boundary redactor: run this over any tool's raw stdout before it can be copied
    into a persisted/synced finding, so a live secret scanner's output (or any tool that
    happens to print a key) never propagates a raw credential downstream. Each match is
    replaced by its ``redact()`` form; already-redacted text won't re-match."""
    if not text:
        return text
    out = text
    for _category, pattern in SECRET_PATTERNS:
        out = pattern.sub(lambda m: redact(m.group(0)), out)
    return out


@dataclass(frozen=True)
class Finding:
    category: str
    sample: str       # redacted
    location: str     # url / file path


@dataclass
class SecretScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)  # from robots.txt (url mode)

    def finding_count(self) -> int:
        return len(self.findings) + len(self.sensitive_paths)

    def summary(self) -> str:
        if self.finding_count() == 0:
            return f"[SECRETS] {self.target} — no exposed secrets or sensitive paths found"
        lines = [f"[SECRETS] {self.target} — {self.finding_count()} finding(s):"]
        by_cat: dict[str, list[Finding]] = {}
        for f in self.findings:
            by_cat.setdefault(f.category, []).append(f)
        for cat in sorted(by_cat):
            items = by_cat[cat]
            shown = ", ".join(f"{f.sample} @ {f.location}" for f in items[:5])
            more = f" (+{len(items) - 5} more)" if len(items) > 5 else ""
            lines.append(f"  {cat} [{len(items)}]: {shown}{more}")
        for p in self.sensitive_paths[:15]:
            lines.append(f"  robots-disallow (sensitive): {p}")
        return "\n".join(lines)


def scan_text(text: str, location: str = "") -> list[Finding]:
    """Apply every secret pattern to `text`; return redacted, de-duplicated findings."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for category, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text or ""):
            raw = m.group(0)
            key = (category, raw)
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(category=category, sample=redact(raw), location=location))
    return out


def robots_sensitive_paths(robots_text: str) -> list[str]:
    """Disallow paths whose name hints at something sensitive."""
    paths: list[str] = []
    for line in (robots_text or "").splitlines():
        line = line.strip()
        if line.lower().startswith("disallow:"):
            path = line.split(":", 1)[1].strip()
            if path and path != "/" and _ROBOTS_SENSITIVE.search(path):
                paths.append(path)
    return paths


# ── URL mode ────────────────────────────────────────────────────────────────────────

UrlRequest = Callable[[str], Awaitable[tuple[int, str]]]  # url -> (status, body)


async def _default_get(url: str) -> tuple[int, str]:
    async with http_client.async_client(follow_redirects=True) as client:
        r = await client.get(url)
        return r.status_code, r.text[:200000]


async def scan_url(url: str, *, request: Optional[UrlRequest] = None) -> SecretScanResult:
    req = request or _default_get
    res = SecretScanResult(target=url)
    try:
        _, body = await req(url)
        res.findings.extend(scan_text(body, url))
    except Exception:
        pass
    robots = urljoin(url, "/robots.txt")
    try:
        status, rtext = await req(robots)
        if status == 200:
            res.findings.extend(scan_text(rtext, robots))
            res.sensitive_paths.extend(robots_sensitive_paths(rtext))
    except Exception:
        pass
    return res


# ── directory mode ────────────────────────────────────────────────────────────────────

def scan_dir(root: str) -> SecretScanResult:
    res = SecretScanResult(target=root)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            if count >= _MAX_FILES:
                return res
            fp = os.path.join(dirpath, name)
            try:
                if os.path.getsize(fp) > _MAX_FILE_BYTES:
                    continue
                with open(fp, "r", encoding="utf-8", errors="strict") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                continue  # unreadable or binary
            count += 1
            res.findings.extend(scan_text(text, os.path.relpath(fp, root)))
    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-secretscan",
        description="Scan a URL (page + robots.txt) or a directory for exposed secrets/PII.")
    ap.add_argument("target", help="a URL (http/https) or a filesystem path")
    args = ap.parse_args(argv)
    target = args.target
    try:
        if "://" in target or target.lower().startswith(("http",)):
            url = target if "://" in target else "http://" + target
            res = asyncio.run(scan_url(url))
        else:
            if not os.path.exists(target):
                print(f"[SECRETS] path not found: {target}", file=sys.stderr)
                return 1
            res = scan_dir(target)
    except Exception as exc:  # noqa: BLE001 — CLI fails soft
        print(f"[SECRETS] error scanning {target}: {exc}", file=sys.stderr)
        return 1
    print(res.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
