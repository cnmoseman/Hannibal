#!/usr/bin/env python3
"""Import a curated subset of PayloadsAllTheThings (PATT) into Hannibal.

PATT is MIT-licensed (Copyright (c) 2019 Swissky). This script is a repeatable,
attributed importer — it does NOT vendor the whole repo. For each selected web-app
vulnerability category it:

  1. converts the category README.md into a Hannibal skill
     (skills/patt-<slug>/SKILL.md) with generated YAML frontmatter, and
  2. copies the category's Intruder/*.txt payload files into
     wordlists/payloadsallthethings/<slug>/ as fuzzing wordlists.

Images/ and Burp-specific config are intentionally skipped. A NOTICE + the upstream
MIT LICENSE are written into wordlists/payloadsallthethings/.

Usage:
    python3 scripts/import_patt.py /path/to/cloned/PayloadsAllTheThings
    # then: python3 scripts/reindex_skills.py

Re-runnable: regenerates the skill files and re-copies wordlists (overwrites).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO / "skills"
WORDLISTS_DIR = REPO / "wordlists" / "payloadsallthethings"

# Curated high-value web-app categories: PATT dir name -> (slug, trigger keywords,
# ATT&CK technique ids). Only categories present in the clone are imported.
CATEGORIES: dict[str, tuple[str, str, list[str]]] = {
    "SQL Injection": ("sql-injection", "sqli, union-based, blind, error-based, database injection", ["T1190"]),
    "XSS Injection": ("xss", "cross-site scripting, reflected, stored, DOM XSS, filter bypass", ["T1190", "T1059.007"]),
    "Server Side Template Injection": ("ssti", "SSTI, template engine, Jinja2, Twig, Freemarker, RCE via template", ["T1190"]),
    "Server Side Request Forgery": ("ssrf", "SSRF, internal service access, cloud metadata, blind SSRF", ["T1190"]),
    "Command Injection": ("command-injection", "OS command injection, RCE, shell metacharacters", ["T1190", "T1059"]),
    "XXE Injection": ("xxe", "XML external entity, file read via XML, XXE OOB", ["T1190"]),
    "File Inclusion": ("file-inclusion", "LFI, RFI, local/remote file inclusion, log poisoning, php wrappers", ["T1190"]),
    "Directory Traversal": ("directory-traversal", "path traversal, ../, arbitrary file read, encoding bypass", ["T1190", "T1083"]),
    "Insecure Deserialization": ("insecure-deserialization", "deserialization RCE, gadget chains, ysoserial, pickle", ["T1190"]),
    "NoSQL Injection": ("nosql-injection", "NoSQL injection, MongoDB operator injection, auth bypass", ["T1190"]),
    "LDAP Injection": ("ldap-injection", "LDAP injection, filter injection, auth bypass", ["T1190"]),
    "Open Redirect": ("open-redirect", "open redirect, unvalidated redirect, url redirection", ["T1190"]),
    "CRLF Injection": ("crlf-injection", "CRLF, HTTP response splitting, header injection", ["T1190"]),
    "CORS Misconfiguration": ("cors-misconfiguration", "CORS, permissive origin, credential theft via CORS", ["T1190"]),
    "JSON Web Token": ("jwt", "JWT, alg none, key confusion, weak secret, token forgery", ["T1190", "T1552"]),
    "GraphQL Injection": ("graphql-injection", "GraphQL, introspection, batching, injection", ["T1190"]),
    "Upload Insecure Files": ("file-upload", "file upload bypass, web shell upload, content-type bypass", ["T1190", "T1505.003"]),
}

SKILL_FRONTMATTER = """---
name: patt-{slug}
description: Use this skill for {title} testing and exploitation on AUTHORIZED web-application
  engagements — detection, payloads, methodology and filter/WAF bypasses for {title}. Trigger on
  phrases like "{title}", {keywords}, or any request to test/exploit {title}. Sourced from
  PayloadsAllTheThings (MIT, Swissky). Payloads for authorized testing only.
domain: cybersecurity
subdomain: web-app-exploitation
tags:
- web-app
- exploitation
- payloads
- {slug}
- payloadsallthethings
version: '1.0'
author: Swissky (PayloadsAllTheThings, MIT)
license: MIT
source: https://github.com/swisskyrepo/PayloadsAllTheThings
mitre_attack:
{attack_block}
---

<!-- Imported from PayloadsAllTheThings (https://github.com/swisskyrepo/PayloadsAllTheThings),
     MIT License, Copyright (c) 2019 Swissky. For authorized security testing only. -->

"""


def _attack_block(ids: list[str]) -> str:
    return "\n".join(f"- {i}" for i in ids)


def import_category(patt: Path, dirname: str, slug: str, keywords: str,
                    attack: list[str]) -> tuple[bool, int]:
    src = patt / dirname
    readme = src / "README.md"
    if not readme.is_file():
        return False, 0

    title = dirname
    body = readme.read_text(encoding="utf-8", errors="replace")
    front = SKILL_FRONTMATTER.format(
        slug=slug, title=title, keywords=keywords, attack_block=_attack_block(attack),
    )
    skill_dir = SKILLS_DIR / f"patt-{slug}"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(front + body, encoding="utf-8")

    # Intruder payload files -> wordlists (skip if the category has none).
    copied = 0
    intruder = src / "Intruder"
    if intruder.is_dir():
        dest = WORDLISTS_DIR / slug
        dest.mkdir(parents=True, exist_ok=True)
        for f in sorted(intruder.glob("*.txt")):
            shutil.copy2(f, dest / f.name)
            copied += 1
    return True, copied


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    patt = Path(sys.argv[1]).resolve()
    if not patt.is_dir():
        print(f"error: {patt} is not a directory")
        return 2

    WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
    # Carry the upstream MIT license + a NOTICE alongside the wordlists.
    for lic in ("LICENSE.md", "LICENSE"):
        if (patt / lic).is_file():
            shutil.copy2(patt / lic, WORDLISTS_DIR / "LICENSE")
            break
    (WORDLISTS_DIR / "NOTICE.md").write_text(
        "# PayloadsAllTheThings — imported subset\n\n"
        "Wordlists and the companion `patt-*` skills are imported from "
        "PayloadsAllTheThings (https://github.com/swisskyrepo/PayloadsAllTheThings), "
        "MIT License, Copyright (c) 2019 Swissky. See LICENSE in this directory.\n\n"
        "For authorized security testing only.\n",
        encoding="utf-8",
    )

    skills = 0
    files = 0
    missing = []
    for dirname, (slug, keywords, attack) in CATEGORIES.items():
        ok, copied = import_category(patt, dirname, slug, keywords, attack)
        if ok:
            skills += 1
            files += copied
            print(f"  [+] {dirname:32s} -> skills/patt-{slug}/  (+{copied} wordlists)")
        else:
            missing.append(dirname)
    if missing:
        print(f"  (skipped, not found in clone: {', '.join(missing)})")
    print(f"\nImported {skills} skills, {files} wordlist files. "
          f"Next: python3 scripts/reindex_skills.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
