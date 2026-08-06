#!/usr/bin/env python3
"""Resync skills/index.json flat-tool summaries from the .md files on disk.

Mirrors the logic from import_skills.index_flat_tool_skills(): take the first
non-heading, non-fence, non-list line of the .md as the summary.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
FENCE = "```"


def first_prose(md_path: Path) -> str:
    for line in md_path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("---") or s.startswith("|"):
            continue
        if s.startswith(FENCE) or s.startswith("-") or s.startswith("*"):
            continue
        return s[:200]
    return ""


def main() -> None:
    idx_path = SKILLS / "index.json"
    idx = json.loads(idx_path.read_text(encoding="utf-8"))

    updated = 0
    for s in idx["skills"]:
        path = s.get("path", "")
        if not path.endswith(".md") or "/SKILL.md" in path:
            continue
        p = ROOT / path
        if not p.exists():
            continue
        new_summary = first_prose(p)
        if new_summary and new_summary != s.get("summary"):
            s["summary"] = new_summary
            updated += 1

    idx_path.write_text(json.dumps(idx, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Updated {updated} flat-tool summaries from .md content")


if __name__ == "__main__":
    main()
