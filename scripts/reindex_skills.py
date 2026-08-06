#!/usr/bin/env python3
"""Reindex the skills/ library — NON-DESTRUCTIVE.

Rebuilds `skills/index.json` and `skills/INDEX.md` from whatever is actually
on disk, so the registry (and Hannibal's command generation) can see it:

  - Flat tool docs:   skills/<tool>.md        -> one "tool skill" entry
  - Folder skills:     skills/<name>/SKILL.md  -> one "folder skill" entry

Unlike scripts/regen_tool_skills.py, this NEVER writes or overwrites any .md
file. Drop a new `skills/<tool>.md` in, run this, and it gets indexed.

Rich metadata (ATT&CK techniques/tactics, keywords) is carried over from the
existing index.json for entries that still exist; for new drop-ins it is
derived from the file itself (a `## ATT&CK` section in flat docs, or YAML
frontmatter in folder SKILL.md files).

Usage:
    python3 scripts/reindex_skills.py
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None  # frontmatter parsing degrades gracefully

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
TOOLS = ROOT / "tools"

RESERVED_MD = {"README.md", "INDEX.md"}
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


def kebab(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower().strip()).strip("-")


def first_prose_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "```", "|", "-", "*", ">")):
            continue
        return s[:200]
    return ""


def techniques_from_body(text: str) -> list[str]:
    """Collect ATT&CK IDs from an explicit techniques section, else whole body."""
    m = re.search(r"##\s*ATT&CK[^\n]*\n(.*?)(?:\n##\s|\Z)", text, re.DOTALL | re.IGNORECASE)
    scope = m.group(1) if m else text
    return sorted(set(TECH_RE.findall(scope)))


_DESC_RE = re.compile(r"^description:\s*(.+?)\s*$", re.M)
_NAME_RE = re.compile(r"^name:\s*(.+?)\s*$", re.M)


def parse_frontmatter(text: str) -> dict:
    """Return the frontmatter dict of a markdown doc, or {} if none.

    Robust to YAML parse failures: our `description:` lines often contain a
    ``: `` (e.g. "(note: gobuster …)") which breaks an unquoted YAML scalar and
    would silently drop the field — so we regex-recover `name`/`description`
    when the YAML load fails or omits them.
    """
    m = FM_RE.match(text)
    if not m:
        return {}
    raw = m.group(1)
    data: dict = {}
    if yaml is not None:
        try:
            loaded = yaml.safe_load(raw)
            if isinstance(loaded, dict):
                data = loaded
        except yaml.YAMLError:
            data = {}
    if not str(data.get("description", "")).strip():
        dm = _DESC_RE.search(raw)
        if dm:
            data["description"] = dm.group(1).strip().strip("\"'")
    if not str(data.get("name", "")).strip():
        nm = _NAME_RE.search(raw)
        if nm:
            data["name"] = nm.group(1).strip().strip("\"'")
    return data


# Boilerplate that appears in every routing `description:` — carries no signal.
_STOPWORDS = {
    "use", "this", "skill", "whenever", "task", "tasks", "involves", "involving",
    "trigger", "triggers", "phrases", "phrase", "like", "mention", "mentions",
    "directly", "any", "even", "user", "users", "doesn", "name", "names",
    "explicitly", "the", "and", "for", "with", "via", "into", "from", "that",
    "when", "where", "which", "what", "your", "you", "are", "its", "it's",
    "out", "off", "etc", "e.g", "i.e", "real", "their", "them", "they",
    "needs", "need", "want", "wants", "doing", "does", "don't", "isn't",
    "a", "an", "of", "to", "in", "on", "or", "is", "be", "as", "by", "at",
}
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9+.\-]{1,}")


def keywords_from_description(desc: str) -> list[str]:
    """Tokenize a routing description into distinctive search keywords.

    Strips boilerplate and short tokens so the curated trigger phrases in
    each doc's frontmatter actually drive registry search/ranking.
    """
    seen: list[str] = []
    for raw in _WORD_RE.findall((desc or "").lower()):
        raw = raw.strip(".-")
        # Emit the token AND its hyphen parts so "brute-force" also matches the
        # query words "brute" and "force" (search tokenizes on whitespace).
        pieces = [raw] + (raw.split("-") if "-" in raw else [])
        for tok in pieces:
            if len(tok) < 3 or tok in _STOPWORDS or tok in seen:
                continue
            seen.append(tok)
    return seen


def _dedupe(items: list[str]) -> list[str]:
    """Order-preserving dedupe of non-empty, lowercased tokens."""
    return list(dict.fromkeys(i for i in (s.lower() for s in items) if i))


def load_known_tool_ids() -> set[str]:
    ids = set()
    if TOOLS.exists():
        for yml in TOOLS.glob("*.yaml"):
            ids.add(kebab(yml.stem))
    for md in SKILLS.glob("*.md"):
        if md.name not in RESERVED_MD:
            ids.add(kebab(md.stem))
    return ids


def main() -> None:
    # Carry-over metadata from the current index (id -> entry)
    prev: dict[str, dict] = {}
    idx_path = SKILLS / "index.json"
    if idx_path.exists():
        try:
            for s in json.loads(idx_path.read_text(encoding="utf-8")).get("skills", []):
                if "id" in s:
                    prev[s["id"]] = s
        except (OSError, json.JSONDecodeError):
            pass

    known_tools = load_known_tool_ids()
    skills: list[dict] = []

    # ---- Flat tool docs: skills/<tool>.md ---------------------------------
    for md in sorted(SKILLS.glob("*.md")):
        if md.name in RESERVED_MD:
            continue
        tool = md.stem
        tid = kebab(tool)
        text = md.read_text(encoding="utf-8", errors="replace")
        old = prev.get(tid, {})
        fm = parse_frontmatter(text)
        desc = re.sub(r"\s+", " ", str(fm.get("description") or "")).strip()
        techs = old.get("attack_techniques") or techniques_from_body(text)
        # Keywords driven by the curated frontmatter description (routing
        # signal), seeded with the tool name. Derived fresh each run.
        kw = [tool, tid, "tool"] + keywords_from_description(desc)
        skills.append({
            "id": tid,
            "name": tool,
            "path": f"skills/{md.name}",
            "summary": desc[:300] or old.get("summary") or first_prose_line(text) or f"Reference doc for {tool}.",
            "attack_techniques": sorted(techs),
            "attack_tactics": old.get("attack_tactics", []),
            "keywords": _dedupe(kw)[:40],
            "tools": [tid],
            "difficulty": old.get("difficulty", "intermediate"),
        })

    # ---- Folder skills: skills/<name>/SKILL.md ----------------------------
    for sub in sorted(p for p in SKILLS.iterdir() if p.is_dir()):
        skill_md = sub / "SKILL.md"
        if not skill_md.exists():
            continue
        sid = kebab(sub.name)
        text = skill_md.read_text(encoding="utf-8", errors="replace")
        m = FM_RE.match(text)
        fm = parse_frontmatter(text)
        body = text[m.end():] if m else text
        old = prev.get(sid, {})

        desc = re.sub(r"\s+", " ", str(fm.get("description") or "")).strip()
        summary = old.get("summary") or desc[:300] or first_prose_line(body) or f"Skill: {sub.name}."
        tags = [str(t).lower() for t in (fm.get("tags") or [])]
        tool_ids = sorted({kebab(t) for t in tags if kebab(t) in known_tools}
                          or [t for t in old.get("tools", []) if t in known_tools])
        # Preserve import-derived keywords (tags/tactics) AND fold in the
        # description's trigger terms so task-phrased queries match.
        kw = _dedupe(
            list(old.get("keywords") or [])
            + tags + sub.name.split("-") + list(tool_ids)
            + keywords_from_description(desc)
        )
        techs = old.get("attack_techniques") or techniques_from_body(body)

        skills.append({
            "id": sid,
            "name": sub.name,
            "path": f"skills/{sub.name}",
            "summary": summary,
            "attack_techniques": sorted(techs),
            "attack_tactics": old.get("attack_tactics", []),
            "keywords": kw[:40],
            "tools": tool_ids,
            "difficulty": old.get("difficulty", "intermediate"),
        })

    skills.sort(key=lambda x: x["id"])

    # ---- Tools array: only those an existing skill references -------------
    assoc: dict[str, set[str]] = defaultdict(set)
    for s in skills:
        for tid in s.get("tools", []):
            assoc[tid].add(s["id"])
    tools_arr = [
        {"id": tid, "name": tid, "type": "binary", "associated_skills": sorted(assoc[tid])}
        for tid in sorted(assoc) if assoc[tid]
    ]

    index = {
        "version": "1.1",
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_skills": len(skills),
        "total_tools": len(tools_arr),
        "skills": skills,
        "tools": tools_arr,
    }
    idx_path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # ---- Human-readable INDEX.md -----------------------------------------
    groups: dict[str, list[dict]] = defaultdict(list)
    for s in skills:
        first = s["id"][0].upper() if s["id"][:1].isalpha() else "#"
        groups[first].append(s)
    n_folder = sum(1 for s in skills if not s["path"].endswith(".md"))
    lines = [
        "# Skills Index", "",
        f"{len(skills)} entries: {len(skills) - n_folder} flat-file tool references + "
        f"{n_folder} skill folders. Regenerate with `python3 scripts/reindex_skills.py`.",
        "",
    ]
    for letter in sorted(groups):
        lines += [f"## {letter}", ""]
        for s in groups[letter]:
            is_folder = not s["path"].endswith(".md")
            link = f"{s['name']}/SKILL.md" if is_folder else f"{s['name']}.md"
            summary = (s.get("summary") or "").strip().splitlines()[0] if s.get("summary") else ""
            if len(summary) > 160:
                summary = summary[:157].rstrip() + "..."
            lines.append(f"- [{s['name']}]({link}) — {summary}" if summary else f"- [{s['name']}]({link})")
        lines.append("")
    (SKILLS / "INDEX.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"Reindexed {len(skills)} skills ({len(skills) - n_folder} tool docs, "
          f"{n_folder} folders), {len(tools_arr)} tools -> skills/index.json")


if __name__ == "__main__":
    main()
