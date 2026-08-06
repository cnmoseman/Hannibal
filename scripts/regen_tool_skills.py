#!/usr/bin/env python3
"""Regenerate flat-file tool skills (skills/*.md) from tools/*.yaml.

Run after a tool-skill wipe; rebuilds the .md files and re-stitches
skills/index.json + skills/INDEX.md so the registry sees them again.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
TOOLS = ROOT / "tools"

FENCE = "```"


def kebab(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower().strip()).strip("-")


def render_md(data: dict) -> str:
    name = data.get("name", "")
    purpose = (data.get("purpose") or "").strip()
    binary = data.get("binary") or name
    invs = data.get("invocations") or []
    output_parsing = (data.get("output_parsing") or "").strip()
    techs = data.get("attack_technique_ids") or []
    notes = (data.get("notes") or "").strip()

    out: list[str] = [f"# {name}", ""]
    if purpose:
        out += ["## Summary", "", purpose, ""]

    if invs:
        first = invs[0].get("template") or invs[0].get("example") or binary
        out += ["## Synopsis", "", FENCE, str(first), FENCE, ""]
        out += ["## Examples", ""]
        for inv in invs:
            desc = (inv.get("description") or "").strip()
            ex = (inv.get("example") or inv.get("template") or "").strip()
            if desc:
                out.append(f"- {desc}")
                out.append("")
            out += [f"  {FENCE}", f"  {ex}", f"  {FENCE}", ""]

    if output_parsing:
        out += ["## Output parsing", "", output_parsing, ""]

    if techs:
        out += ["## ATT&CK techniques", ""]
        out += [f"- {t}" for t in techs]
        out.append("")

    if notes:
        out += ["## Caveats", "", notes, ""]

    out += ["## Source", "", f"Tool definition: tools/{name}.yaml", ""]
    return "\n".join(out)


STUBS = {
    "mimikatz": (
        "Windows credential extraction tool: dump cleartext passwords, hashes, "
        "Kerberos tickets, perform pass-the-hash/ticket, DCSync, and Golden/"
        "Silver Ticket forgery."
    ),
    "sqlninja": (
        "Automated SQL Server exploitation tool: fingerprint, escalate, extract "
        "data, and upload binaries via SQL injection on MSSQL backends."
    ),
}


def render_stub(name: str, purpose: str) -> str:
    return (
        f"# {name}\n\n"
        f"## Summary\n\n{purpose}\n\n"
        f"## Synopsis\n\n{FENCE}\n{name} [options]\n{FENCE}\n\n"
        f"## Caveats\n\n"
        f"See tools/{name}.yaml for invocation templates (YAML quoting needs "
        f"cleanup before automated parsing).\n\n"
        f"## Source\n\nTool definition: tools/{name}.yaml\n"
    )


def main() -> None:
    flat_entries: list[dict] = []
    written = 0
    skipped: list[str] = []

    for yml in sorted(TOOLS.glob("*.yaml")):
        try:
            data = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            skipped.append(yml.stem)
            continue

        name = data.get("name") or yml.stem
        (SKILLS / f"{name}.md").write_text(render_md(data), encoding="utf-8")
        written += 1

        purpose = re.sub(r"\s+", " ", (data.get("purpose") or "").strip())[:200]
        tid = kebab(name)
        flat_entries.append({
            "id": tid,
            "name": name,
            "path": f"skills/{name}.md",
            "summary": purpose or f"Reference doc for {name}.",
            "attack_techniques": [str(t) for t in (data.get("attack_technique_ids") or [])],
            "attack_tactics": [],
            "keywords": sorted({name, tid, "tool", "reference"}),
            "tools": [tid],
            "difficulty": "intermediate",
        })

    for name in skipped:
        purpose = STUBS.get(name, f"Reference doc for {name}.")
        (SKILLS / f"{name}.md").write_text(render_stub(name, purpose), encoding="utf-8")
        tid = kebab(name)
        flat_entries.append({
            "id": tid,
            "name": name,
            "path": f"skills/{name}.md",
            "summary": purpose[:200],
            "attack_techniques": [],
            "attack_tactics": [],
            "keywords": sorted({name, tid, "tool", "reference"}),
            "tools": [tid],
            "difficulty": "intermediate",
        })

    idx_path = SKILLS / "index.json"
    idx = json.loads(idx_path.read_text(encoding="utf-8"))
    folder_skills = [
        s for s in idx.get("skills", [])
        if not s.get("path", "").endswith(".md") or "/SKILL.md" in s.get("path", "")
    ]
    all_skills = sorted(folder_skills + flat_entries, key=lambda x: x["id"])

    flat_ids = {e["id"] for e in flat_entries}
    assoc: dict[str, set[str]] = defaultdict(set)
    for s in all_skills:
        for tid in s.get("tools", []):
            if tid in flat_ids:
                assoc[tid].add(s["id"])
    tools_arr = [
        {"id": tid, "name": tid, "type": "binary", "associated_skills": sorted(assoc[tid])}
        for tid in sorted(flat_ids) if assoc[tid]
    ]

    idx["skills"] = all_skills
    idx["tools"] = tools_arr
    idx["total_skills"] = len(all_skills)
    idx["total_tools"] = len(tools_arr)
    idx_path.write_text(json.dumps(idx, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    groups: dict[str, list[dict]] = defaultdict(list)
    for s in all_skills:
        first = s["id"][0].upper() if s["id"] and s["id"][0].isalpha() else "#"
        groups[first].append(s)

    lines = [
        "# Skills Index", "",
        f"{len(all_skills)} entries: {len(tools_arr)} flat-file tool references + "
        f"{len(all_skills) - len(tools_arr)} Anthropic-style skill folders.",
        "",
    ]
    for letter in sorted(groups):
        lines += [f"## {letter}", ""]
        for s in groups[letter]:
            is_folder = "/SKILL.md" in s["path"] or not s["path"].endswith(".md")
            link = f"{s['id']}/SKILL.md" if is_folder else f"{s['name']}.md"
            summary = (s.get("summary") or "").strip().splitlines()[0] if s.get("summary") else ""
            if len(summary) > 160:
                summary = summary[:157].rstrip() + "..."
            lines.append(f"- [{s['name']}]({link}) — {summary}" if summary else f"- [{s['name']}]({link})")
        lines.append("")

    (SKILLS / "INDEX.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"Wrote {written} tool .md files from YAML, {len(skipped)} stubs ({', '.join(skipped) or 'none'})")
    print(f"index.json: {idx['total_skills']} skills, {idx['total_tools']} tools")


if __name__ == "__main__":
    main()
