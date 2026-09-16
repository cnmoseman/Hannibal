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
    """Collect ATT&CK IDs from an explicit techniques section, else the whole body.

    Falls back to whole-body scanning so tool docs that mention T-codes in prose
    (rather than a dedicated `## ATT&CK` section) still get indexed. Filters out
    Txxxx patterns above T5000 which are outside the current MITRE range and
    almost always false positives (e.g. version strings, CVE tail digits).
    """
    m = re.search(r"##\s*ATT&CK[^\n]*\n(.*?)(?:\n##\s|\Z)", text, re.DOTALL | re.IGNORECASE)
    scope = m.group(1) if m else text
    ids = set(TECH_RE.findall(scope))
    # Drop obvious false positives — MITRE ATT&CK Enterprise IDs cap around T1700.
    return sorted(t for t in ids if int(t.split(".")[0][1:]) < 5000)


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


# MITRE ATT&CK v14 tactic mapping: technique-parent -> list of tactic names.
# Covers every parent T-code currently in the index. Sub-techniques inherit their
# parent's tactics. Kept as a static map because MITRE's tactic assignments are
# stable and hardcoding avoids a runtime STIX-bundle dependency.
_ATTACK_TACTICS: dict[str, list[str]] = {
    # Reconnaissance
    "T1589": ["reconnaissance"], "T1590": ["reconnaissance"], "T1591": ["reconnaissance"],
    "T1592": ["reconnaissance"], "T1593": ["reconnaissance"], "T1594": ["reconnaissance"],
    "T1595": ["reconnaissance"], "T1596": ["reconnaissance"], "T1597": ["reconnaissance"],
    "T1598": ["reconnaissance"],
    # Resource Development
    "T1583": ["resource-development"], "T1584": ["resource-development"],
    "T1585": ["resource-development"], "T1586": ["resource-development"],
    "T1587": ["resource-development"], "T1588": ["resource-development"],
    "T1608": ["resource-development"], "T1650": ["resource-development"],
    # Initial Access
    "T1091": ["initial-access", "lateral-movement"],
    "T1133": ["initial-access", "persistence"], "T1189": ["initial-access"],
    "T1190": ["initial-access"], "T1195": ["initial-access"],
    "T1199": ["initial-access"], "T1200": ["initial-access"],
    "T1566": ["initial-access"],
    # Execution
    "T1047": ["execution"], "T1059": ["execution"], "T1106": ["execution"],
    "T1129": ["execution"], "T1202": ["defense-evasion", "execution"],
    "T1203": ["execution"], "T1204": ["execution"], "T1559": ["execution"],
    "T1569": ["execution"], "T1609": ["execution"], "T1610": ["execution"],
    "T1651": ["execution"], "T1659": ["initial-access", "command-and-control"],
    # Persistence
    "T1098": ["persistence", "privilege-escalation"],
    "T1136": ["persistence"], "T1197": ["defense-evasion", "persistence"],
    "T1505": ["persistence"], "T1525": ["persistence"],
    "T1542": ["defense-evasion", "persistence"],
    "T1554": ["persistence"], "T1556": ["credential-access", "defense-evasion", "persistence"],
    # Persistence + privilege-escalation shared
    "T1053": ["execution", "persistence", "privilege-escalation"],
    "T1078": ["defense-evasion", "persistence", "privilege-escalation", "initial-access"],
    "T1543": ["persistence", "privilege-escalation"],
    "T1546": ["persistence", "privilege-escalation"],
    "T1547": ["persistence", "privilege-escalation"],
    "T1574": ["defense-evasion", "persistence", "privilege-escalation"],
    # Privilege Escalation
    "T1055": ["defense-evasion", "privilege-escalation"],
    "T1068": ["privilege-escalation"],
    "T1134": ["defense-evasion", "privilege-escalation"],
    "T1484": ["defense-evasion", "privilege-escalation"],
    "T1548": ["defense-evasion", "privilege-escalation"],
    "T1611": ["privilege-escalation"],
    # Defense Evasion
    "T1027": ["defense-evasion"], "T1036": ["defense-evasion"],
    "T1070": ["defense-evasion"], "T1112": ["defense-evasion"],
    "T1140": ["defense-evasion"], "T1216": ["defense-evasion"],
    "T1218": ["defense-evasion"], "T1220": ["defense-evasion"],
    "T1222": ["defense-evasion"], "T1480": ["defense-evasion"],
    "T1497": ["defense-evasion", "discovery"], "T1535": ["defense-evasion"],
    "T1550": ["defense-evasion", "lateral-movement"],
    "T1553": ["defense-evasion"], "T1562": ["defense-evasion"],
    "T1564": ["defense-evasion"], "T1578": ["defense-evasion"],
    "T1600": ["defense-evasion"], "T1620": ["defense-evasion"],
    "T1622": ["defense-evasion"],
    # Credential Access
    "T1003": ["credential-access"], "T1040": ["credential-access", "discovery"],
    "T1056": ["collection", "credential-access"], "T1110": ["credential-access"],
    "T1111": ["credential-access"], "T1187": ["credential-access"],
    "T1212": ["credential-access"], "T1528": ["credential-access"],
    "T1539": ["credential-access"], "T1552": ["credential-access"],
    "T1555": ["credential-access"], "T1557": ["collection", "credential-access"],
    "T1558": ["credential-access"], "T1606": ["credential-access"],
    "T1621": ["credential-access"], "T1649": ["credential-access", "defense-evasion"],
    # Discovery
    "T1007": ["discovery"], "T1010": ["discovery"], "T1012": ["discovery"],
    "T1016": ["discovery"], "T1018": ["discovery"], "T1033": ["discovery"],
    "T1046": ["discovery"], "T1049": ["discovery"], "T1057": ["discovery"],
    "T1069": ["discovery"], "T1082": ["discovery"], "T1083": ["discovery"],
    "T1087": ["discovery"], "T1120": ["discovery"], "T1124": ["discovery"],
    "T1135": ["discovery"], "T1201": ["discovery"], "T1217": ["discovery"],
    "T1482": ["discovery"], "T1518": ["discovery"], "T1526": ["discovery"],
    "T1580": ["discovery"], "T1613": ["discovery"], "T1614": ["discovery"],
    "T1615": ["discovery"], "T1619": ["discovery"],
    # Lateral Movement
    "T1021": ["lateral-movement"], "T1210": ["lateral-movement"],
    "T1534": ["lateral-movement"], "T1563": ["lateral-movement"],
    "T1570": ["lateral-movement"],
    # Collection
    "T1005": ["collection"], "T1039": ["collection"], "T1074": ["collection"],
    "T1113": ["collection"], "T1114": ["collection"], "T1115": ["collection"],
    "T1119": ["collection"], "T1123": ["collection"], "T1125": ["collection"],
    "T1185": ["collection"], "T1213": ["collection"], "T1530": ["collection"],
    "T1560": ["collection"], "T1602": ["collection"],
    # Command and Control
    "T1071": ["command-and-control"], "T1090": ["command-and-control"],
    "T1092": ["command-and-control"], "T1095": ["command-and-control"],
    "T1102": ["command-and-control"], "T1104": ["command-and-control"],
    "T1105": ["command-and-control"], "T1132": ["command-and-control"],
    "T1205": ["command-and-control"], "T1219": ["command-and-control"],
    "T1568": ["command-and-control"], "T1571": ["command-and-control"],
    "T1572": ["command-and-control"], "T1573": ["command-and-control"],
    "T1665": ["command-and-control"],
    # Exfiltration
    "T1001": ["command-and-control"],  # data obfuscation (C2, though often paired with exfil)
    "T1011": ["exfiltration"], "T1020": ["exfiltration"], "T1029": ["exfiltration"],
    "T1030": ["exfiltration"], "T1041": ["exfiltration"], "T1048": ["exfiltration"],
    "T1052": ["exfiltration"], "T1567": ["exfiltration"],
    # Impact
    "T1485": ["impact"], "T1486": ["impact"], "T1489": ["impact"],
    "T1498": ["impact"], "T1499": ["impact"],
    "T1490": ["impact"], "T1491": ["impact"], "T1495": ["impact"],
    "T1496": ["impact"], "T1529": ["impact"],
    "T1531": ["impact"], "T1561": ["impact"], "T1565": ["impact"], "T1657": ["impact"],
}


def tactics_from_techniques(techs: list[str]) -> list[str]:
    """Map ATT&CK technique IDs (parent or sub) to their tactic names."""
    out: list[str] = []
    for t in techs:
        parent = str(t).split(".")[0].upper()
        for tac in _ATTACK_TACTICS.get(parent, []):
            if tac not in out:
                out.append(tac)
    return sorted(out)


# Perspective classification: red = attack methodology, blue = detection/hunting,
# tool = flat CLI reference, reference = everything else (curriculum, taxonomy).
# Downstream ranking uses this to break ties when a query's intent is clearly one side.
_RED_PREFIXES = ("offensive-", "patt-", "exploiting-")
_BLUE_PREFIXES = ("hunt-", "detecting-", "analyzing-", "hunting-")
_BLUE_PERFORMING_HINTS = ("detection", "atomic-testing", "monitoring", "audit", "review")

# Skills whose *primary purpose* is a syllabus/learning path, not operational execution.
# Ranker deprioritizes these unless the query explicitly asks for learning content —
# so operational siblings win task-shaped queries like "exploit buffer overflow".
_CURRICULUM_SKILLS = frozenset({
    "offensive-exploit-dev-course",
    "offensive-fuzzing-course",
})
# Skills that are a reference/taxonomy (CWE/CVE case studies, protocol classes) rather
# than an actionable "do this" playbook. Also deprioritized vs operational siblings.
_REFERENCE_SKILLS = frozenset({
    "offensive-vuln-classes",
})


def classify_perspective(sid: str, path: str) -> str:
    """Return one of 'red' | 'blue' | 'tool' | 'reference' for a skill id/path."""
    if path.endswith(".md") and not path.endswith("SKILL.md"):
        return "tool"
    if sid.startswith(_RED_PREFIXES):
        return "red"
    if sid.startswith(_BLUE_PREFIXES):
        return "blue"
    if sid.startswith("performing-"):
        return "blue" if any(h in sid for h in _BLUE_PERFORMING_HINTS) else "red"
    return "reference"


def classify_role(sid: str, path: str) -> str:
    """Return one of 'operational' | 'curriculum' | 'reference' | 'tool'.

    Orthogonal to perspective — 'role' is about actionability, not attacker/defender.
    Operational skills describe steps to execute; curriculum skills describe a learning
    path; reference skills are taxonomies/case studies; tool docs are CLI references.
    """
    if path.endswith(".md") and not path.endswith("SKILL.md"):
        return "tool"
    if sid in _CURRICULUM_SKILLS:
        return "curriculum"
    if sid in _REFERENCE_SKILLS:
        return "reference"
    return "operational"


def strip_lineage_noise(skills: list[dict]) -> None:
    """Remove keywords that appear in >60% of a lineage from that lineage's skills.

    Fixes the patt-* pollution problem: 17 patt-* skills all share ~23 boilerplate
    keywords from a common description template, making them indistinguishable to
    the keyword-scored ranker. Distinctive tokens (in the id itself, and in the
    skill's actual tags) survive; only within-lineage boilerplate is stripped.
    Mutates skills in place.
    """
    for prefix in ("patt-", "hunt-", "detecting-", "analyzing-", "offensive-",
                   "exploiting-", "performing-", "hunting-"):
        subset = [s for s in skills if s["id"].startswith(prefix)]
        if len(subset) < 4:
            continue
        freq: dict[str, int] = defaultdict(int)
        for s in subset:
            for k in s.get("keywords", []):
                freq[k] += 1
        threshold = int(len(subset) * 0.6)
        noise = {k for k, c in freq.items() if c > threshold}
        # Never strip tokens that are part of the skill's own id — those are
        # always discriminative for THAT skill even if shared across the lineage.
        for s in subset:
            id_parts = set(s["id"].split("-"))
            keep = [k for k in s.get("keywords", []) if k not in noise or k in id_parts]
            s["keywords"] = keep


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
        sorted_techs = sorted(techs)
        skills.append({
            "id": tid,
            "name": tool,
            "path": f"skills/{md.name}",
            "summary": desc[:300] or old.get("summary") or first_prose_line(text) or f"Reference doc for {tool}.",
            "attack_techniques": sorted_techs,
            "attack_tactics": tactics_from_techniques(sorted_techs),
            "keywords": _dedupe(kw)[:40],
            "tools": [tid],
            "difficulty": old.get("difficulty", "intermediate"),
            "perspective": classify_perspective(tid, f"skills/{md.name}"),
            "role": classify_role(tid, f"skills/{md.name}"),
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
        # ATT&CK techniques: prefer the skill's own `mitre_attack:` frontmatter
        # (authoritative — the author picked them), then previously-indexed values,
        # then a body scan as last resort.
        fm_techs: list[str] = []
        fm_mitre = fm.get("mitre_attack") or fm.get("mitre") or []
        if isinstance(fm_mitre, list):
            fm_techs = [str(t).strip().upper() for t in fm_mitre if str(t).strip()]
        elif isinstance(fm_mitre, str):
            fm_techs = TECH_RE.findall(fm_mitre.upper())
        techs = fm_techs or old.get("attack_techniques") or techniques_from_body(body)

        sorted_techs = sorted(techs)
        skills.append({
            "id": sid,
            "name": sub.name,
            "path": f"skills/{sub.name}",
            "summary": summary,
            "attack_techniques": sorted_techs,
            "attack_tactics": tactics_from_techniques(sorted_techs),
            "keywords": kw[:40],
            "tools": tool_ids,
            "difficulty": old.get("difficulty", "intermediate"),
            "perspective": classify_perspective(sid, f"skills/{sub.name}"),
            "role": classify_role(sid, f"skills/{sub.name}"),
        })

    # Lineage-noise pass: strip within-lineage keyword boilerplate that hurts
    # ranker discrimination (patt-*/hunt-* etc. share ~20 template tokens).
    strip_lineage_noise(skills)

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
