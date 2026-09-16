"""Skills registry.

Loads `skills/index.json` (built by `scripts/import_skills.py`) and exposes
ranked search + on-demand SKILL.md content. Mirrors the tools/registry
pattern: thread-safe, hot-reloads via watchdog when the index file or any
SKILL.md file changes.

The index has two arrays:
  - skills[]: {id, name, path, summary, attack_techniques, attack_tactics,
              keywords, tools, difficulty}
  - tools[]:  {id, name, type, associated_skills}

Both flat-file tool skills (`skills/<tool>.md`) and Anthropic-style folder
skills (`skills/<name>/SKILL.md`) are represented uniformly.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from pathlib import Path
from typing import Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

log = logging.getLogger(__name__)

_lock = threading.RLock()
_index_path: Optional[Path] = None
_skills_dir: Optional[Path] = None
_skills: dict[str, dict] = {}     # skill id -> entry
_tools: dict[str, dict] = {}      # tool id -> entry (with associated_skills list)
_index_meta: dict = {}            # version / generated / counts
_observer: Optional[Observer] = None

_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Query-intent hints for perspective-aware ranking. A query naming these verbs is
# clearly asking for one side; boost matching-perspective skills by +2 so the
# right lineage wins the top-K when red and blue skills cover the same technique.
_RED_INTENT = frozenset({
    "attack", "attacks", "attacking", "exploit", "exploits", "exploiting",
    "bypass", "bypasses", "bypassing", "evade", "evasion", "abuse", "abusing",
    "compromise", "compromising", "pentest", "offensive", "pwn", "hack",
    "hacking", "crack", "cracking", "brute", "phish", "phishing",
    "escape", "escaping", "escalate", "escalation", "privesc",
    "exfil", "exfiltrate", "exfiltration", "steal", "stealing",
    "inject", "injection", "spoof", "spoofing", "poison", "poisoning",
    "sniff", "sniffing", "hijack", "hijacking", "rce", "redteam",
})
_BLUE_INTENT = frozenset({
    "detect", "detection", "detecting", "hunt", "hunts", "hunting",
    "monitor", "monitoring", "defend", "defensive", "defence", "defense",
    "audit", "auditing", "review", "reviewing", "investigate", "investigation",
    "forensic", "forensics", "blue", "siem", "ioc", "iocs",
})
# Query words that indicate the user IS looking for curriculum/reference material.
# Without one of these, curriculum/reference skills get a small penalty so operational
# skills win task-shaped queries like "exploit buffer overflow".
_LEARNING_INTENT = frozenset({
    "learn", "learning", "teach", "teaching", "study", "studying", "training",
    "curriculum", "syllabus", "course", "class", "lesson", "onboard", "onboarding",
    "beginner", "tutorial", "guide", "overview", "understand", "understanding",
    "cve", "cwe", "case", "history", "background", "theory",
})


def _query_perspective(q_tokens: set[str]) -> Optional[str]:
    """Infer whether a query is red-oriented, blue-oriented, or neutral."""
    red = any(t in _RED_INTENT for t in q_tokens)
    blue = any(t in _BLUE_INTENT for t in q_tokens)
    if red and not blue:
        return "red"
    if blue and not red:
        return "blue"
    return None


# ---- Load / reload --------------------------------------------------------
def load_index(index_path: str | Path) -> None:
    """Load `skills/index.json` into memory. Safe to call repeatedly."""
    global _index_path, _skills_dir
    path = Path(index_path)
    with _lock:
        _index_path = path
        _skills_dir = path.parent
        if not path.exists():
            log.warning("Skills index not found at %s — registry empty", path)
            _skills.clear()
            _tools.clear()
            _index_meta.clear()
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.error("Failed to load skills index %s: %s", path, exc)
            return

        _skills.clear()
        _tools.clear()
        for s in data.get("skills", []):
            if "id" in s:
                _skills[s["id"]] = s
        for t in data.get("tools", []):
            if "id" in t:
                _tools[t["id"]] = t
        _index_meta.update({
            "version": data.get("version"),
            "generated": data.get("generated"),
            "total_skills": data.get("total_skills"),
            "total_tools": data.get("total_tools"),
        })
        log.info(
            "Skills index loaded: %d skills, %d tools (v%s)",
            len(_skills), len(_tools), _index_meta.get("version"),
        )


# ---- Watcher --------------------------------------------------------------
class _Handler(FileSystemEventHandler):
    """Reload the index whenever index.json itself changes."""

    def _maybe_reload(self, event: FileSystemEvent) -> None:
        p = Path(str(event.src_path))
        if p.name == "index.json" and _index_path:
            log.info("skills/index.json changed — reloading")
            load_index(_index_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._maybe_reload(event)

    def on_created(self, event: FileSystemEvent) -> None:
        self._maybe_reload(event)


def start_watcher() -> None:
    """Begin watching the skills dir for index.json changes."""
    global _observer
    with _lock:
        if _observer is not None or _skills_dir is None:
            return
        _skills_dir.mkdir(parents=True, exist_ok=True)
        _observer = Observer()
        _observer.schedule(_Handler(), str(_skills_dir), recursive=False)
        _observer.daemon = True
        _observer.start()
        log.info("Skills registry watching: %s", _skills_dir)


def stop_watcher() -> None:
    global _observer
    with _lock:
        if _observer:
            _observer.stop()
            _observer.join()
            _observer = None


# ---- Search & lookup ------------------------------------------------------
def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").lower())


def _score(skill: dict, q_tokens: set[str], q_raw: str,
           q_perspective: Optional[str] = None) -> int:
    """Heuristic ranking — higher = more relevant. 0 = no match.

    When q_perspective is set (query has clear red or blue intent), the matching
    perspective earns +2 so the right lineage wins ties. Neutral queries get no
    perspective boost — the keyword score alone decides.
    """
    if not q_tokens:
        return 0
    score = 0
    kws = {str(k).lower() for k in skill.get("keywords", [])}
    name_tokens = set(_tokenize(skill.get("id", "")) + _tokenize(skill.get("name", "")))
    tactics = {str(t).lower() for t in skill.get("attack_tactics", [])}
    techniques = {str(t).lower() for t in skill.get("attack_techniques", [])}
    tools_set = {str(t).lower() for t in skill.get("tools", [])}
    summary = (skill.get("summary") or "").lower()

    for tok in q_tokens:
        if tok in kws:
            score += 3
        if tok in tools_set:
            score += 3
        if tok in name_tokens:
            score += 2
        if tok in tactics:
            score += 2
        if tok.upper() in (t.upper() for t in techniques):
            score += 2
        if len(tok) > 3 and tok in summary:
            score += 1

    # Bonus: query phrase appears verbatim in summary
    if len(q_raw) > 3 and q_raw.lower() in summary:
        score += 2

    # Perspective match: boost same-side skills, mildly penalize opposite-side.
    if q_perspective and score > 0:
        skill_persp = skill.get("perspective")
        if skill_persp == q_perspective:
            score += 2
        elif skill_persp and skill_persp != "tool" and skill_persp != "reference":
            score -= 1

    # Role-aware ranking: curriculum/reference skills lose out to operational
    # siblings unless the query is explicitly about learning. This fixes the
    # collision where a "how do I exploit X" query surfaces a CWE reference or
    # a course syllabus ahead of the operational playbook.
    if score > 0:
        role = skill.get("role")
        if role in ("curriculum", "reference"):
            asking_to_learn = any(t in _LEARNING_INTENT for t in q_tokens)
            if not asking_to_learn:
                score -= 2

    return score


def search(query: str, limit: int = 5) -> list[dict]:
    """Return up to `limit` skills ranked by relevance to query. Empty if no match."""
    with _lock:
        q_tokens = set(_tokenize(query))
        q_raw = (query or "").strip()
        q_persp = _query_perspective(q_tokens)
        scored: list[tuple[int, dict]] = []
        for s in _skills.values():
            sc = _score(s, q_tokens, q_raw, q_persp)
            if sc > 0:
                scored.append((sc, s))
        scored.sort(key=lambda x: (-x[0], x[1]["id"]))
        return [s for _, s in scored[:limit]]


def get_skill(skill_id: str) -> Optional[dict]:
    with _lock:
        return _skills.get(skill_id)


def get_skills_by_tool(tool_id: str) -> list[dict]:
    with _lock:
        tool = _tools.get(tool_id)
        if not tool:
            return []
        return [_skills[sid] for sid in tool.get("associated_skills", [])
                if sid in _skills]


def list_all() -> list[dict]:
    with _lock:
        return list(_skills.values())


def get_tool(tool_id: str) -> Optional[dict]:
    with _lock:
        return _tools.get(tool_id)


def list_tools() -> list[dict]:
    with _lock:
        return list(_tools.values())


def summary() -> dict:
    with _lock:
        return {
            **_index_meta,
            "loaded_skills": len(_skills),
            "loaded_tools": len(_tools),
            "index_path": str(_index_path) if _index_path else None,
        }


# ---- Content loading ------------------------------------------------------
def load_skill_content(skill_id: str) -> Optional[str]:
    """Read the actual SKILL.md (or flat .md) for a skill. Returns None if missing.

    Resolves the path stored in the index entry; supports both
    `skills/<name>/SKILL.md` (folder form) and `skills/<name>.md` (flat form).
    """
    skill = get_skill(skill_id)
    if not skill or not _skills_dir:
        return None
    rel = skill.get("path", "")
    base = _skills_dir.parent if rel.startswith("skills/") else _skills_dir
    target = base / rel
    if target.is_dir():
        target = target / "SKILL.md"
    if not target.exists():
        log.warning("Skill content missing on disk for %s: %s", skill_id, target)
        return None
    try:
        return target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.error("Failed reading skill %s at %s: %s", skill_id, target, exc)
        return None
