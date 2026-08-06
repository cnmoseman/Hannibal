# Skills & Tools Index

**License:** Apache License 2.0 | **Copyright:** mukul975

## Query Examples

**Find skills using a specific tool:**
- Search `index.json` -> find tool ID -> check `associated_skills` -> open those SKILL.md files

**Find skills for a task:**
- Search `index.json` -> find skill by keyword -> check `tools` field to see requirements

## Structure

- `index.json` -- Master index with skills and tools (bidirectional cross-references)
- `[skill-name]/SKILL.md` -- Full skill documentation (Anthropic-style folder skills)
- `[tool-name].md` -- Flat-file tool reference docs (project's original skills)
- `../LICENSE` -- Apache 2.0 license from source repo (mukul975)
