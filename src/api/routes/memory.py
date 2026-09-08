"""Engagement memory file management.

Each engagement has a memory .md file stored at data/engagements/{id}/memory.md.
The file is loaded into the agent context on every chat interaction so the AI
maintains engagement-specific mindset, findings, and progress tracking.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src.common import engagement_data_dir
from src.database import get_conn
from src.safeguards import artifact_store

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/memory", tags=["memory"])


def _memory_path(engagement_id: str) -> Path:
    """Resolve data/engagements/<id>/memory.md through the hardened containment helper
    so a non-slug / traversal id can never escape the engagements base (audit L5). An
    unsafe id raises ValueError there, which we surface as a 404 to match the
    unknown-engagement response and keep the id-shape from leaking."""
    try:
        return engagement_data_dir(engagement_id) / "memory.md"
    except ValueError:
        raise HTTPException(status_code=404, detail="Engagement not found")


def _get_engagement(engagement_id: str) -> dict:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    d = dict(row)
    d["scope"] = json.loads(d["scope_json"])
    return d


# ── Prompts for each engagement type ─────────────────────────────────────────

def _build_generation_prompt(engagement: dict) -> str:
    scope = engagement["scope"]
    name = engagement["name"]
    description = engagement.get("description") or ""
    brief = scope.get("engagement_brief") or ""
    eng_type = scope.get("engagement_type", "pentest")
    targets_ips = ", ".join(scope.get("ips", [])) or "none"
    targets_domains = ", ".join(scope.get("domains", [])) or "none"
    targets_cidrs = ", ".join(scope.get("cidrs", [])) or "none"
    tools = ", ".join(scope.get("tools", [])) or "all enabled"
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    type_sections = {
        "red_team": """
## Threat Actor Profile
- Emulation target: [Define adversary group / APT]
- Sophistication level: Advanced Persistent Threat
- Primary motivation: [Data exfil / disruption / espionage]

## Rules of Engagement
- [ ] Written authorization confirmed
- [ ] Emergency contact / get-out-of-jail: [Contact name/phone]
- [ ] Deconfliction process: [Describe]
- [ ] Excluded systems: [List any out-of-scope systems]
- [ ] Notification requirements: [Who to notify and when]

## C2 Infrastructure
- Framework: [Cobalt Strike / Sliver / Havoc / Metasploit]
- Listeners: [None configured yet]
- OPSEC notes: [Staged payloads, domain fronting, etc.]

## OPSEC Constraints
- Use only HTTPS/DNS/common-port C2 channels
- Stage payloads — no direct disk writes of raw shellcode
- Blend into normal traffic patterns
- Use living-off-the-land (LOLbins) where possible
- Clean up artifacts after each phase

## Kill Chain Progress
- [ ] TA0043 Reconnaissance
- [ ] TA0001 Initial Access
- [ ] TA0002 Execution
- [ ] TA0003 Persistence
- [ ] TA0004 Privilege Escalation
- [ ] TA0005 Defense Evasion
- [ ] TA0006 Credential Access
- [ ] TA0007 Discovery
- [ ] TA0008 Lateral Movement
- [ ] TA0009 Collection
- [ ] TA0010 Exfiltration
- [ ] TA0011 Command & Control

## Objective Flags / Milestones
- [ ] Primary objective: [Define]
- [ ] Secondary objective: [Define]
- [ ] Crown jewel access: [Define critical asset]

## Assumed Breach Conditions
- Starting position: External / [Modify if assumed breach]
- Initial credentials: None / [Specify if provided]

## AI Mindset for This Engagement
You are assisting a RED TEAM operator. Prioritize stealth, persistence, and full kill-chain execution.
Think like an APT — minimize noise, maximize dwell time. Always consider detection evasion.
Suggest covert techniques before noisy ones. Track OPSEC violations. All actions require operator approval.
""",
        "pentest": """
## Testing Methodology
- Box type: [Black / Gray / White box]
- Approach: Systematic vulnerability discovery + exploitation
- Time box: [Define engagement duration]

## Scope Boundaries
- In scope: All targets listed above
- Out of scope: Production databases (unless explicitly authorized), DoS techniques
- Testing hours: [Business hours / 24x7]

## Vulnerability Ledger
| Host | Port/Service | CVE | Severity | Status |
|------|-------------|-----|----------|--------|
| TBD  | -           | -   | -        | -      |

## Exploitation Chain Map
*(Updated as paths are discovered)*

## Credential Store
| Username | Password/Hash | Source | Scope |
|----------|--------------|--------|-------|
| -        | -            | -      | -     |

## Evidence Log
*(Screenshot references and command outputs captured here)*

## Pentest Phase Progress
- [ ] TA0043 Reconnaissance
- [ ] TA0007 Network/Host Discovery
- [ ] TA0006 Credential Access
- [ ] TA0004 Privilege Escalation
- [ ] TA0008 Lateral Movement
- [ ] TA0009 Collection / Post-Exploitation
- [ ] Reporting

## Retest Checklist
*(After remediation — track what needs verified)*

## AI Mindset for This Engagement
You are assisting a PENETRATION TESTER. Prioritize finding and exploiting vulnerabilities systematically.
Be thorough — document every finding regardless of severity. Build exploitation chains where possible.
Balance stealth with coverage — you have limited time. Generate evidence for every finding.
All commands require operator approval before execution.
""",
        "vuln_assessment": """
## Assessment Methodology
- Type: Vulnerability Assessment (non-exploitative)
- Approach: Authenticated scanning + manual validation
- Credentials provided: [None / Specify]
- Compliance framework: [PCI-DSS / NIST / ISO 27001 / None]

## Asset Inventory
| Asset | Type | OS | Criticality | Scan Status |
|-------|------|----|------------|-------------|
| TBD   | -    | -  | -          | Pending     |

## Scan Configuration
- Tool: [Nessus / OpenVAS / Qualys / Nmap NSE]
- Policy: [Define scan profile]
- Authenticated: [Yes/No + credential type]

## Findings by Severity
| Severity | Count | CVEs |
|----------|-------|------|
| Critical | 0     | -    |
| High     | 0     | -    |
| Medium   | 0     | -    |
| Low      | 0     | -    |
| Info     | 0     | -    |

## CVSS Score Log
*(Populate as findings are validated)*

## False Positive Tracker
*(Document any scanner false positives here)*

## Compliance Mapping
*(Map findings to relevant controls)*

## Remediation Priority Matrix
| Finding | CVSS | Business Impact | Priority | Owner |
|---------|------|----------------|----------|-------|
| -       | -    | -              | -        | -     |

## Assessment Phase Progress
- [ ] Asset discovery & inventory
- [ ] Authenticated scan complete
- [ ] Manual validation of Critical/High findings
- [ ] False positive review
- [ ] CVSS scoring finalized
- [ ] Remediation recommendations written
- [ ] Report delivered

## AI Mindset for This Engagement
You are assisting a VULNERABILITY ASSESSMENT operator. Prioritize completeness and accuracy — find all weaknesses.
Do NOT suggest exploitation. Focus on identification, classification, and remediation guidance.
Use CVSS scores accurately. Map findings to compliance frameworks when relevant.
Treat all findings as equally important until risk-ranked. No intrusive testing without explicit authorization.
""",
    }

    type_header = {
        "red_team": "Red Team",
        "pentest": "Penetration Test",
        "vuln_assessment": "Vulnerability Assessment",
    }.get(eng_type, "Penetration Test")

    type_block = type_sections.get(eng_type, type_sections["pentest"])

    prompt = f"""You are generating the initial memory/context file for an authorized security engagement.
This markdown file will be loaded into an AI assistant's context for every interaction with this engagement,
giving it the right mindset, methodology, and tracking structure.

Generate a comprehensive, well-structured markdown file for this engagement:

**Engagement Name**: {name}
**Type**: {type_header}
**Description**: {description}
**Operator Brief / Objectives**: {brief if brief else "Not provided — use general methodology for this engagement type."}
**Targets - IPs**: {targets_ips}
**Targets - Domains**: {targets_domains}
**Targets - CIDRs**: {targets_cidrs}
**Active Tools**: {tools}
**Created**: {created}

The file MUST follow this exact structure — fill in all sections with relevant, actionable content:

# Engagement Memory: {name}

## Overview
- **Type**: {type_header}
- **Status**: Active
- **Created**: {created}
- **Authorized Targets**: IPs: {targets_ips} | Domains: {targets_domains} | CIDRs: {targets_cidrs}
- **Active Tools**: {tools}

## Authorization & Scope
- Authorization confirmed: Yes (operator attests)
- Authorized scope: [Expand with specific targets above]
- Out of scope: [List exclusions]
- Time window: [Specify or "Ongoing"]

## Engagement Context & Objectives
[Expand the operator brief below into specific, measurable objectives:]
{brief if brief else f"Standard {type_header} engagement. Define objectives below."}

{type_block}

## Current Intelligence
*(Continuously updated — add findings here as they are discovered)*

### Hosts Discovered
*(None yet)*

### Services / Ports
*(None yet)*

### Vulnerabilities Identified
*(None yet)*

### Credentials Obtained
*(None yet)*

## Key ATT&CK Techniques in Use
*(Track which techniques have been applied)*

## Operator Notes
*(Free-form notes added during engagement)*

## Progress Log
| Date | Phase | Action | Result |
|------|-------|--------|--------|
| {created} | Init | Engagement created | Memory file initialized |

---
*This file is automatically updated as the engagement progresses. Do not modify the structure.*
*All actions recorded here are for an AUTHORIZED engagement only.*

Now generate the complete, filled-in version of this memory file. Be specific, professional, and tailored to the provided context. Where information is missing, provide sensible defaults for the engagement type. Output ONLY the markdown content — no commentary before or after."""

    return prompt


# ── API endpoints ─────────────────────────────────────────────────────────────

@router.post("/{engagement_id}/generate-memory", status_code=200)
async def generate_memory(engagement_id: str):
    """Generate (or regenerate) the engagement memory file using the LLM."""
    engagement = _get_engagement(engagement_id)
    prompt = _build_generation_prompt(engagement)

    try:
        from langchain_core.messages import HumanMessage
        from src.llm.provider import get_chat_model
        model = get_chat_model()
        response = await model.ainvoke([HumanMessage(content=prompt)])
        content = response.content
    except Exception as exc:
        log.exception("Memory generation LLM call failed: %s", exc)
        # Fall back to a minimal template if LLM fails
        scope = engagement["scope"]
        eng_type = scope.get("engagement_type", "pentest")
        content = _fallback_template(engagement_id, engagement["name"], eng_type, scope)

    path = _memory_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    artifact_store.write_text(path, content)
    log.info("Memory file written: %s (%d bytes)", path, len(content))

    return {"status": "ok", "path": str(path), "size": len(content)}


@router.get("/{engagement_id}/memory")
def get_memory(engagement_id: str):
    """Read the engagement memory file."""
    _get_engagement(engagement_id)  # 404 if not found
    path = _memory_path(engagement_id)
    content = artifact_store.read_text(path)
    if content is None:
        return {"content": None, "exists": False}
    return {"content": content, "exists": True}


class MemoryUpdateRequest(BaseModel):
    content: str


@router.put("/{engagement_id}/memory")
def update_memory(engagement_id: str, req: MemoryUpdateRequest):
    """Overwrite the engagement memory file (operator edits)."""
    _get_engagement(engagement_id)
    path = _memory_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    artifact_store.write_text(path, req.content)
    return {"status": "ok", "size": len(req.content)}


class MemoryAppendRequest(BaseModel):
    note: str
    section: str = "Operator Notes"


@router.post("/{engagement_id}/memory/append")
def append_memory(engagement_id: str, req: MemoryAppendRequest):
    """Append a timestamped note to the memory file."""
    _get_engagement(engagement_id)
    path = _memory_path(engagement_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Memory file not generated yet")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    note_block = f"\n### {ts}\n{req.note}\n"
    existing = artifact_store.read_text(path) or ""
    # Append after the matching section header if it exists
    if f"## {req.section}" in existing:
        existing = existing.replace(
            f"## {req.section}",
            f"## {req.section}{note_block}",
            1,
        )
    else:
        existing += f"\n## {req.section}{note_block}"
    artifact_store.write_text(path, existing)
    return {"status": "ok"}


def _fallback_template(eid: str, name: str, eng_type: str, scope: dict) -> str:
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    type_label = {"red_team": "Red Team", "pentest": "Penetration Test", "vuln_assessment": "Vulnerability Assessment"}.get(eng_type, "Penetration Test")
    return f"""# Engagement Memory: {name}

## Overview
- **Type**: {type_label}
- **Status**: Active
- **Created**: {created}
- **Authorized Targets**: IPs: {', '.join(scope.get('ips', [])) or 'none'} | Domains: {', '.join(scope.get('domains', [])) or 'none'} | CIDRs: {', '.join(scope.get('cidrs', [])) or 'none'}

## Authorization & Scope
- Authorization confirmed by operator
- Scope limited to authorized targets above

## Engagement Context & Objectives
{scope.get('engagement_brief') or 'No brief provided.'}

## Current Intelligence
*(Updated as engagement progresses)*

## Operator Notes
*(Free-form notes)*

## Progress Log
| Date | Phase | Action | Result |
|------|-------|--------|--------|
| {created} | Init | Engagement created | Memory initialized |
"""
