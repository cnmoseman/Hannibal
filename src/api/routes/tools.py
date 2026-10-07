"""Tool registry endpoints — list and toggle tools."""
from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src.tools import registry as tool_registry

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/tools", tags=["tools"])

# Primary category for each tool name. Unlisted tools fall into "Other".
_CATEGORY: dict[str, str] = {
    # AI / LLM Testing (active — probe a live target model/app)
    "garak": "AI / LLM Testing",
    "promptfoo": "AI / LLM Testing",
    # Information Gathering
    "nmap": "Information Gathering",
    "masscan": "Information Gathering",
    "theharvester": "Information Gathering",
    "recon-ng": "Information Gathering",
    "dnsenum": "Information Gathering",
    "sublist3r": "Information Gathering",
    "subfinder": "Information Gathering",
    "uncover": "Information Gathering",
    "httpx-toolkit": "Information Gathering",
    "shodan": "Information Gathering",
    "whois": "Information Gathering",
    "dmitry": "Information Gathering",
    "netdiscover": "Information Gathering",
    "amass": "Information Gathering",
    "whatweb": "Information Gathering",
    "gowitness": "Information Gathering",
    "enum4linux": "Information Gathering",
    # Vulnerability Analysis
    "nikto": "Vulnerability Analysis",
    "openvas": "Vulnerability Analysis",
    "lynis": "Vulnerability Analysis",
    "nuclei": "Vulnerability Analysis",
    "legion": "Vulnerability Analysis",
    "gitleaks": "Vulnerability Analysis",
    "sslscan": "Vulnerability Analysis",
    "sslyze": "Vulnerability Analysis",
    # Web Application Analysis
    "burpsuite": "Web Application Analysis",
    "zaproxy": "Web Application Analysis",
    "wpscan": "Web Application Analysis",
    "joomscan": "Web Application Analysis",
    "cmseek": "Web Application Analysis",
    "dirb": "Web Application Analysis",
    "gobuster": "Web Application Analysis",
    "ffuf": "Web Application Analysis",
    "feroxbuster": "Web Application Analysis",
    "wfuzz": "Web Application Analysis",
    "xsstrike": "Web Application Analysis",
    "commix": "Web Application Analysis",
    "sqlmap": "Web Application Analysis",
    # Database Assessment
    "sqlninja": "Database Assessment",
    "nosqlmap": "Database Assessment",
    # Password Attacks
    "john": "Password Attacks",
    "hashcat": "Password Attacks",
    "hydra": "Password Attacks",
    "medusa": "Password Attacks",
    "crackmapexec": "Password Attacks",
    "mimikatz": "Password Attacks",
    "cewl": "Password Attacks",
    "crunch": "Password Attacks",
    "hash-identifier": "Password Attacks",
    # Wireless Attacks
    "airmon-ng": "Wireless Attacks",
    "airodump-ng": "Wireless Attacks",
    "aireplay-ng": "Wireless Attacks",
    "aircrack-ng": "Wireless Attacks",
    "kismet": "Wireless Attacks",
    "wifite": "Wireless Attacks",
    "reaver": "Wireless Attacks",
    "bully": "Wireless Attacks",
    "pixiewps": "Wireless Attacks",
    # Reverse Engineering
    "ghidra": "Reverse Engineering",
    "radare2": "Reverse Engineering",
    "gdb": "Reverse Engineering",
    "apktool": "Reverse Engineering",
    "jadx": "Reverse Engineering",
    # Exploitation Tools
    "msfconsole": "Exploitation Tools",
    "msfvenom": "Exploitation Tools",
    "searchsploit": "Exploitation Tools",
    "beef-xss": "Exploitation Tools",
    "setoolkit": "Exploitation Tools",
    "armitage": "Exploitation Tools",
    # Sniffing & Spoofing
    "wireshark": "Sniffing & Spoofing",
    "tcpdump": "Sniffing & Spoofing",
    "ettercap": "Sniffing & Spoofing",
    "bettercap": "Sniffing & Spoofing",
    "dsniff": "Sniffing & Spoofing",
    "macchanger": "Sniffing & Spoofing",
    "responder": "Sniffing & Spoofing",
    # Post Exploitation
    "empire": "Post Exploitation",
    "weevely": "Post Exploitation",
    "veil": "Post Exploitation",
    "adwshound": "Post Exploitation",
    "penelope": "Post Exploitation",
    "bloodyAD": "Post Exploitation",
    "ligolo-ng": "Post Exploitation",
    # Forensics
    "autopsy": "Forensics",
    "volatility": "Forensics",
    "binwalk": "Forensics",
    "foremost": "Forensics",
    "ddrescue": "Forensics",
    "bulk-extractor": "Forensics",
    "exiftool": "Forensics",
    # Reporting
    "dradis": "Reporting",
    "faraday": "Reporting",
    # Social Engineering
    "gophish": "Social Engineering",
    # Network Utilities
    "netcat": "Network Utilities",
    "socat": "Network Utilities",
    "hping3": "Network Utilities",
    "mitmf": "Network Utilities",
    # Cloud Penetration Testing
    "az": "Cloud Penetration Testing",
    "aadinternals": "Cloud Penetration Testing",
    "cloud-enum": "Cloud Penetration Testing",
    "s3scanner": "Cloud Penetration Testing",
    "powerzure": "Cloud Penetration Testing",
    "microburst": "Cloud Penetration Testing",
    "omnispray": "Cloud Penetration Testing",
    "roadrecon": "Cloud Penetration Testing",
    "azurehound": "Cloud Penetration Testing",
    "git": "Cloud Penetration Testing",
    "checkov": "Cloud Penetration Testing",
    "cloudpeas": "Cloud Penetration Testing",
    "cloudsploit": "Cloud Penetration Testing",
    "komiser": "Cloud Penetration Testing",
    "prowler": "Cloud Penetration Testing",
    "scoutsuite": "Cloud Penetration Testing",
}

# Tools that gather data from public sources without contacting the target.
# Everything else is considered active.
_PASSIVE_TOOLS = {
    "theharvester", "recon-ng", "shodan", "whois", "sublist3r", "amass", "maltego",
    "cloud-enum", "roadrecon", "azurehound",
    "checkov", "cloudsploit", "komiser", "prowler", "scoutsuite",
}

class ToolStatus(BaseModel):
    name: str
    purpose: str
    binary: str
    invocation_count: int
    attack_technique_ids: list[str]
    notes: str | None
    enabled: bool
    category: str
    engagement_type: str   # "passive" | "active"
    platform: str          # "linux" | "kali" | "windows" | "cross-platform"
    runnable: bool         # false = reference-only (no Run button, executor blocks)
    gui: bool              # true = graphical app; the command just opens it (detached)


class ToggleRequest(BaseModel):
    enabled: bool


class ToolHealth(BaseModel):
    name: str
    status: str            # "ok" (installed) | "warn" (GUI, optional) | "fail" (missing) | "skip" (reference/windows)
    detail: str            # human-readable resolution note
    resolved: str = ""     # resolved path when present


def _make_status(t) -> ToolStatus:
    return ToolStatus(
        name=t.name,
        purpose=t.purpose,
        binary=t.binary,
        invocation_count=len(t.invocations),
        attack_technique_ids=t.attack_technique_ids,
        notes=t.notes,
        enabled=tool_registry.is_tool_enabled(t.name),
        category=_CATEGORY.get(t.name, "Other"),
        engagement_type="passive" if t.name in _PASSIVE_TOOLS else "active",
        platform=getattr(t, "platform", "linux"),
        runnable=getattr(t, "runnable", True),
        gui=getattr(t, "gui", False),
    )


@router.get("/", response_model=list[ToolStatus])
async def list_tools():
    tools = tool_registry.list_tools()
    return [_make_status(t) for t in sorted(tools, key=lambda x: x.name)]


@router.get("/health", response_model=list[ToolHealth])
async def tools_health():
    """Per-tool install health, reusing the Doctor's tool-presence probe (no tool is
    executed). Powers the availability badges in the Tools tab. File-level registry-error
    rows are omitted here — this is keyed per tool name."""
    from src.doctor.checks.tools import run_tools_checks

    out: list[ToolHealth] = []
    for r in run_tools_checks():
        if not r.id.startswith("tools.") or r.id.startswith("tools.registry_error"):
            continue
        out.append(ToolHealth(name=r.label, status=r.status.value, detail=r.detail,
                              resolved=str(r.meta.get("resolved", "") or "")))
    return out


@router.patch("/{name}", response_model=ToolStatus)
async def toggle_tool(name: str, body: ToggleRequest):
    ok = tool_registry.set_tool_enabled(name, body.enabled)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Tool '{name}' not found")
    return _make_status(tool_registry.get_tool(name))
